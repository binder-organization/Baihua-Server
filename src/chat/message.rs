use super::managed::{self, ObjectContext};
use crate::ServerState;
use crate::chat::{find_room_by_id, is_room_member};
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::middleware::authenticate::AuthenticatedUser;
use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, Row, Transaction};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct GetMessagesQuery {
    pub limit: Option<i64>,
    pub before: Option<Uuid>,
    pub after: Option<Uuid>,
    pub message_id: Option<Uuid>,
    pub after_sequence: Option<i64>,
    pub through_sequence: Option<i64>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MessageQuote {
    message_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    range: Option<QuoteRange>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct QuoteRange {
    start: u32,
    end: u32,
}

pub(crate) fn read_message_quote(data: &Value) -> Result<Option<MessageQuote>, ErrorResponse> {
    data.get("quote")
        .map(|quote| serde_json::from_value(quote.clone()))
        .transpose()
        .map(Option::flatten)
        .map_err(|error| ErrorResponse::Validation(format!("Invalid message quote: {error}.")))
}

pub(crate) async fn validate_message_quote(
    state: &ServerState,
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    user_id: Uuid,
    quote: Option<&MessageQuote>,
) -> Result<(), ErrorResponse> {
    let Some(quote) = quote else {
        return Ok(());
    };
    // Keep the source available until the reply is committed without retaining its contents.
    let source = sqlx::query(
        "SELECT char_length(messages.content) AS character_count,
                octet_length(messages.encrypted_content) AS ciphertext_byte_count, messages.managed_payload
         FROM messages
         JOIN rooms ON rooms.id = messages.room_id
         JOIN room_members ON room_members.room_id = rooms.id AND room_members.user_id = $3
         LEFT JOIN messages AS sticker_target ON sticker_target.id = messages.sticker_target_id
         WHERE messages.id = $1 AND messages.room_id = $2
           AND (rooms.history_visibility = 'all' OR
                (messages.created_at >= room_members.joined_at AND
                 (sticker_target.id IS NULL OR sticker_target.created_at >= room_members.joined_at)))
         FOR KEY SHARE OF messages",
    )
    .bind(quote.message_id)
    .bind(room_id)
    .bind(user_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| ErrorResponse::NotFound("Quoted message is unavailable.".to_string()))?;

    if let Some(range) = &quote.range {
        let maximum = if let Some(envelope) = source.get::<Option<Vec<u8>>, _>("managed_payload") {
            let payload: ProtectedMessage = managed::reveal(
                state,
                message_context(room_id, quote.message_id),
                Some(envelope),
                None,
            )
            .await?
            .ok_or_else(managed::integrity_failure)?;
            payload.content.map_or(0, |content| content.chars().count()) as u32
        } else {
            source
                .get::<Option<i32>, _>("character_count")
                .or_else(|| source.get("ciphertext_byte_count"))
                .unwrap_or_default() as u32
        };
        if range.start >= range.end || range.end > maximum {
            return Err(ErrorResponse::Validation(
                "Quoted text range is invalid for this message.".to_string(),
            ));
        }
    }
    Ok(())
}

#[derive(Default, Deserialize, Serialize)]
pub(super) struct ProtectedMessage {
    pub(super) content: Option<String>,
    pub(super) system_event: Option<Value>,
    pub(super) quote: Option<Value>,
    pub(super) sticker_emoji: Option<String>,
    pub(super) sticker_position: Option<Value>,
}

pub(super) fn message_context(room_id: Uuid, message_id: Uuid) -> ObjectContext {
    ObjectContext {
        scope: room_id,
        object: message_id,
        kind: "message",
    }
}

pub(super) fn quote_target(quote: Option<&Value>) -> Option<Value> {
    quote.map(|quote| json!({"message_id": quote["message_id"]}))
}

pub(crate) struct NewMessage {
    pub(crate) id: Uuid,
    pub(crate) room_id: Uuid,
    pub(crate) author_id: Uuid,
    pub(crate) created_at: DateTime<Utc>,
    pub(super) sticker_kind: Option<&'static str>,
    pub(super) sticker_target_id: Option<Uuid>,
    pub(super) payload: ProtectedMessage,
}

impl NewMessage {
    pub(crate) fn text(
        id: Uuid,
        room_id: Uuid,
        author_id: Uuid,
        created_at: DateTime<Utc>,
        content: String,
        quote: Option<&MessageQuote>,
    ) -> Self {
        Self {
            id,
            room_id,
            author_id,
            created_at,
            sticker_kind: None,
            sticker_target_id: None,
            payload: ProtectedMessage {
                content: Some(content),
                quote: quote.map(|quote| json!(quote)),
                ..ProtectedMessage::default()
            },
        }
    }

    pub(crate) async fn insert(
        &self,
        state: &ServerState,
        transaction: &mut Transaction<'_, Postgres>,
    ) -> Result<i64, ErrorResponse> {
        let vault = managed::room_vault(state, transaction, self.room_id).await?;
        let (envelope, content, system_event, quote, position, emoji) = if let Some(vault) = vault {
            let envelope = vault
                .seal(message_context(self.room_id, self.id), &self.payload)
                .await?;
            (
                Some(envelope),
                None,
                None,
                quote_target(self.payload.quote.as_ref()),
                None,
                None,
            )
        } else {
            (
                None,
                self.payload.content.as_deref(),
                self.payload.system_event.as_ref(),
                self.payload.quote.clone(),
                self.payload.sticker_position.as_ref(),
                self.payload.sticker_emoji.as_deref(),
            )
        };
        let sequence = sqlx::query_scalar(
            "INSERT INTO messages (id, room_id, sender_id, created_at, content, system_event, quote,
                                   sticker_kind, sticker_target_id, sticker_position, sticker_emoji, managed_payload)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING room_sequence",
        ).bind(self.id).bind(self.room_id).bind(self.author_id).bind(self.created_at)
            .bind(content).bind(system_event).bind(quote).bind(self.sticker_kind).bind(self.sticker_target_id)
            .bind(position).bind(emoji).bind(envelope).fetch_one(&mut **transaction).await?;
        Ok(sequence)
    }
}

pub async fn get_messages(
    State(state): State<Arc<ServerState>>,
    Extension(auth_user): Extension<AuthenticatedUser>,
    Path(room_id): Path<Uuid>,
    Query(params): Query<GetMessagesQuery>,
) -> Result<StandardResponse, ErrorResponse> {
    let limit = params.limit.unwrap_or(50).min(100);
    if limit < 1 {
        return Err(ErrorResponse::Validation(
            "Message page limit must be at least 1.".to_string(),
        ));
    }

    find_room_by_id(&state.pool, room_id).await?;

    if !is_room_member(&state.pool, room_id, auth_user.user_id).await? {
        return Err(ErrorResponse::Forbidden(
            "You are not a member of this room.".to_string(),
        ));
    }

    if params.before.is_some() && params.after.is_some() {
        return Err(ErrorResponse::Validation(
            "Supply only one message cursor.".to_string(),
        ));
    }
    if params.message_id.is_some() && (params.before.is_some() || params.after.is_some()) {
        return Err(ErrorResponse::Validation(
            "A message lookup cannot be combined with a pagination cursor.".to_string(),
        ));
    }

    let through_sequence = if let Some(after) = params.after_sequence {
        if after < 0
            || params.before.is_some()
            || params.after.is_some()
            || params.message_id.is_some()
        {
            return Err(ErrorResponse::Validation(
                "Invalid sequence cursor.".to_string(),
            ));
        }
        let watermark: i64 =
            sqlx::query_scalar("SELECT next_event_sequence - 1 FROM rooms WHERE id = $1")
                .bind(room_id)
                .fetch_one(&state.pool)
                .await?;
        let through = params.through_sequence.unwrap_or(watermark);
        if through < after || through > watermark {
            return Err(ErrorResponse::Validation(
                "Invalid sequence upper bound.".to_string(),
            ));
        }
        Some(through)
    } else {
        if params.through_sequence.is_some() {
            return Err(ErrorResponse::Validation(
                "Through sequence requires after sequence.".to_string(),
            ));
        }
        None
    };
    // Keep cursor order stable when multiple messages have the same timestamp.
    let (comparison, order) = if params.after.is_some() {
        (">", "ASC")
    } else {
        ("<", "DESC")
    };
    let ordering = if through_sequence.is_some() {
        "messages.room_sequence ASC".to_string()
    } else {
        format!("messages.created_at {order}, messages.id {order}")
    };
    let rows = sqlx::query(&format!(
        "SELECT messages.id, messages.room_id, users.username AS sender_username,
                (messages.encrypted_content IS NOT NULL OR COALESCE(file_attachments.encrypted, false)) AS encrypted_message,
                CASE WHEN messages.encrypted_content IS NOT NULL
                     THEN encode(messages.encrypted_content, 'base64') ELSE messages.content END AS content,
                messages.created_at, messages.room_sequence, messages.system_event, messages.sticker_kind, messages.managed_payload,
                messages.sticker_target_id, messages.sticker_position, messages.sticker_emoji, file_attachments.content_hash,
                file_attachments.original_name, file_attachments.media_type, file_attachments.byte_size,
                file_attachments.encrypted, file_attachments.encrypted_metadata, file_attachments.managed_metadata,
                CASE WHEN messages.quote IS NULL THEN NULL
                     WHEN quoted_message.id IS NULL THEN
                         (messages.quote - 'range') || jsonb_build_object('available', false)
                     ELSE messages.quote || jsonb_build_object('available', true) END AS quote
         FROM messages
         LEFT JOIN file_attachments ON file_attachments.message_id = messages.id
         LEFT JOIN users ON users.id = messages.sender_id
         JOIN rooms ON rooms.id = messages.room_id
         JOIN room_members ON room_members.room_id = rooms.id AND room_members.user_id = $2
         LEFT JOIN messages AS sticker_target ON sticker_target.id = messages.sticker_target_id
         LEFT JOIN messages AS quoted_target ON quoted_target.id = (messages.quote->>'message_id')::UUID
         LEFT JOIN messages AS quoted_sticker_target ON quoted_sticker_target.id = quoted_target.sticker_target_id
         LEFT JOIN messages AS quoted_message
           ON quoted_message.id = quoted_target.id
          AND quoted_message.room_id = messages.room_id
          AND (rooms.history_visibility = 'all' OR
               (quoted_message.created_at >= room_members.joined_at AND
                (quoted_sticker_target.id IS NULL OR quoted_sticker_target.created_at >= room_members.joined_at)))
         WHERE messages.room_id = $1
           AND (rooms.encryption_mode <> 'end_to_end' OR (rooms.archived AND rooms.fixed_first_account IS NULL))
           AND (rooms.history_visibility = 'all' OR
               (messages.created_at >= room_members.joined_at AND
                (sticker_target.id IS NULL OR sticker_target.created_at >= room_members.joined_at)))
           AND ($3::UUID IS NULL OR (messages.created_at, messages.id) {comparison}
               (SELECT created_at, id FROM messages WHERE id = $3 AND room_id = $1))
           AND ($5::UUID IS NULL OR messages.id = $5)
         AND ($6::BIGINT IS NULL OR (messages.room_sequence > $6 AND messages.room_sequence <= $7))
         ORDER BY {ordering} LIMIT $4",
    )).bind(room_id).bind(auth_user.user_id).bind(params.before.or(params.after))
        .bind(limit + 1).bind(params.message_id).bind(params.after_sequence).bind(through_sequence).fetch_all(&state.pool).await?;

    let has_more = rows.len() > limit as usize;
    let visible = rows.iter().take(limit as usize);
    let message_ids: Vec<Uuid> = visible.clone().map(|row| row.get("id")).collect();
    let reaction_rows = sqlx::query(
        "SELECT grouped.message_id, grouped.emoji, grouped.total, grouped.reacted_by_me,
                sample.user_id, sample.managed_emoji
         FROM (
            SELECT message_id, emoji, count(*) AS total, bool_or(user_id = $2) AS reacted_by_me,
                   min(user_id::TEXT)::UUID AS sample_user_id
            FROM message_reactions WHERE message_id = ANY($1) GROUP BY message_id, emoji
         ) AS grouped
         JOIN message_reactions AS sample ON sample.message_id = grouped.message_id
           AND sample.emoji = grouped.emoji AND sample.user_id = grouped.sample_user_id",
    )
    .bind(&message_ids)
    .bind(auth_user.user_id)
    .fetch_all(&state.pool)
    .await?;
    let mut reactions =
        std::collections::HashMap::<Uuid, std::collections::HashMap<String, (i64, bool)>>::new();
    for row in reaction_rows {
        let message_id = row.get("message_id");
        let emoji: String = row.get("emoji");
        let context =
            super::reaction::reaction_context(room_id, message_id, row.get("user_id"), &emoji);
        let emoji = managed::reveal(&state, context, row.get("managed_emoji"), Some(emoji))
            .await?
            .ok_or_else(managed::integrity_failure)?;
        let summary = reactions
            .entry(message_id)
            .or_default()
            .entry(emoji)
            .or_default();
        summary.0 += row.get::<i64, _>("total");
        summary.1 |= row.get::<bool, _>("reacted_by_me");
    }

    let mut messages = Vec::new();
    for row in visible {
        let message_id = row.get::<Uuid, _>("id");
        let managed_payload = managed::reveal::<ProtectedMessage>(
            &state,
            message_context(room_id, message_id),
            row.get("managed_payload"),
            None,
        )
        .await?;
        let mut displayed_quote: Option<Value> = row.get("quote");
        let (content, system_event, sticker_position, sticker_emoji) =
            if let Some(payload) = managed_payload {
                if let Some(quote) = &mut displayed_quote
                    && quote["available"].as_bool() == Some(true)
                    && let Some(range) = payload.quote.as_ref().and_then(|quote| quote.get("range"))
                {
                    quote["range"] = range.clone();
                }
                (
                    payload.content,
                    payload.system_event,
                    payload.sticker_position,
                    payload.sticker_emoji,
                )
            } else {
                (
                    row.get("content"),
                    row.get("system_event"),
                    row.get("sticker_position"),
                    row.get("sticker_emoji"),
                )
            };
        let sticker = row.get::<Option<String>, _>("sticker_kind").map(|kind| {
            json!({
                "kind": kind,
                "target_message_id": row.get::<Option<Uuid>, _>("sticker_target_id"),
                "position": sticker_position,
                "emoji": sticker_emoji,
            })
        });
        let content_key = if row.get::<bool, _>("encrypted_message") {
            "ciphertext"
        } else {
            "content"
        };
        let file = super::file::message_file_summary(&state, room_id, message_id, row).await?;
        let mut message_reactions: Vec<_> = reactions
            .remove(&message_id)
            .unwrap_or_default()
            .into_iter()
            .collect();
        message_reactions.sort_by(
            |(left_emoji, (left_count, _)), (right_emoji, (right_count, _))| {
                right_count
                    .cmp(left_count)
                    .then_with(|| left_emoji.cmp(right_emoji))
            },
        );
        let message_reactions: Vec<_> = message_reactions.into_iter().map(|(emoji, (count, reacted_by_me))|
            json!({"emoji": emoji, "count": count, "reacted_by_me": reacted_by_me})
        ).collect();
        messages.push(json!({
            "id": message_id,
            "room_id": room_id,
            "room_sequence": row.get::<i64, _>("room_sequence"),
            "sender_username": row.get::<Option<String>, _>("sender_username"),
            content_key: content,
            "file": file,
            "sticker": sticker,
            "reactions": message_reactions,
            "system_event": system_event,
            "quote": displayed_quote,
            "created_at": row.get::<DateTime<Utc>, _>("created_at").to_rfc3339(),
        }));
    }

    let next_cursor = if has_more {
        let last_idx = (limit as usize).saturating_sub(1);
        rows.get(last_idx).map(|row| row.get::<Uuid, _>("id"))
    } else {
        None
    };

    let mut data = json!({"messages": messages, "has_more": has_more, "next_cursor": next_cursor});
    if let Some(through) = through_sequence {
        data["through_sequence"] = json!(through);
        data["next_sequence"] = json!(if has_more {
            rows[limit as usize - 1].get::<i64, _>("room_sequence")
        } else {
            through
        });
    }
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Messages retrieved successfully.".to_string(),
        data,
    ))
}
