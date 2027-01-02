use super::managed::{self, ObjectContext};
use crate::ServerState;
use crate::chat::{find_room_by_id, is_room_member};
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::common::extractor::JsonBody;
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
           AND messages.deleted_at IS NULL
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
    ) -> Result<(i64, DateTime<Utc>), ErrorResponse> {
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
        sqlx::query_as(
            "INSERT INTO messages (id, room_id, sender_id, created_at, content, system_event, quote,
                                   sticker_kind, sticker_target_id, sticker_position, sticker_emoji, managed_payload)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING room_sequence, created_at",
        ).bind(self.id).bind(self.room_id).bind(self.author_id).bind(self.created_at)
            .bind(content).bind(system_event).bind(quote).bind(self.sticker_kind).bind(self.sticker_target_id)
            .bind(position).bind(emoji).bind(envelope).fetch_one(&mut **transaction).await.map_err(ErrorResponse::from)
    }
}

const MESSAGE_VIEW_COLUMNS: &str = "\
    messages.id, messages.room_id, users.username AS sender_username, \
    (messages.encrypted_content IS NOT NULL OR COALESCE(file_attachments.encrypted, false)) AS encrypted_message, \
    CASE WHEN messages.encrypted_content IS NOT NULL \
         THEN encode(messages.encrypted_content, 'base64') ELSE messages.content END AS content, \
    messages.created_at, messages.room_sequence, messages.system_event, messages.sticker_kind, \
    messages.managed_payload, messages.sticker_target_id, messages.sticker_position, messages.sticker_emoji, \
    file_attachments.content_hash, file_attachments.original_name, file_attachments.media_type, \
    file_attachments.byte_size, file_attachments.encrypted, file_attachments.encrypted_metadata, \
    file_attachments.managed_metadata, messages.edited_at, messages.deleted_at, \
    messages.deleted_by_username, messages.revision, \
    COALESCE(messages.last_change_sequence, messages.room_sequence) AS change_sequence, \
    quoted_message.id AS quoted_message_id, quoted_message.managed_payload AS quoted_managed_payload, \
    char_length(quoted_message.content) AS quoted_character_count, \
    octet_length(quoted_message.encrypted_content) AS quoted_ciphertext_byte_count, \
    CASE WHEN messages.quote IS NULL THEN NULL \
         WHEN quoted_message.id IS NULL THEN \
             (messages.quote - 'range') || jsonb_build_object('available', false) \
         ELSE messages.quote || jsonb_build_object('available', true) END AS quote";

type ReactionSummaries =
    std::collections::HashMap<Uuid, std::collections::HashMap<String, (i64, bool)>>;

async fn load_reaction_summaries<'executor>(
    state: &ServerState,
    executor: impl sqlx::Executor<'executor, Database = Postgres>,
    room_id: Uuid,
    message_ids: &[Uuid],
    viewer_id: Uuid,
) -> Result<ReactionSummaries, ErrorResponse> {
    if message_ids.is_empty() {
        return Ok(ReactionSummaries::new());
    }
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
    .bind(message_ids.to_vec())
    .bind(viewer_id)
    .fetch_all(executor)
    .await?;
    let mut reactions = ReactionSummaries::new();
    for row in reaction_rows {
        let message_id = row.get("message_id");
        let emoji: String = row.get("emoji");
        let context =
            super::reaction::reaction_context(room_id, message_id, row.get("user_id"), &emoji);
        let emoji = managed::reveal(state, context, row.get("managed_emoji"), Some(emoji))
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
    Ok(reactions)
}

fn quote_range_is_valid(range: &Value, maximum: u64) -> bool {
    let Some(start) = range.get("start").and_then(Value::as_u64) else {
        return false;
    };
    let Some(end) = range.get("end").and_then(Value::as_u64) else {
        return false;
    };
    start < end && end <= maximum
}

// Request-local lengths reuse only envelopes selected by the visibility query.
// The exact envelope binds the cached value to its version and encrypted context.
type QuotedMessageLengths = std::collections::HashMap<(Uuid, Uuid, Vec<u8>), u64>;

async fn build_message_view(
    state: &ServerState,
    room_id: Uuid,
    row: &sqlx::postgres::PgRow,
    reaction_summary: Option<&std::collections::HashMap<String, (i64, bool)>>,
    quoted_lengths: &mut QuotedMessageLengths,
) -> Result<Value, ErrorResponse> {
    let message_id = row.get::<Uuid, _>("id");
    let managed_payload = managed::reveal::<ProtectedMessage>(
        state,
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
    if let Some(quote) = displayed_quote.as_mut()
        && quote["available"].as_bool() == Some(true)
        && quote.get("range").is_some()
    {
        let maximum = if let Some(quoted_payload) =
            row.get::<Option<Vec<u8>>, _>("quoted_managed_payload")
        {
            let quoted_message_id = row
                .get::<Option<Uuid>, _>("quoted_message_id")
                .ok_or_else(managed::integrity_failure)?;
            let cache_key = (room_id, quoted_message_id, quoted_payload);
            if let Some(length) = quoted_lengths.get(&cache_key) {
                *length
            } else {
                let quoted_message: ProtectedMessage = managed::reveal(
                    state,
                    message_context(room_id, quoted_message_id),
                    Some(cache_key.2.clone()),
                    None,
                )
                .await?
                .ok_or_else(managed::integrity_failure)?;
                let length = quoted_message
                    .content
                    .map_or(0, |content| content.chars().count() as u64);
                quoted_lengths.insert(cache_key, length);
                length
            }
        } else if let Some(byte_count) = row.get::<Option<i32>, _>("quoted_ciphertext_byte_count") {
            byte_count.max(0) as u64
        } else {
            row.get::<Option<i32>, _>("quoted_character_count")
                .unwrap_or(0)
                .max(0) as u64
        };
        if !quote
            .get("range")
            .is_some_and(|range| quote_range_is_valid(range, maximum))
            && let Some(quote_object) = quote.as_object_mut()
        {
            quote_object.remove("range");
        }
    }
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
    let file = super::file::message_file_summary(state, room_id, message_id, row).await?;
    let mut message_reactions: Vec<_> = reaction_summary
        .cloned()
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
    let message_reactions: Vec<_> = message_reactions
        .into_iter()
        .map(|(emoji, (count, reacted_by_me))| {
            json!({"emoji": emoji, "count": count, "reacted_by_me": reacted_by_me})
        })
        .collect();
    Ok(json!({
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
        "edited_at": row.get::<Option<DateTime<Utc>>, _>("edited_at").map(|value| value.to_rfc3339()),
        "deleted_at": row.get::<Option<DateTime<Utc>>, _>("deleted_at").map(|value| value.to_rfc3339()),
        "deleted_by_username": row.get::<Option<String>, _>("deleted_by_username"),
        "revision": row.get::<i64, _>("revision"),
        "change_sequence": row.get::<i64, _>("change_sequence"),
    }))
}

// Keep history, mutation responses and live delivery on the same recipient visibility rules.
const VISIBLE_MESSAGES: &str = "FROM messages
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
          AND quoted_message.deleted_at IS NULL
          AND (rooms.history_visibility = 'all' OR
               (quoted_message.created_at >= room_members.joined_at AND
                (quoted_sticker_target.id IS NULL OR quoted_sticker_target.created_at >= room_members.joined_at)))
         WHERE messages.room_id = $1
           AND (rooms.encryption_mode <> 'end_to_end' OR (rooms.archived AND rooms.fixed_first_account IS NULL))
           AND (rooms.history_visibility = 'all' OR
               (messages.created_at >= room_members.joined_at AND
                (sticker_target.id IS NULL OR sticker_target.created_at >= room_members.joined_at)))";

pub(crate) async fn visible_event(
    pool: &sqlx::PgPool,
    room_id: Uuid,
    viewer_id: Uuid,
    mut event: Value,
) -> Result<Option<String>, ErrorResponse> {
    let reaction_notification = event["type"] == "message_reactions_changed";
    let data = &mut event["data"];
    let message_id = data["id"]
        .as_str()
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or_else(|| ErrorResponse::InternalError("Missing message identifier.".to_string()))?;
    let visibility = sqlx::query_scalar::<_, bool>(&format!(
        "SELECT quoted_message.id IS NOT NULL
         {VISIBLE_MESSAGES}
           AND messages.id = $3
           AND (messages.deleted_at IS NOT NULL) = $4"
    ))
    .bind(room_id)
    .bind(viewer_id)
    .bind(message_id)
    .bind(!data["deleted_at"].is_null())
    .fetch_optional(pool)
    .await?;
    let Some(quote_visible) = visibility else {
        return Ok(None);
    };
    if reaction_notification {
        // The message identifier is needed for authorization only. Keep the room-level wire format.
        *data = json!({"room_id": room_id});
    }
    if !quote_visible && let Some(quote) = data.get_mut("quote").and_then(Value::as_object_mut) {
        quote.remove("range");
        quote.insert("available".to_string(), Value::Bool(false));
    }
    Ok(Some(event.to_string()))
}

async fn load_message_view(
    state: &ServerState,
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    message_id: Uuid,
    viewer_id: Uuid,
) -> Result<Option<Value>, ErrorResponse> {
    let row = sqlx::query(&format!(
        "SELECT {MESSAGE_VIEW_COLUMNS}
         {VISIBLE_MESSAGES}
           AND messages.id = $3
         LIMIT 1",
    ))
    .bind(room_id)
    .bind(viewer_id)
    .bind(message_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let reactions =
        load_reaction_summaries(state, &mut **transaction, room_id, &[message_id], viewer_id)
            .await?;
    let message = build_message_view(
        state,
        room_id,
        &row,
        reactions.get(&message_id),
        &mut QuotedMessageLengths::new(),
    )
    .await?;
    Ok(Some(message))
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
        "COALESCE(messages.last_change_sequence, messages.room_sequence) ASC".to_string()
    } else {
        format!("messages.created_at {order}, messages.id {order}")
    };
    let rows = sqlx::query(&format!(
        "SELECT {MESSAGE_VIEW_COLUMNS}
         {VISIBLE_MESSAGES}
           AND ($3::UUID IS NULL OR (messages.created_at, messages.id) {comparison}
               (SELECT created_at, id FROM messages WHERE id = $3 AND room_id = $1))
           AND ($5::UUID IS NULL OR messages.id = $5)
         AND ($6::BIGINT IS NULL OR
              (COALESCE(messages.last_change_sequence, messages.room_sequence) > $6
               AND COALESCE(messages.last_change_sequence, messages.room_sequence) <= $7))
         ORDER BY {ordering} LIMIT $4",
    ))
    .bind(room_id)
    .bind(auth_user.user_id)
    .bind(params.before.or(params.after))
    .bind(limit + 1)
    .bind(params.message_id)
    .bind(params.after_sequence)
    .bind(through_sequence)
    .fetch_all(&state.pool)
    .await?;

    let has_more = rows.len() > limit as usize;
    let visible = rows.iter().take(limit as usize);
    let message_ids: Vec<Uuid> = visible.clone().map(|row| row.get("id")).collect();
    let reactions = load_reaction_summaries(
        &state,
        &state.pool,
        room_id,
        &message_ids,
        auth_user.user_id,
    )
    .await?;

    let mut messages = Vec::new();
    let mut quoted_lengths = QuotedMessageLengths::new();
    for row in visible {
        let message_id = row.get::<Uuid, _>("id");
        messages.push(
            build_message_view(
                &state,
                room_id,
                row,
                reactions.get(&message_id),
                &mut quoted_lengths,
            )
            .await?,
        );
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
            rows[limit as usize - 1].get::<i64, _>("change_sequence")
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

struct MessageMutationState {
    sender_id: Option<Uuid>,
    created_at: DateTime<Utc>,
    edited_at: Option<DateTime<Utc>>,
    deleted_at: Option<DateTime<Utc>>,
    revision: i64,
    content: Option<String>,
    system_event: Option<Value>,
    quote: Option<Value>,
    sticker_kind: Option<String>,
    sticker_position: Option<Value>,
    sticker_emoji: Option<String>,
    managed_payload: Option<Vec<u8>>,
    has_file: bool,
    actor_role: String,
}

async fn load_message_for_update(
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    message_id: Uuid,
    viewer_id: Uuid,
) -> Result<Option<MessageMutationState>, ErrorResponse> {
    let row = sqlx::query(
        "SELECT messages.sender_id, messages.created_at, messages.edited_at, messages.deleted_at,
                messages.revision, messages.content, messages.system_event, messages.quote,
                messages.sticker_kind, messages.sticker_position, messages.sticker_emoji,
                messages.managed_payload, room_members.role AS actor_role,
                EXISTS (SELECT 1 FROM file_attachments WHERE file_attachments.message_id = messages.id) AS has_file
         FROM messages
         JOIN rooms ON rooms.id = messages.room_id
         JOIN room_members ON room_members.room_id = rooms.id AND room_members.user_id = $3
         LEFT JOIN messages AS sticker_target ON sticker_target.id = messages.sticker_target_id
         WHERE messages.id = $1 AND messages.room_id = $2
           AND (rooms.history_visibility = 'all' OR
                (messages.created_at >= room_members.joined_at AND
                 (sticker_target.id IS NULL OR sticker_target.created_at >= room_members.joined_at)))
         FOR UPDATE OF messages",
    )
    .bind(message_id)
    .bind(room_id)
    .bind(viewer_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(MessageMutationState {
        sender_id: row.get("sender_id"),
        created_at: row.get("created_at"),
        edited_at: row.get("edited_at"),
        deleted_at: row.get("deleted_at"),
        revision: row.get("revision"),
        content: row.get("content"),
        system_event: row.get("system_event"),
        quote: row.get("quote"),
        sticker_kind: row.get("sticker_kind"),
        sticker_position: row.get("sticker_position"),
        sticker_emoji: row.get("sticker_emoji"),
        managed_payload: row.get("managed_payload"),
        has_file: row.get("has_file"),
        actor_role: row.get("actor_role"),
    }))
}

async fn load_message_payload(
    state: &ServerState,
    room_id: Uuid,
    message_id: Uuid,
    message: &MessageMutationState,
) -> Result<ProtectedMessage, ErrorResponse> {
    if let Some(payload) = &message.managed_payload {
        return managed::reveal(
            state,
            message_context(room_id, message_id),
            Some(payload.clone()),
            None,
        )
        .await?
        .ok_or_else(managed::integrity_failure);
    }
    Ok(ProtectedMessage {
        content: message.content.clone(),
        system_event: message.system_event.clone(),
        quote: message.quote.clone(),
        sticker_emoji: message.sticker_emoji.clone(),
        sticker_position: message.sticker_position.clone(),
    })
}

async fn allocate_room_change_sequence(
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
) -> Result<i64, ErrorResponse> {
    Ok(sqlx::query_scalar(
        "UPDATE rooms SET next_event_sequence = next_event_sequence + 1
         WHERE id = $1 RETURNING next_event_sequence - 1",
    )
    .bind(room_id)
    .fetch_one(&mut **transaction)
    .await?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditMessageRequest {
    content: String,
    #[serde(default)]
    expected_revision: Option<i64>,
}

pub async fn edit_message(
    State(state): State<Arc<ServerState>>,
    Extension(auth_user): Extension<AuthenticatedUser>,
    Path((room_id, message_id)): Path<(Uuid, Uuid)>,
    JsonBody(request): JsonBody<EditMessageRequest>,
) -> Result<StandardResponse, ErrorResponse> {
    let new_content = crate::chat::validate_message_content(request.content, 5000)?;
    let mut transaction = state.pool.begin().await?;
    super::lock_active_user(&mut transaction, auth_user.user_id).await?;
    auth_user.require_active_session(&mut *transaction).await?;
    if super::lock_room(&mut transaction, room_id).await? {
        return Err(ErrorResponse::Conflict(
            "This operation is not available in end-to-end encrypted rooms.".to_string(),
        ));
    }
    if !is_room_member(&mut *transaction, room_id, auth_user.user_id).await? {
        return Err(ErrorResponse::Forbidden(
            "You are not a member of this room.".to_string(),
        ));
    }
    let message = load_message_for_update(&mut transaction, room_id, message_id, auth_user.user_id)
        .await?
        .ok_or_else(|| ErrorResponse::NotFound("Message is unavailable.".to_string()))?;
    if message.sender_id != Some(auth_user.user_id) {
        return Err(ErrorResponse::Forbidden(
            "Only the sender can edit this message.".to_string(),
        ));
    }
    if message.deleted_at.is_some() {
        return Err(ErrorResponse::Conflict(
            "Deleted messages cannot be edited.".to_string(),
        ));
    }
    if let Some(expected_revision) = request.expected_revision
        && expected_revision != message.revision
    {
        return Err(ErrorResponse::Conflict(
            "The message revision is stale.".to_string(),
        ));
    }
    let mut payload = load_message_payload(&state, room_id, message_id, &message).await?;
    if message.sticker_kind.is_some()
        || message.has_file
        || payload.system_event.is_some()
        || payload.content.is_none()
    {
        return Err(ErrorResponse::Validation(
            "Only text messages can be edited.".to_string(),
        ));
    }
    let previous_content = payload.content.clone().unwrap_or_default();
    if previous_content == new_content {
        let view = load_message_view(
            &state,
            &mut transaction,
            room_id,
            message_id,
            auth_user.user_id,
        )
        .await?
        .ok_or_else(|| ErrorResponse::NotFound("Message is unavailable.".to_string()))?;
        transaction.commit().await?;
        return Ok(StandardResponse::success(
            StatusCode::OK,
            "Message unchanged.".to_string(),
            view,
        ));
    }

    let history_content = if message.managed_payload.is_some() {
        None
    } else {
        payload.content.clone()
    };
    let history_created_at = message.edited_at.unwrap_or(message.created_at);
    sqlx::query(
        "INSERT INTO message_revisions
             (message_id, revision, content, managed_payload, editor_id, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(message_id)
    .bind(message.revision)
    .bind(history_content)
    .bind(message.managed_payload.clone())
    .bind(message.sender_id)
    .bind(history_created_at)
    .execute(&mut *transaction)
    .await?;

    payload.content = Some(new_content);
    let sequence = allocate_room_change_sequence(&mut transaction, room_id).await?;
    let edited_at = Utc::now();
    let vault = managed::room_vault(&state, &mut transaction, room_id).await?;
    if let Some(vault) = vault {
        let sealed = vault
            .seal(message_context(room_id, message_id), &payload)
            .await?;
        sqlx::query(
            "UPDATE messages SET content = NULL, system_event = NULL, quote = $2,
                    sticker_emoji = NULL, sticker_position = NULL, managed_payload = $3,
                    edited_at = $4, revision = revision + 1, last_change_sequence = $5
             WHERE id = $1",
        )
        .bind(message_id)
        .bind(quote_target(payload.quote.as_ref()))
        .bind(sealed)
        .bind(edited_at)
        .bind(sequence)
        .execute(&mut *transaction)
        .await?;
    } else {
        sqlx::query(
            "UPDATE messages SET content = $2, system_event = $3, quote = $4,
                    sticker_emoji = $5, sticker_position = $6, managed_payload = NULL,
                    edited_at = $7, revision = revision + 1, last_change_sequence = $8
             WHERE id = $1",
        )
        .bind(message_id)
        .bind(payload.content.as_deref().unwrap_or_default())
        .bind(&payload.system_event)
        .bind(&payload.quote)
        .bind(&payload.sticker_emoji)
        .bind(&payload.sticker_position)
        .bind(edited_at)
        .bind(sequence)
        .execute(&mut *transaction)
        .await?;
    }
    let view = load_message_view(
        &state,
        &mut transaction,
        room_id,
        message_id,
        auth_user.user_id,
    )
    .await?
    .ok_or_else(|| ErrorResponse::NotFound("Message is unavailable.".to_string()))?;
    transaction.commit().await?;

    let mut broadcast_view = view.clone();
    if let Some(object) = broadcast_view.as_object_mut() {
        object.remove("reactions");
    }
    state.connection_manager.broadcast(
        room_id,
        &json!({"type": "message_edited", "data": broadcast_view}).to_string(),
    );
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Message edited successfully.".to_string(),
        view,
    ))
}

pub async fn delete_message(
    State(state): State<Arc<ServerState>>,
    Extension(auth_user): Extension<AuthenticatedUser>,
    Path((room_id, message_id)): Path<(Uuid, Uuid)>,
) -> Result<StandardResponse, ErrorResponse> {
    let mut transaction = state.pool.begin().await?;
    let actor_username = super::lock_active_user(&mut transaction, auth_user.user_id).await?;
    auth_user.require_active_session(&mut *transaction).await?;
    if super::lock_room(&mut transaction, room_id).await? {
        return Err(ErrorResponse::Conflict(
            "This operation is not available in end-to-end encrypted rooms.".to_string(),
        ));
    }
    if !is_room_member(&mut *transaction, room_id, auth_user.user_id).await? {
        return Err(ErrorResponse::Forbidden(
            "You are not a member of this room.".to_string(),
        ));
    }
    let message = load_message_for_update(&mut transaction, room_id, message_id, auth_user.user_id)
        .await?
        .ok_or_else(|| ErrorResponse::NotFound("Message is unavailable.".to_string()))?;
    let is_sender = message.sender_id == Some(auth_user.user_id);
    let is_administrator = message.actor_role == super::ROLE_ADMIN;
    if !is_sender && !is_administrator {
        return Err(ErrorResponse::Forbidden(
            "Only the sender or a room administrator can delete this message.".to_string(),
        ));
    }
    if message.deleted_at.is_some() {
        let view = load_message_view(
            &state,
            &mut transaction,
            room_id,
            message_id,
            auth_user.user_id,
        )
        .await?
        .ok_or_else(|| ErrorResponse::NotFound("Message is unavailable.".to_string()))?;
        transaction.commit().await?;
        return Ok(StandardResponse::success(
            StatusCode::OK,
            "Message already deleted.".to_string(),
            view,
        ));
    }
    if is_sender && !is_administrator {
        let payload = load_message_payload(&state, room_id, message_id, &message).await?;
        if payload.system_event.is_some() {
            return Err(ErrorResponse::Forbidden(
                "Only room administrators can delete system messages.".to_string(),
            ));
        }
    }

    let sequence = allocate_room_change_sequence(&mut transaction, room_id).await?;
    let removed_file_hashes: Vec<String> = sqlx::query_scalar(
        "DELETE FROM file_attachments WHERE message_id = $1 RETURNING content_hash",
    )
    .bind(message_id)
    .fetch_all(&mut *transaction)
    .await?;
    sqlx::query("DELETE FROM message_reactions WHERE message_id = $1")
        .bind(message_id)
        .execute(&mut *transaction)
        .await?;
    sqlx::query("DELETE FROM message_revisions WHERE message_id = $1")
        .bind(message_id)
        .execute(&mut *transaction)
        .await?;
    sqlx::query(
        "UPDATE messages SET content = NULL, encrypted_content = NULL, managed_payload = NULL,
                system_event = NULL, quote = NULL, sticker_kind = NULL,
                sticker_position = NULL, sticker_emoji = NULL, deleted_at = $2, deleted_by = $3,
                deleted_by_username = $4, last_change_sequence = $5
         WHERE id = $1",
    )
    .bind(message_id)
    .bind(Utc::now())
    .bind(auth_user.user_id)
    .bind(&actor_username)
    .bind(sequence)
    .execute(&mut *transaction)
    .await?;
    let view = load_message_view(
        &state,
        &mut transaction,
        room_id,
        message_id,
        auth_user.user_id,
    )
    .await?
    .ok_or_else(|| ErrorResponse::NotFound("Message is unavailable.".to_string()))?;
    transaction.commit().await?;

    if let Err(error) = super::file::delete_unreferenced_files(&state, removed_file_hashes).await {
        tracing::warn!("Failed to clean up files after message deletion: {error}");
    }
    let mut broadcast_view = view.clone();
    if let Some(object) = broadcast_view.as_object_mut() {
        object.remove("reactions");
    }
    state.connection_manager.broadcast(
        room_id,
        &json!({"type": "message_deleted", "data": broadcast_view}).to_string(),
    );
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Message deleted successfully.".to_string(),
        view,
    ))
}

#[derive(Debug, Deserialize)]
pub struct GetMessageEditsQuery {
    pub limit: Option<i64>,
    pub before_revision: Option<i64>,
}

pub async fn get_message_edits(
    State(state): State<Arc<ServerState>>,
    Extension(auth_user): Extension<AuthenticatedUser>,
    Path((room_id, message_id)): Path<(Uuid, Uuid)>,
    Query(params): Query<GetMessageEditsQuery>,
) -> Result<StandardResponse, ErrorResponse> {
    let limit = params.limit.unwrap_or(50).min(100);
    if limit < 1 {
        return Err(ErrorResponse::Validation(
            "Revision page limit must be at least 1.".to_string(),
        ));
    }
    if let Some(before_revision) = params.before_revision
        && before_revision < 0
    {
        return Err(ErrorResponse::Validation(
            "The revision cursor cannot be negative.".to_string(),
        ));
    }
    find_room_by_id(&state.pool, room_id).await?;
    if !is_room_member(&state.pool, room_id, auth_user.user_id).await? {
        return Err(ErrorResponse::Forbidden(
            "You are not a member of this room.".to_string(),
        ));
    }
    let end_to_end: bool =
        sqlx::query_scalar("SELECT encryption_mode = 'end_to_end' FROM rooms WHERE id = $1")
            .bind(room_id)
            .fetch_one(&state.pool)
            .await?;
    if end_to_end {
        return Err(ErrorResponse::Conflict(
            "Edit history is not available in end-to-end encrypted rooms.".to_string(),
        ));
    }
    let current = sqlx::query(
        "SELECT messages.revision, messages.created_at, messages.edited_at, messages.content,
                messages.managed_payload, users.username AS sender_username
         FROM messages
         JOIN rooms ON rooms.id = messages.room_id
         JOIN room_members ON room_members.room_id = rooms.id AND room_members.user_id = $3
         LEFT JOIN messages AS sticker_target ON sticker_target.id = messages.sticker_target_id
         LEFT JOIN users ON users.id = messages.sender_id
         WHERE messages.id = $1 AND messages.room_id = $2
           AND messages.deleted_at IS NULL
           AND (rooms.history_visibility = 'all' OR
                (messages.created_at >= room_members.joined_at AND
                 (sticker_target.id IS NULL OR sticker_target.created_at >= room_members.joined_at)))
         LIMIT 1",
    )
    .bind(message_id)
    .bind(room_id)
    .bind(auth_user.user_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ErrorResponse::NotFound("Message history is unavailable.".to_string()))?;

    let current_revision: i64 = current.get("revision");
    let include_current = params.before_revision.is_none();
    let remaining = if include_current { limit - 1 } else { limit };
    let history_rows = sqlx::query(
        "SELECT message_revisions.revision, message_revisions.content,
                message_revisions.managed_payload, message_revisions.created_at,
                users.username AS editor_username
         FROM message_revisions
         LEFT JOIN users ON users.id = message_revisions.editor_id
         WHERE message_revisions.message_id = $1 AND message_revisions.revision < $2
         ORDER BY message_revisions.revision DESC
         LIMIT $3",
    )
    .bind(message_id)
    .bind(params.before_revision.unwrap_or(current_revision))
    .bind(remaining + 1)
    .fetch_all(&state.pool)
    .await?;
    let has_more = history_rows.len() as i64 > remaining;

    let mut revisions = Vec::new();
    if include_current {
        let content = reveal_message_content(
            &state,
            room_id,
            message_id,
            current.get("content"),
            current.get("managed_payload"),
        )
        .await?;
        let version_created_at = current
            .get::<Option<DateTime<Utc>>, _>("edited_at")
            .unwrap_or_else(|| current.get("created_at"));
        revisions.push(json!({
            "revision": current_revision,
            "content": content,
            "created_at": version_created_at.to_rfc3339(),
            "editor_username": current.get::<Option<String>, _>("sender_username"),
        }));
    }
    for row in history_rows.iter().take(remaining.max(0) as usize) {
        let content = reveal_message_content(
            &state,
            room_id,
            message_id,
            row.get("content"),
            row.get("managed_payload"),
        )
        .await?;
        revisions.push(json!({
            "revision": row.get::<i64, _>("revision"),
            "content": content,
            "created_at": row.get::<DateTime<Utc>, _>("created_at").to_rfc3339(),
            "editor_username": row.get::<Option<String>, _>("editor_username"),
        }));
    }
    let next_before_revision = if has_more {
        revisions
            .last()
            .and_then(|revision| revision.get("revision"))
            .and_then(Value::as_i64)
    } else {
        None
    };
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Message edits retrieved successfully.".to_string(),
        json!({
            "message_id": message_id,
            "revisions": revisions,
            "has_more": has_more,
            "next_before_revision": next_before_revision,
        }),
    ))
}

async fn reveal_message_content(
    state: &ServerState,
    room_id: Uuid,
    message_id: Uuid,
    content: Option<String>,
    managed_payload: Option<Vec<u8>>,
) -> Result<Option<String>, ErrorResponse> {
    if let Some(payload) = managed_payload {
        let payload: ProtectedMessage = managed::reveal(
            state,
            message_context(room_id, message_id),
            Some(payload),
            None,
        )
        .await?
        .ok_or_else(managed::integrity_failure)?;
        return Ok(payload.content);
    }
    Ok(content)
}
