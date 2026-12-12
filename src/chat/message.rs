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
                octet_length(messages.encrypted_content) AS ciphertext_byte_count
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
        // Clients check the actual character count after decrypting an encrypted source.
        let maximum = source
            .get::<Option<i32>, _>("character_count")
            .or_else(|| source.get("ciphertext_byte_count"))
            .unwrap_or_default() as u32;
        if range.start >= range.end || range.end > maximum {
            return Err(ErrorResponse::Validation(
                "Quoted text range is invalid for this message.".to_string(),
            ));
        }
    }
    Ok(())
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

    // Keep cursor order stable when multiple messages have the same timestamp.
    let (comparison, order) = if params.after.is_some() {
        (">", "ASC")
    } else {
        ("<", "DESC")
    };
    let rows = sqlx::query(&format!(
        "SELECT messages.id, messages.room_id, users.username AS sender_username,
                (messages.encrypted_content IS NOT NULL OR COALESCE(file_attachments.encrypted, false)) AS encrypted_message,
                CASE WHEN messages.encrypted_content IS NOT NULL
                     THEN encode(messages.encrypted_content, 'base64') ELSE messages.content END AS content,
                messages.created_at, messages.system_event, messages.sticker_kind,
                messages.sticker_target_id, messages.sticker_position, messages.sticker_emoji, file_attachments.content_hash,
                file_attachments.original_name, file_attachments.media_type, file_attachments.byte_size,
                file_attachments.encrypted, file_attachments.encrypted_metadata,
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
         WHERE messages.room_id = $1 AND (rooms.history_visibility = 'all' OR
               (messages.created_at >= room_members.joined_at AND
                (sticker_target.id IS NULL OR sticker_target.created_at >= room_members.joined_at)))
           AND ($3::UUID IS NULL OR (messages.created_at, messages.id) {comparison}
               (SELECT created_at, id FROM messages WHERE id = $3 AND room_id = $1))
           AND ($5::UUID IS NULL OR messages.id = $5)
         ORDER BY messages.created_at {order}, messages.id {order} LIMIT $4",
    )).bind(room_id).bind(auth_user.user_id).bind(params.before.or(params.after))
        .bind(limit + 1).bind(params.message_id).fetch_all(&state.pool).await?;

    let has_more = rows.len() > limit as usize;
    let visible = rows.iter().take(limit as usize);
    let message_ids: Vec<Uuid> = visible.clone().map(|row| row.get("id")).collect();
    let reaction_rows: Vec<(Uuid, String, i64, bool)> = sqlx::query_as(
        "SELECT message_id, emoji, count(*), bool_or(user_id = $2)
         FROM message_reactions WHERE message_id = ANY($1)
         GROUP BY message_id, emoji ORDER BY message_id, count(*) DESC, emoji",
    )
    .bind(&message_ids)
    .bind(auth_user.user_id)
    .fetch_all(&state.pool)
    .await?;
    let mut reactions: std::collections::HashMap<Uuid, Vec<Value>> =
        std::collections::HashMap::new();
    for (message_id, emoji, count, reacted_by_me) in reaction_rows {
        reactions.entry(message_id).or_default().push(json!({
            "emoji": emoji, "count": count, "reacted_by_me": reacted_by_me,
        }));
    }

    let messages: Vec<serde_json::Value> = visible
        .map(|row| {
            let message_id = row.get::<Uuid, _>("id");
            let sticker = row.get::<Option<String>, _>("sticker_kind").map(|kind| json!({
                "kind": kind,
                "target_message_id": row.get::<Option<Uuid>, _>("sticker_target_id"),
                "position": row.get::<Option<Value>, _>("sticker_position"),
                "emoji": row.get::<Option<String>, _>("sticker_emoji"),
            }));
            let system_event = row.get::<Option<serde_json::Value>, _>("system_event");
            let content_key = if row.get::<bool, _>("encrypted_message") {
                "ciphertext"
            } else {
                "content"
            };
            let file = row.get::<Option<String>, _>("content_hash").map(|hash| json!({
                "sha256": hash.trim(),
                "name": row.get::<String, _>("original_name"),
                "media_type": row.get::<String, _>("media_type"),
                "byte_size": row.get::<i64, _>("byte_size"),
                "encrypted": row.get::<bool, _>("encrypted"),
                "encrypted_metadata": row.get::<Option<String>, _>("encrypted_metadata"),
                "download_url": format!("/api/v1/chat/rooms/{room_id}/files/{}", row.get::<Uuid, _>("id")),
            }));
            json!({
                "id": row.get::<Uuid, _>("id"),
                "room_id": row.get::<Uuid, _>("room_id"),
                "sender_username": row.get::<Option<String>, _>("sender_username"),
                content_key: row.get::<Option<String>, _>("content"),
                "file": file,
                "sticker": sticker,
                "reactions": reactions.remove(&message_id).unwrap_or_default(),
                "system_event": system_event,
                "quote": row.get::<Option<Value>, _>("quote"),
                "created_at": row.get::<DateTime<Utc>, _>("created_at").to_rfc3339(),
            })
        })
        .collect();

    let next_cursor = if has_more {
        let last_idx = (limit as usize).saturating_sub(1);
        rows.get(last_idx).map(|row| row.get::<Uuid, _>("id"))
    } else {
        None
    };

    Ok(StandardResponse::success(
        StatusCode::OK,
        "Messages retrieved successfully.".to_string(),
        json!({
            "messages": messages,
            "has_more": has_more,
            "next_cursor": next_cursor,
        }),
    ))
}
