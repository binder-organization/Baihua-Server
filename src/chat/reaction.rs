use super::emoji::{EMOJI, canonical};
use crate::ServerState;
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::common::extractor::JsonBody;
use crate::middleware::authenticate::AuthenticatedUser;
use axum::Extension;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reaction {
    emoji: String,
}

pub(super) async fn catalogue() -> StandardResponse {
    StandardResponse::success(
        StatusCode::OK,
        "Reaction emoji retrieved.".to_string(),
        json!({"unicode_version": "16.0", "emoji": EMOJI.lines().collect::<Vec<_>>()}),
    )
}

pub(super) async fn add(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path((room_id, message_id)): Path<(Uuid, Uuid)>,
    JsonBody(reaction): JsonBody<Reaction>,
) -> Result<StandardResponse, ErrorResponse> {
    change(&state, user.user_id, room_id, message_id, reaction, true).await
}

pub(super) async fn remove(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path((room_id, message_id)): Path<(Uuid, Uuid)>,
    JsonBody(reaction): JsonBody<Reaction>,
) -> Result<StandardResponse, ErrorResponse> {
    change(&state, user.user_id, room_id, message_id, reaction, false).await
}

async fn change(
    state: &ServerState,
    user_id: Uuid,
    room_id: Uuid,
    message_id: Uuid,
    reaction: Reaction,
    add: bool,
) -> Result<StandardResponse, ErrorResponse> {
    let emoji = canonical(&reaction.emoji)
        .ok_or_else(|| ErrorResponse::Validation("Unsupported reaction emoji.".to_string()))?;
    let mut transaction = state.pool.begin().await?;
    super::lock_plaintext_room_member(&mut transaction, room_id, user_id).await?;
    super::require_visible_message(&mut transaction, room_id, user_id, message_id).await?;

    let changed = if add {
        let (existing, count): (bool, i64) = sqlx::query_as(
            "SELECT COALESCE(bool_or(emoji = $3), false), count(*)
             FROM message_reactions WHERE message_id = $1 AND user_id = $2",
        )
        .bind(message_id)
        .bind(user_id)
        .bind(emoji)
        .fetch_one(&mut *transaction)
        .await?;
        if !existing && count >= 12 {
            return Err(ErrorResponse::Validation(
                "At most twelve reactions per user and message are allowed.".to_string(),
            ));
        }
        let capacity_reached: bool = sqlx::query_scalar(
            "SELECT count(DISTINCT emoji) >= 64 AND NOT COALESCE(bool_or(emoji = $2), false)
             FROM message_reactions WHERE message_id = $1",
        )
        .bind(message_id)
        .bind(emoji)
        .fetch_one(&mut *transaction)
        .await?;
        if capacity_reached {
            return Err(ErrorResponse::Validation(
                "At most sixty-four different reactions per message are allowed.".to_string(),
            ));
        }
        sqlx::query(
            "INSERT INTO message_reactions (message_id, user_id, emoji)
             VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(message_id)
        .bind(user_id)
        .bind(emoji)
        .execute(&mut *transaction)
        .await?
    } else {
        sqlx::query(
            "DELETE FROM message_reactions WHERE message_id = $1 AND user_id = $2 AND emoji = $3",
        )
        .bind(message_id)
        .bind(user_id)
        .bind(emoji)
        .execute(&mut *transaction)
        .await?
    };
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM message_reactions WHERE message_id = $1 AND emoji = $2",
    )
    .bind(message_id)
    .bind(emoji)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    if changed.rows_affected() > 0 {
        state.connection_manager.broadcast(
            room_id,
            &json!({
                "type": "message_reactions_changed",
                "data": {"room_id": room_id}
            })
            .to_string(),
        );
    }
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Reaction updated.".to_string(),
        json!({"message_id": message_id, "emoji": emoji, "count": count, "reacted_by_me": add}),
    ))
}
