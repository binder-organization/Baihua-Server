use super::emoji::{EMOJI, canonical};
use super::managed::{self, ObjectContext, VaultTransit, WrappedDataKey};
use crate::ServerState;
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::common::extractor::JsonBody;
use crate::middleware::authenticate::AuthenticatedUser;
use aws_lc_rs::hmac;
use axum::Extension;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};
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
    change(&state, &user, room_id, message_id, reaction, true).await
}

pub(super) async fn remove(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path((room_id, message_id)): Path<(Uuid, Uuid)>,
    JsonBody(reaction): JsonBody<Reaction>,
) -> Result<StandardResponse, ErrorResponse> {
    change(&state, &user, room_id, message_id, reaction, false).await
}

async fn change(
    state: &ServerState,
    user: &AuthenticatedUser,
    room_id: Uuid,
    message_id: Uuid,
    reaction: Reaction,
    add: bool,
) -> Result<StandardResponse, ErrorResponse> {
    let user_id = user.user_id;
    let emoji = canonical(&reaction.emoji)
        .ok_or_else(|| ErrorResponse::Validation("Unsupported reaction emoji.".to_string()))?;
    let mut transaction = state.pool.begin().await?;
    super::lock_plaintext_room_member(&mut transaction, room_id, user_id).await?;
    user.require_active_session(&mut *transaction).await?;
    super::require_visible_message(&mut transaction, room_id, user_id, message_id).await?;
    let vault = managed::room_vault(state, &mut transaction, room_id).await?;
    let has_index_key: bool =
        sqlx::query_scalar("SELECT managed_reaction_key IS NOT NULL FROM rooms WHERE id = $1")
            .bind(room_id)
            .fetch_one(&mut *transaction)
            .await?;
    let index_key = if has_index_key {
        Some(load_index_key(managed::vault(state)?, &mut transaction, room_id).await?)
    } else {
        None
    };
    let indexed_emoji = index_key
        .as_ref()
        .map_or_else(|| emoji.to_string(), |key| index_emoji(key, emoji));

    let changed = if add {
        let (existing, count): (bool, i64) = sqlx::query_as(
            "SELECT COALESCE(bool_or(emoji IN ($3, $4)), false), count(*)
             FROM message_reactions WHERE message_id = $1 AND user_id = $2",
        )
        .bind(message_id)
        .bind(user_id)
        .bind(emoji)
        .bind(&indexed_emoji)
        .fetch_one(&mut *transaction)
        .await?;
        if !existing && count >= 12 {
            return Err(ErrorResponse::Validation(
                "At most twelve reactions per user and message are allowed.".to_string(),
            ));
        }
        if !existing {
            let keys: Vec<(String, bool)> = sqlx::query_as(
                "SELECT DISTINCT emoji, managed_emoji IS NOT NULL FROM message_reactions WHERE message_id = $1",
            )
            .bind(message_id)
            .fetch_all(&mut *transaction)
            .await?;
            let keys: std::collections::HashSet<_> = keys
                .into_iter()
                .map(|(value, protected)| {
                    if let Some(key) = &index_key
                        && !protected
                    {
                        return index_emoji(key, &value);
                    }
                    value
                })
                .collect();
            if keys.len() >= 64 && !keys.contains(&indexed_emoji) {
                return Err(ErrorResponse::Validation(
                    "At most sixty-four different reactions per message are allowed.".to_string(),
                ));
            }
            let envelope = if let Some(vault) = vault {
                Some(
                    vault
                        .seal(
                            reaction_context(room_id, message_id, user_id, &indexed_emoji),
                            &emoji,
                        )
                        .await?,
                )
            } else {
                None
            };
            sqlx::query(
                "INSERT INTO message_reactions (message_id, user_id, emoji, managed_emoji)
                 VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
            )
            .bind(message_id)
            .bind(user_id)
            .bind(if vault.is_some() {
                indexed_emoji.as_str()
            } else {
                emoji
            })
            .bind(envelope)
            .execute(&mut *transaction)
            .await?
            .rows_affected()
        } else {
            0
        }
    } else {
        sqlx::query(
            "DELETE FROM message_reactions WHERE message_id = $1 AND user_id = $2 AND emoji IN ($3, $4)",
        ).bind(message_id).bind(user_id).bind(emoji).bind(&indexed_emoji)
            .execute(&mut *transaction).await?.rows_affected()
    };
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM message_reactions WHERE message_id = $1 AND emoji IN ($2, $3)",
    )
    .bind(message_id)
    .bind(emoji)
    .bind(&indexed_emoji)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    if changed > 0 {
        state.connection_manager.broadcast(
            room_id,
            &json!({
                "type": "message_reactions_changed",
                "data": {"room_id": room_id, "id": message_id}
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

pub(super) async fn load_index_key(
    vault: &VaultTransit,
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
) -> Result<hmac::Key, ErrorResponse> {
    let wrapped: sqlx::types::Json<WrappedDataKey> =
        sqlx::query_scalar("SELECT managed_reaction_key FROM rooms WHERE id = $1")
            .bind(room_id)
            .fetch_one(&mut **transaction)
            .await?;
    let bytes = vault
        .open_data_key(managed::reaction_key_context(room_id), &wrapped.0)
        .await?;
    Ok(hmac::Key::new(hmac::HMAC_SHA256, &bytes))
}

pub(super) fn index_emoji(key: &hmac::Key, emoji: &str) -> String {
    hmac::sign(key, emoji.as_bytes())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(super) fn reaction_context(
    room_id: Uuid,
    message_id: Uuid,
    user_id: Uuid,
    indexed_emoji: &str,
) -> ObjectContext {
    let mut identity = Sha256::new();
    identity.update(message_id.as_bytes());
    identity.update(user_id.as_bytes());
    identity.update(indexed_emoji.as_bytes());
    let mut identifier = [0_u8; 16];
    identifier.copy_from_slice(&identity.finalize()[..16]);
    ObjectContext {
        scope: room_id,
        object: Uuid::from_bytes(identifier),
        kind: "reaction",
    }
}
