use crate::ServerState;
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::middleware::authenticate::AuthenticatedUser;
use crate::middleware::validate::SensitiveJson;
use crate::user::verify_password;
use axum::Extension;
use axum::extract::State;
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;
use std::collections::HashMap;
use std::sync::Arc;
use tracing::{info, warn};
use uuid::Uuid;

#[derive(Deserialize)]
pub struct DeleteAccountRequest {
    pub password: crate::user::Password,
    #[serde(default)]
    room_successors: HashMap<Uuid, String>,
}

pub async fn delete_account(
    State(state): State<Arc<ServerState>>,
    Extension(auth_user): Extension<AuthenticatedUser>,
    SensitiveJson(request): SensitiveJson<DeleteAccountRequest>,
) -> Result<StandardResponse, ErrorResponse> {
    if request.password.is_empty() {
        return Err(ErrorResponse::Validation(
            "Password cannot be empty.".to_string(),
        ));
    }

    let stored_hash = sqlx::query("SELECT password FROM users WHERE id = $1")
        .bind(auth_user.user_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(ErrorResponse::NotFound("User not found.".to_string()))?
        .get::<String, _>("password");

    let attempt = state
        .password_attempts
        .begin(auth_user.user_id.to_string())?;
    let verified = verify_password(request.password, stored_hash.clone()).await?;
    attempt.complete(verified);
    if !verified {
        return Err(ErrorResponse::Authentication(
            "Password is incorrect.".to_string(),
        ));
    }

    let mut transaction = state.pool.begin().await?;
    let account = sqlx::query(
        "SELECT avatar, password, token_version, is_enabled FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(auth_user.user_id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| ErrorResponse::NotFound("User not found.".to_string()))?;
    if account.get::<String, _>("password") != stored_hash
        || account.get::<i64, _>("token_version") != auth_user.token_version
        || !account.get::<bool, _>("is_enabled")
    {
        return Err(ErrorResponse::Authentication(
            "Credentials changed. Reauthenticate and retry.".to_string(),
        ));
    }
    auth_user.require_active_session(&mut *transaction).await?;
    let previous_avatar: Option<String> = account.get("avatar");
    let old_filename = previous_avatar
        .as_deref()
        .and_then(|avatar| avatar.strip_prefix("/static/avatars/"))
        .map(str::to_string);

    // Lock rooms in a consistent order before changing any memberships.
    let room_ids = sqlx::query_scalar::<_, Uuid>(
        "SELECT rooms.id FROM rooms JOIN room_members ON room_members.room_id = rooms.id
         WHERE room_members.user_id = $1 ORDER BY rooms.id FOR UPDATE OF rooms",
    )
    .bind(auth_user.user_id)
    .fetch_all(&mut *transaction)
    .await?;
    let mut departures = Vec::with_capacity(room_ids.len());
    for room_id in room_ids {
        let departure = crate::chat::member::depart_room(
            &state,
            &mut transaction,
            room_id,
            auth_user.user_id,
            request.room_successors.get(&room_id).map(String::as_str),
        )
        .await?;
        departures.push(departure);
    }

    let sticker_hashes = sqlx::query_scalar(
        "SELECT content_hash FROM saved_stickers WHERE user_id = $1 AND content_hash IS NOT NULL",
    )
    .bind(auth_user.user_id)
    .fetch_all(&mut *transaction)
    .await?;
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(auth_user.user_id)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    state
        .connection_manager
        .revoke_user_connections(auth_user.user_id);
    for departure in departures {
        departure.publish(&state).await;
    }
    if let Err(error) = crate::chat::file::delete_unreferenced_files(&state, sticker_hashes).await {
        warn!("Failed to clean up stickers for deleted account: {error}");
    }
    if let Some(old_filename) = old_filename
        && let Err(err) = tokio::fs::remove_file(state.avatars_directory.join(&old_filename)).await
    {
        warn!(
            "Failed to delete the avatar file '{}' of the deleted user: {}.",
            old_filename, err
        );
    }

    info!("User {} deleted its account.", auth_user.user_id);

    Ok(StandardResponse::success(
        StatusCode::OK,
        "Account deleted successfully.".to_string(),
        json!(null),
    ))
}
