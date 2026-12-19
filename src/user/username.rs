use crate::ServerState;
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::middleware::authenticate::AuthenticatedUser;
use crate::middleware::validate::SensitiveJson;
use crate::user::{normalize_username, username_write_error, verify_password};
use axum::Extension;
use axum::extract::State;
use axum::http::StatusCode;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;
use std::sync::Arc;

#[derive(Deserialize)]
pub struct ChangeUsernameRequest {
    pub username: String,
    pub password: crate::user::Password,
}

pub async fn change_username(
    State(state): State<Arc<ServerState>>,
    Extension(auth_user): Extension<AuthenticatedUser>,
    SensitiveJson(request): SensitiveJson<ChangeUsernameRequest>,
) -> Result<StandardResponse, ErrorResponse> {
    let username = normalize_username(&request.username)?;
    let row = sqlx::query("SELECT password FROM users WHERE id = $1")
        .bind(auth_user.user_id)
        .fetch_one(&state.pool)
        .await?;
    let stored_hash: String = row.get("password");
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

    // Serialize identity changes and recheck credentials after the password computation.
    let mut transaction = state.pool.begin().await?;
    let current = sqlx::query("SELECT username, password, username_changed_at, token_version FROM users WHERE id = $1 FOR UPDATE")
        .bind(auth_user.user_id).fetch_one(&mut *transaction).await?;
    if current.get::<String, _>("password") != stored_hash
        || current.get::<i64, _>("token_version") != auth_user.token_version
    {
        return Err(ErrorResponse::Authentication(
            "Credentials changed. Log in again.".to_string(),
        ));
    }
    auth_user.require_active_session(&mut *transaction).await?;
    if current.get::<String, _>("username") == username {
        return Err(ErrorResponse::Validation(
            "New username must differ from the current username.".to_string(),
        ));
    }
    if let Some(changed_at) = current.get::<Option<DateTime<Utc>>, _>("username_changed_at")
        && Utc::now() < changed_at + Duration::days(30)
    {
        return Err(ErrorResponse::Conflict(
            "Username can only be changed once every 30 days.".to_string(),
        ));
    }
    sqlx::query("UPDATE users SET username = $1, username_changed_at = now(), token_version = token_version + 1 WHERE id = $2")
        .bind(&username).bind(auth_user.user_id).execute(&mut *transaction).await.map_err(username_write_error)?;
    transaction.commit().await?;
    state
        .connection_manager
        .revoke_user_connections(auth_user.user_id);
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Username changed successfully. Log in again.".to_string(),
        json!({"username": username}),
    ))
}
