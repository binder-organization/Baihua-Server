use crate::ServerState;
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::middleware::authenticate::AuthenticatedUser;
use axum::Extension;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::json;
use sqlx::{Executor, Postgres, Row, Transaction};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Serialize)]
pub(crate) struct UserSession {
    pub id: Uuid,
    pub device_name: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub current: bool,
}

pub(crate) fn validate_device_name(
    device_name: Option<String>,
) -> Result<Option<String>, ErrorResponse> {
    if let Some(name) = &device_name
        && (name.trim().is_empty()
            || name.chars().count() > 100
            || name.chars().any(char::is_control))
    {
        return Err(ErrorResponse::Validation(
            "Device name must contain 1 to 100 characters without control characters.".to_string(),
        ));
    }
    Ok(device_name)
}

fn expired_session() -> ErrorResponse {
    ErrorResponse::Authentication("Session expired. Please log in again.".to_string())
}

pub(crate) async fn require_active_session<'executor>(
    executor: impl Executor<'executor, Database = Postgres>,
    user_identifier: Uuid,
    session_identifier: Uuid,
    token_version: i64,
) -> Result<(), ErrorResponse> {
    let active: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM user_sessions AS sessions JOIN users ON users.id = sessions.user_id WHERE sessions.id = $1 AND sessions.user_id = $2 AND sessions.expires_at > clock_timestamp() AND users.token_version = $3 AND users.is_enabled AND users.email_verified_at IS NOT NULL)")
        .bind(session_identifier).bind(user_identifier).bind(token_version).fetch_one(executor).await?;
    if !active {
        return Err(expired_session());
    }
    Ok(())
}

pub(crate) async fn lock_account_session(
    transaction: &mut Transaction<'_, Postgres>,
    authenticated_user: &AuthenticatedUser,
) -> Result<(), ErrorResponse> {
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(authenticated_user.user_id)
        .fetch_optional(&mut **transaction)
        .await?
        .ok_or_else(expired_session)?;
    authenticated_user
        .require_active_session(&mut **transaction)
        .await
}

pub async fn list_sessions(
    State(state): State<Arc<ServerState>>,
    Extension(authenticated_user): Extension<AuthenticatedUser>,
) -> Result<StandardResponse, ErrorResponse> {
    let rows = sqlx::query("SELECT id, device_name, created_at, expires_at FROM user_sessions WHERE user_id = $1 AND expires_at > now() ORDER BY created_at DESC, id DESC")
        .bind(authenticated_user.user_id).fetch_all(&state.pool).await?;
    let sessions: Vec<UserSession> = rows
        .into_iter()
        .map(|row| {
            let identifier: Uuid = row.get("id");
            UserSession {
                id: identifier,
                device_name: row.get("device_name"),
                created_at: row.get("created_at"),
                expires_at: row.get("expires_at"),
                current: identifier == authenticated_user.session_id,
            }
        })
        .collect();
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Sessions retrieved successfully.".to_string(),
        json!({"sessions": sessions}),
    ))
}

pub async fn revoke_session(
    State(state): State<Arc<ServerState>>,
    Extension(authenticated_user): Extension<AuthenticatedUser>,
    Path(session_identifier): Path<String>,
) -> Result<StandardResponse, ErrorResponse> {
    let session_identifier = Uuid::parse_str(&session_identifier)
        .map_err(|_| ErrorResponse::Validation("Invalid session identifier.".to_string()))?;
    let mut transaction = state.pool.begin().await?;
    lock_account_session(&mut transaction, &authenticated_user).await?;
    let deleted = sqlx::query(
        "DELETE FROM user_sessions WHERE id = $1 AND user_id = $2 AND expires_at > now()",
    )
    .bind(session_identifier)
    .bind(authenticated_user.user_id)
    .execute(&mut *transaction)
    .await?;
    if deleted.rows_affected() != 1 {
        return Err(ErrorResponse::NotFound(
            "Session not found or expired.".to_string(),
        ));
    }
    transaction.commit().await?;
    state
        .connection_manager
        .revoke_session_connections(session_identifier);
    tracing::info!(user_identifier = %authenticated_user.user_id, %session_identifier, "User session revoked.");
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Session revoked successfully.".to_string(),
        json!(null),
    ))
}
