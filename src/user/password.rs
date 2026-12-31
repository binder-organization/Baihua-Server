use super::email_verification::{build_message, finish_delivery, reserve_delivery, send_mail};
use crate::ServerState;
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::middleware::authenticate::AuthenticatedUser;
use crate::middleware::validate::SensitiveJson;
use crate::user::{
    hash_password, reject_blocklisted_password, validate_new_password, validate_password_length,
    verify_password,
};
use axum::Extension;
use axum::extract::{Query, State, rejection::QueryRejection};
use axum::http::StatusCode;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{Duration, Utc};
use rand::{TryRngCore, rngs::OsRng};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::sync::Arc;
use tracing::info;
use uuid::Uuid;

#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    pub old_password: crate::user::Password,
    pub new_password: crate::user::Password,
}

// Change the caller's password. The old password must be verified first so
// that a leaked token alone is not enough to take over the account.
pub async fn change_password(
    State(state): State<Arc<ServerState>>,
    Extension(auth_user): Extension<AuthenticatedUser>,
    SensitiveJson(request): SensitiveJson<ChangePasswordRequest>,
) -> Result<StandardResponse, ErrorResponse> {
    if request.old_password.is_empty() || request.new_password.is_empty() {
        return Err(ErrorResponse::Validation(
            "Old password and new password cannot be empty.".to_string(),
        ));
    }
    validate_password_length(&request.old_password)?;
    validate_new_password(&request.new_password)?;
    reject_blocklisted_password(&request.new_password, &state.password_blocklist)?;

    let stored_hash = sqlx::query("SELECT password FROM users WHERE id = $1")
        .bind(auth_user.user_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(ErrorResponse::NotFound("User not found.".to_string()))?
        .get::<String, _>("password");

    let attempt = state
        .password_attempts
        .begin(auth_user.user_id.to_string())?;
    let verified = verify_password(request.old_password, stored_hash.clone()).await?;
    attempt.complete(verified);
    if !verified {
        return Err(ErrorResponse::Authentication(
            "Old password is incorrect.".to_string(),
        ));
    }

    let new_hash = hash_password(request.new_password).await?;

    let mut transaction = state.pool.begin().await?;
    let current = sqlx::query("SELECT username, email, password, token_version, is_enabled, email_verified_at FROM users WHERE id = $1 FOR UPDATE")
        .bind(auth_user.user_id).fetch_optional(&mut *transaction).await?
        .ok_or_else(|| ErrorResponse::Authentication("Credentials changed. Log in again.".to_string()))?;
    if current.get::<String, _>("password") != stored_hash
        || current.get::<i64, _>("token_version") != auth_user.token_version
        || !current.get::<bool, _>("is_enabled")
        || current
            .get::<Option<chrono::DateTime<Utc>>, _>("email_verified_at")
            .is_none()
    {
        return Err(ErrorResponse::Authentication(
            "Credentials changed. Log in again.".to_string(),
        ));
    }
    auth_user.require_active_session(&mut *transaction).await?;
    let username: String = current.get("username");
    let email: String = current.get("email");
    let delivery = reserve_delivery(&state, &mut transaction, auth_user.user_id, &email).await?;
    let mut token = [0_u8; 32];
    OsRng.try_fill_bytes(&mut token).map_err(|_| {
        ErrorResponse::InternalError("Failed to generate a password change token.".to_string())
    })?;
    let token_hash = Sha256::digest(token);
    let encoded_token = URL_SAFE_NO_PAD.encode(token);
    let configuration = &state.configuration.email_verification;
    let expiration =
        Utc::now() + Duration::minutes(i64::from(configuration.token_lifetime_minutes));
    let link = format!(
        "{}/api/v1/user/confirm-password-change?token={}",
        configuration.verification_url.trim_end_matches('/'),
        encoded_token
    );
    let content = format!(
        "Hello {username},\n\nConfirm your requested password change with this link: {link}\n\nYour client must explicitly confirm the change after opening the link. It expires in {} minutes. If you did not request a password change, ignore this email.",
        configuration.token_lifetime_minutes
    );
    let message = build_message(
        configuration,
        &email,
        "Confirm your password change",
        content,
    )?;
    sqlx::query("INSERT INTO password_change_requests (user_id, token_hash, new_password_hash, session_id, token_version, expires_at) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (user_id) DO UPDATE SET token_hash = excluded.token_hash, new_password_hash = excluded.new_password_hash, session_id = excluded.session_id, token_version = excluded.token_version, expires_at = excluded.expires_at")
        .bind(auth_user.user_id).bind(token_hash.as_slice()).bind(new_hash).bind(auth_user.session_id).bind(auth_user.token_version).bind(expiration)
        .execute(&mut *transaction).await?;
    transaction.commit().await?;
    let user_identifier = auth_user.user_id;
    // Delivery and cleanup must survive a disconnected request.
    tokio::spawn(async move {
        let result = send_mail(&state, message).await;
        let mut transaction = state.pool.begin().await?;
        sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
            .bind(user_identifier)
            .fetch_optional(&mut *transaction)
            .await?;
        if result.is_err() {
            sqlx::query(
                "DELETE FROM password_change_requests WHERE user_id = $1 AND token_hash = $2",
            )
            .bind(user_identifier)
            .bind(token_hash.as_slice())
            .execute(&mut *transaction)
            .await?;
        }
        finish_delivery(&mut transaction, delivery, result.is_ok()).await?;
        transaction.commit().await?;
        result
    })
    .await
    .map_err(|_| {
        ErrorResponse::ServiceUnavailable("Email delivery is temporarily unavailable.".to_string())
    })??;

    Ok(StandardResponse::success(
        StatusCode::ACCEPTED,
        "Confirm your password change using the verification email.".to_string(),
        json!({"expires_at": expiration}),
    ))
}

#[derive(Deserialize)]
pub struct PasswordChangeConfirmation {
    token: crate::user::Password,
}

fn confirmation_hash(token: &str) -> Result<[u8; 32], ErrorResponse> {
    if token.len() != 43 {
        return Err(invalid_confirmation());
    }
    let decoded_token = URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| invalid_confirmation())?;
    if decoded_token.len() != 32 {
        return Err(invalid_confirmation());
    }
    Ok(Sha256::digest(decoded_token).into())
}

fn invalid_confirmation() -> ErrorResponse {
    ErrorResponse::Validation(
        "Password change link has expired, was used, or is invalid.".to_string(),
    )
}

pub async fn inspect_password_change(
    State(state): State<Arc<ServerState>>,
    request: Result<Query<PasswordChangeConfirmation>, QueryRejection>,
) -> Result<StandardResponse, ErrorResponse> {
    let Query(request) = request.map_err(|_| invalid_confirmation())?;
    let token_hash = confirmation_hash(&request.token)?;
    let expiration: chrono::DateTime<Utc> = sqlx::query_scalar("SELECT requests.expires_at FROM password_change_requests AS requests JOIN users ON users.id = requests.user_id JOIN user_sessions AS sessions ON sessions.id = requests.session_id AND sessions.user_id = requests.user_id AND sessions.expires_at > clock_timestamp() AND sessions.idle_expires_at > clock_timestamp() AND sessions.revoked_at IS NULL AND EXISTS(SELECT 1 FROM login_devices WHERE id = sessions.device_id AND revoked_at IS NULL) WHERE requests.token_hash = $1 AND requests.expires_at > now() AND requests.token_version = users.token_version AND users.is_enabled AND users.email_verified_at IS NOT NULL")
        .bind(token_hash.as_slice()).fetch_optional(&state.pool).await?.ok_or_else(invalid_confirmation)?;
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Password change is awaiting confirmation.".to_string(),
        json!({"expires_at": expiration}),
    ))
}

pub async fn confirm_password_change(
    State(state): State<Arc<ServerState>>,
    SensitiveJson(request): SensitiveJson<PasswordChangeConfirmation>,
) -> Result<StandardResponse, ErrorResponse> {
    let token_hash = confirmation_hash(&request.token)?;
    let mut transaction = state.pool.begin().await?;
    let user_identifier: Uuid =
        sqlx::query_scalar("SELECT user_id FROM password_change_requests WHERE token_hash = $1")
            .bind(token_hash.as_slice())
            .fetch_optional(&mut *transaction)
            .await?
            .ok_or_else(invalid_confirmation)?;
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(user_identifier)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or_else(invalid_confirmation)?;
    let pending = sqlx::query("SELECT requests.new_password_hash, requests.token_version FROM password_change_requests AS requests JOIN user_sessions AS sessions ON sessions.id = requests.session_id AND sessions.user_id = requests.user_id AND sessions.expires_at > clock_timestamp() AND sessions.idle_expires_at > clock_timestamp() AND sessions.revoked_at IS NULL AND EXISTS(SELECT 1 FROM login_devices WHERE id = sessions.device_id AND revoked_at IS NULL) WHERE requests.user_id = $1 AND requests.token_hash = $2 AND requests.expires_at > now() FOR UPDATE OF requests")
        .bind(user_identifier).bind(token_hash.as_slice()).fetch_optional(&mut *transaction).await?.ok_or_else(invalid_confirmation)?;
    let updated = sqlx::query("UPDATE users SET password = $1, token_version = token_version + 1 WHERE id = $2 AND token_version = $3 AND is_enabled AND email_verified_at IS NOT NULL")
        .bind(pending.get::<String, _>("new_password_hash")).bind(user_identifier).bind(pending.get::<i64, _>("token_version"))
        .execute(&mut *transaction).await?;
    if updated.rows_affected() != 1 {
        return Err(invalid_confirmation());
    }
    transaction.commit().await?;
    state
        .connection_manager
        .revoke_user_connections(user_identifier);
    info!(user_identifier = %user_identifier, "Password changed after email confirmation.");
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Password changed successfully.".to_string(),
        json!(null),
    ))
}
