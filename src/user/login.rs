use super::session::{UserSession, validate_device_name};
use crate::ServerState;
use crate::authenticate::jsonwebtoken::generate_token;
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::middleware::rate_limit::ClientAddress;
use crate::middleware::validate::SensitiveJson;
use crate::user::{
    LoginIdentifier, UserLogin, find_user_with_password, hash_password_with_parameters,
    password_upgrade_parameters, validate_password_length, verify_password,
};
use axum::Extension;
use axum::extract::State;
use axum::http::StatusCode;
use chrono::{Duration, Utc};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tracing::{info, warn};
use uuid::Uuid;

pub async fn login(
    State(state): State<Arc<ServerState>>,
    Extension(source): Extension<ClientAddress>,
    SensitiveJson(user_login): SensitiveJson<UserLogin>,
) -> Result<StandardResponse, ErrorResponse> {
    let identifier = match (
        user_login
            .username
            .as_deref()
            .filter(|value| !value.is_empty()),
        user_login
            .email
            .as_deref()
            .filter(|value| !value.is_empty()),
    ) {
        (Some(username), None) => LoginIdentifier::Username(username),
        (None, Some(email)) => LoginIdentifier::Email(email),
        (None, None) => {
            return Err(ErrorResponse::Validation(
                "username or email is required.".to_string(),
            ));
        }
        (Some(_), Some(_)) => {
            return Err(ErrorResponse::Validation(
                "Provide either username or email.".to_string(),
            ));
        }
    };
    if user_login.password.is_empty() {
        return Err(ErrorResponse::Validation(
            "password is required.".to_string(),
        ));
    }
    validate_password_length(&user_login.password)?;
    let device_name = validate_device_name(user_login.device_name)?;
    let Some((user, password_hash)) = find_user_with_password(identifier, &state.pool).await?
    else {
        let normalized = match identifier {
            LoginIdentifier::Username(username) => {
                format!("username:{}", username.to_ascii_lowercase())
            }
            LoginIdentifier::Email(email) => format!("email:{}", email.to_lowercase()),
        };
        let identifier = format!("unknown:{:x}", Sha256::digest(normalized));
        let attempt = state.password_attempts.begin_unknown(identifier.clone())?;
        verify_password(
            user_login.password,
            state.invalid_account_password_hash.clone(),
        )
        .await?;
        attempt.complete(false);
        warn!(client_address = %source.0, identifier_digest = %identifier, "Login failed for an unknown account.");
        return Err(ErrorResponse::Authentication(
            "Invalid login credentials.".to_string(),
        ));
    };

    let attempt = state.password_attempts.begin(user.id.to_string())?;
    let verified = verify_password(user_login.password.clone(), password_hash.clone()).await?;
    attempt.complete(verified);
    if !verified {
        warn!(client_address = %source.0, user_identifier = %user.id, "Login password verification failed.");
        return Err(ErrorResponse::Authentication(
            "Invalid login credentials.".to_string(),
        ));
    }

    if !user.is_enabled {
        return Err(ErrorResponse::Authentication(
            "User account is disabled.".to_string(),
        ));
    }

    if user.email_verified_at.is_none() {
        return Err(ErrorResponse::Authentication(
            "Email address is not verified.".to_string(),
        ));
    }

    let upgraded_hash = if let Some(parameters) = password_upgrade_parameters(&password_hash)? {
        Some(hash_password_with_parameters(user_login.password, parameters).await?)
    } else {
        None
    };
    let mut transaction = state.pool.begin().await?;
    // Serialize new sessions with account-wide revocation.
    sqlx::query("SELECT id FROM users WHERE id = $1 AND token_version = $2 AND is_enabled AND email_verified_at IS NOT NULL FOR UPDATE")
        .bind(user.id).bind(user.token_version).fetch_optional(&mut *transaction).await?
        .ok_or_else(|| ErrorResponse::Authentication("Credentials changed. Log in again.".to_string()))?;
    if let Some(upgraded_hash) = upgraded_hash {
        // A concurrent password change must never be overwritten by a hash upgrade.
        sqlx::query(
            "UPDATE users SET password = $1 WHERE id = $2 AND password = $3 AND token_version = $4",
        )
        .bind(upgraded_hash)
        .bind(user.id)
        .bind(password_hash)
        .bind(user.token_version)
        .execute(&mut *transaction)
        .await?;
    }
    let created_at = Utc::now();
    let expires_at = created_at
        .checked_add_signed(Duration::hours(i64::from(
            state.configuration.user.jsonwebtoken_expiration_hours,
        )))
        .ok_or_else(|| {
            ErrorResponse::InternalError("Failed to calculate session expiration time.".to_string())
        })?;
    let session_identifier = Uuid::now_v7();
    let token = generate_token(
        &state.jwt_secret,
        user.id,
        user.token_version,
        session_identifier,
        created_at,
        expires_at,
    )?;
    sqlx::query("INSERT INTO user_sessions (id, user_id, device_name, created_at, expires_at) VALUES ($1, $2, $3, $4, $5)")
        .bind(session_identifier).bind(user.id).bind(&device_name).bind(created_at).bind(expires_at).execute(&mut *transaction).await?;
    transaction.commit().await?;
    let session = UserSession {
        id: session_identifier,
        device_name,
        created_at,
        expires_at,
        current: true,
    };

    info!(
        "User logged in: {}, id: {}.",
        user.username,
        user.id.to_string()
    );

    Ok(StandardResponse::success(
        StatusCode::OK,
        "User logged in successfully.".to_string(),
        json!({
            "token": token,
            "user": user,
            "session": session,
        }),
    ))
}
