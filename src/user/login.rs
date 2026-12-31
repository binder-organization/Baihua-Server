use super::session::{
    UserSession, browser_origin, issue_pair, session_response, validate_device_name,
};
use crate::ServerState;
use crate::common::error::ErrorResponse;
use crate::middleware::rate_limit::ClientAddress;
use crate::middleware::validate::SensitiveJson;
use crate::user::{
    LoginIdentifier, UserLogin, find_user_with_password, hash_password_with_parameters,
    password_upgrade_parameters, validate_password_length, verify_password,
};
use axum::Extension;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::sync::Arc;
use tracing::{info, warn};
use uuid::Uuid;

pub async fn login(
    State(state): State<Arc<ServerState>>,
    Extension(source): Extension<ClientAddress>,
    headers: HeaderMap,
    SensitiveJson(user_login): SensitiveJson<UserLogin>,
) -> Result<Response, ErrorResponse> {
    let transport = user_login
        .credential_transport
        .as_deref()
        .unwrap_or("native");
    match transport {
        "browser" => browser_origin(&state, &headers)?,
        "native" => {}
        _ => {
            return Err(ErrorResponse::Validation(
                "Invalid credential transport.".to_string(),
            ));
        }
    };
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
    sqlx::query("SELECT id FROM users WHERE id = $1 AND token_version = $2 AND is_enabled AND email_verified_at IS NOT NULL AND password = $3 FOR UPDATE")
        .bind(user.id).bind(user.token_version).bind(&password_hash).fetch_optional(&mut *transaction).await?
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
    let created_at: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *transaction)
        .await?;
    let configuration = &state.configuration.user;
    let expires_at =
        created_at + Duration::seconds(configuration.session_absolute_lifetime_seconds.into());
    let idle_expires_at = expires_at
        .min(created_at + Duration::seconds(configuration.session_idle_lifetime_seconds.into()));
    let mut replaced_sessions = Vec::new();
    let device_identifier = if let Some(device_identifier) = user_login.device_id {
        if user_login.replace_oldest_device {
            return Err(ErrorResponse::Validation(
                "Replacement requires a new device.".to_string(),
            ));
        }
        let result = sqlx::query("UPDATE login_devices SET display_name = COALESCE($3, display_name), last_seen_at = GREATEST($4, created_at, last_seen_at) WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL")
            .bind(device_identifier).bind(user.id).bind(&device_name).bind(created_at).execute(&mut *transaction).await?;
        if result.rows_affected() != 1 {
            return Err(ErrorResponse::NotFound("Device not found.".to_string()));
        }
        replaced_sessions = sqlx::query_scalar("UPDATE user_sessions SET revoked_at = GREATEST($2, created_at, last_used_at), revocation_reason = CASE WHEN expires_at <= $2 OR idle_expires_at <= $2 THEN 'expired' ELSE 'replaced' END WHERE device_id = $1 AND revoked_at IS NULL RETURNING id")
            .bind(device_identifier).bind(created_at).fetch_all(&mut *transaction).await?;
        device_identifier
    } else {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM login_devices WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user.id)
        .fetch_one(&mut *transaction)
        .await?;
        if count >= i64::from(configuration.maximum_login_devices) {
            if !user_login.replace_oldest_device {
                return Err(ErrorResponse::SessionConflict("DEVICE_LIMIT_REACHED"));
            }
            let oldest: Uuid = sqlx::query_scalar("SELECT devices.id FROM login_devices devices WHERE devices.user_id = $1 AND devices.revoked_at IS NULL ORDER BY EXISTS(SELECT 1 FROM user_sessions sessions WHERE sessions.device_id = devices.id AND sessions.revoked_at IS NULL AND sessions.expires_at > $2 AND sessions.idle_expires_at > $2), devices.last_seen_at, devices.id LIMIT 1")
                .bind(user.id).bind(created_at).fetch_one(&mut *transaction).await?;
            sqlx::query("UPDATE login_devices SET revoked_at = GREATEST($2, created_at, last_seen_at) WHERE id = $1")
                .bind(oldest)
                .bind(created_at)
                .execute(&mut *transaction)
                .await?;
            replaced_sessions = sqlx::query_scalar("UPDATE user_sessions SET revoked_at = GREATEST($2, created_at, last_used_at), revocation_reason = 'device_revoked' WHERE device_id = $1 AND revoked_at IS NULL RETURNING id")
                .bind(oldest).bind(created_at).fetch_all(&mut *transaction).await?;
        } else if user_login.replace_oldest_device {
            return Err(ErrorResponse::Validation(
                "Device limit has not been reached.".to_string(),
            ));
        }
        let device_identifier = Uuid::now_v7();
        sqlx::query("INSERT INTO login_devices (id,user_id,display_name,created_at,last_seen_at) VALUES ($1,$2,$3,$4,$4)")
            .bind(device_identifier).bind(user.id).bind(device_name).bind(created_at).execute(&mut *transaction).await?;
        device_identifier
    };
    let device = sqlx::query(
        "SELECT display_name, created_at, last_seen_at FROM login_devices WHERE id = $1",
    )
    .bind(device_identifier)
    .fetch_one(&mut *transaction)
    .await?;
    let session = UserSession {
        id: Uuid::now_v7(),
        device_id: device_identifier,
        device_name: device.get("display_name"),
        created_at,
        last_used_at: created_at,
        idle_expires_at,
        expires_at,
        current: true,
    };
    sqlx::query("INSERT INTO user_sessions (id,user_id,device_id,token_version,credential_transport,created_at,last_used_at,idle_expires_at,expires_at) VALUES ($1,$2,$3,$4,$5,$6,$6,$7,$8)")
        .bind(session.id).bind(user.id).bind(device_identifier).bind(user.token_version).bind(transport).bind(created_at).bind(idle_expires_at).bind(expires_at).execute(&mut *transaction).await?;
    let pair = issue_pair(&state, &mut transaction, &session, 0, Uuid::now_v7()).await?;
    transaction.commit().await?;
    for identifier in replaced_sessions {
        state
            .connection_manager
            .revoke_session_connections(identifier);
    }
    info!(user_identifier = %user.id, "User logged in.");
    let mut data = json!(pair);
    data["user"] = json!(user);
    data["session"] = json!(session);
    data["device"] = json!({"id": device_identifier, "device_name": session.device_name, "created_at": device.get::<DateTime<Utc>,_>("created_at"), "last_seen_at": device.get::<DateTime<Utc>,_>("last_seen_at"), "current": true, "active_session_count": 1});
    Ok(session_response(
        "User logged in successfully.",
        data,
        &pair,
        transport == "browser",
    ))
}
