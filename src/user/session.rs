use crate::ServerState;
use crate::authenticate::{
    SESSION_STATUS, check_session_status, credential_digest, generate_token,
};
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::middleware::authenticate::AuthenticatedUser;
use crate::middleware::validate::SensitiveJson;
use axum::Extension;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::Duration;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde::Serialize;
use serde_json::json;
use sqlx::{Postgres, Row, Transaction};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Serialize)]
pub(crate) struct UserSession {
    pub id: Uuid,
    pub device_id: Uuid,
    pub last_used_at: DateTime<Utc>,
    pub idle_expires_at: DateTime<Utc>,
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
    ErrorResponse::Credential("ACCESS_TOKEN_INVALID")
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
    let rows = sqlx::query("SELECT sessions.*, devices.display_name AS device_name FROM user_sessions sessions JOIN login_devices devices ON devices.id = sessions.device_id WHERE sessions.user_id = $1 AND sessions.revoked_at IS NULL AND devices.revoked_at IS NULL AND sessions.expires_at > now() AND sessions.idle_expires_at > now() ORDER BY sessions.created_at DESC, sessions.id DESC")
        .bind(authenticated_user.user_id).fetch_all(&state.pool).await?;
    let sessions: Vec<UserSession> = rows
        .into_iter()
        .map(|row| {
            let identifier: Uuid = row.get("id");
            UserSession {
                id: identifier,
                device_id: row.get("device_id"),
                last_used_at: row.get("last_used_at"),
                idle_expires_at: row.get("idle_expires_at"),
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
) -> Result<Response, ErrorResponse> {
    let session_identifier = Uuid::parse_str(&session_identifier)
        .map_err(|_| ErrorResponse::Validation("Invalid session identifier.".to_string()))?;
    let mut transaction = state.pool.begin().await?;
    lock_account_session(&mut transaction, &authenticated_user).await?;
    let deleted = sqlx::query(
        "UPDATE user_sessions SET revoked_at = GREATEST(clock_timestamp(), created_at, last_used_at), revocation_reason = 'session_revoked' WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > clock_timestamp() AND idle_expires_at > clock_timestamp()",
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
    let response = StandardResponse::success(
        StatusCode::OK,
        "Session revoked successfully.".to_string(),
        json!(null),
    )
    .into_response();
    Ok(
        if authenticated_user.session_id == session_identifier
            && authenticated_user.credential_transport == "browser"
        {
            clear_session_cookies(response)
        } else {
            response
        },
    )
}

#[derive(Serialize, Deserialize)]
pub(crate) struct TokenPair {
    pub token: String,
    pub access_token: String,
    pub access_token_expires_at: DateTime<Utc>,
    pub refresh_token: String,
    pub refresh_token_expires_at: DateTime<Utc>,
    pub refresh_generation: i64,
    pub session_expires_at: DateTime<Utc>,
}

pub(crate) async fn issue_pair(
    state: &ServerState,
    transaction: &mut Transaction<'_, Postgres>,
    session: &UserSession,
    generation: i64,
    refresh_identifier: Uuid,
) -> Result<TokenPair, ErrorResponse> {
    let (access_token, access_digest) = generate_token("bha_");
    let (refresh_token, refresh_digest) = generate_token("bhr_");
    let refresh_expiration = session.idle_expires_at.min(session.expires_at);
    let access_expiration = refresh_expiration.min(
        session.last_used_at
            + Duration::seconds(
                state
                    .configuration
                    .user
                    .access_token_lifetime_seconds
                    .into(),
            ),
    );
    sqlx::query("INSERT INTO session_access_tokens (id, session_id, token_digest, generation, created_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(Uuid::now_v7()).bind(session.id).bind(access_digest).bind(generation).bind(session.last_used_at).bind(access_expiration).execute(&mut **transaction).await?;
    sqlx::query("INSERT INTO session_refresh_tokens (id, session_id, token_digest, generation, created_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(refresh_identifier).bind(session.id).bind(refresh_digest).bind(generation).bind(session.last_used_at).bind(refresh_expiration).execute(&mut **transaction).await?;
    Ok(TokenPair {
        token: access_token.clone(),
        access_token,
        access_token_expires_at: access_expiration,
        refresh_token,
        refresh_token_expires_at: refresh_expiration,
        refresh_generation: generation,
        session_expires_at: session.expires_at,
    })
}

pub(crate) const REFRESH_COOKIE: &str = "__Secure-baihua-refresh-token";
pub(crate) const WEBSOCKET_COOKIE: &str = "__Secure-baihua-websocket-token";

pub(crate) fn cookie(
    headers: &HeaderMap,
    name: &str,
    invalid: &'static str,
) -> Result<Option<String>, ErrorResponse> {
    let mut values = headers
        .get_all("cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|part| part.trim().split_once('='))
        .filter(|(key, _)| *key == name);
    let value = values.next().map(|(_, value)| value.to_string());
    if values.next().is_some() {
        return Err(ErrorResponse::Credential(invalid));
    }
    Ok(value)
}

pub(crate) fn browser_origin(
    state: &ServerState,
    headers: &HeaderMap,
) -> Result<(), ErrorResponse> {
    let origin = headers.get("origin").and_then(|value| value.to_str().ok());
    if origin.is_none_or(|origin| {
        origin == "null"
            || origin.is_empty()
            || !state
                .configuration
                .websocket
                .allowed_origins
                .iter()
                .any(|allowed| allowed == origin)
    }) || headers
        .get("X-Baihua-Session-Request")
        .and_then(|value| value.to_str().ok())
        != Some("browser")
    {
        return Err(ErrorResponse::Forbidden(
            "Origin is not allowed.".to_string(),
        ));
    }
    Ok(())
}

fn set_cookie(response: &mut Response, name: &str, path: &str, token: &str, lifetime: i64) {
    let value = format!(
        "{name}={token}; Secure; HttpOnly; SameSite=Strict; Path={path}; Max-Age={}",
        lifetime.max(0)
    );
    if let Ok(value) = value.parse() {
        response.headers_mut().append("set-cookie", value);
    }
}

pub(crate) fn session_response(
    message: &str,
    mut data: serde_json::Value,
    pair: &TokenPair,
    browser: bool,
) -> Response {
    if browser {
        data.as_object_mut()
            .expect("Token response is an object")
            .remove("refresh_token");
    }
    let mut response =
        StandardResponse::success(StatusCode::OK, message.to_string(), data).into_response();
    response.headers_mut().insert(
        "cache-control",
        axum::http::HeaderValue::from_static("no-store"),
    );
    if browser {
        set_cookie(
            &mut response,
            REFRESH_COOKIE,
            "/api/v1/user/session/refresh",
            &pair.refresh_token,
            (pair.refresh_token_expires_at - Utc::now()).num_seconds(),
        );
        set_cookie(
            &mut response,
            WEBSOCKET_COOKIE,
            "/websocket",
            &pair.access_token,
            (pair.access_token_expires_at - Utc::now()).num_seconds(),
        );
    }
    response
}

pub(crate) fn clear_session_cookies(mut response: Response) -> Response {
    set_cookie(
        &mut response,
        REFRESH_COOKIE,
        "/api/v1/user/session/refresh",
        "",
        0,
    );
    set_cookie(&mut response, WEBSOCKET_COOKIE, "/websocket", "", 0);
    response
}

pub async fn clear_cookies(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    SensitiveJson(body): SensitiveJson<serde_json::Value>,
) -> Result<Response, ErrorResponse> {
    browser_origin(&state, &headers)?;
    if body.as_object().is_none_or(|object| !object.is_empty()) {
        return Err(ErrorResponse::Validation(
            "Expected an empty JSON object.".to_string(),
        ));
    }
    Ok(clear_session_cookies(
        StandardResponse::success(StatusCode::OK, "Cookies cleared.".to_string(), json!(null))
            .into_response(),
    ))
}

#[derive(Deserialize)]
pub struct RefreshRequest {
    refresh_token: Option<String>,
    request_identifier: Uuid,
}

fn recovery_key(key: &[u8; 32]) -> Result<aws_lc_rs::aead::LessSafeKey, ErrorResponse> {
    aws_lc_rs::aead::UnboundKey::new(&aws_lc_rs::aead::AES_256_GCM, key)
        .map(aws_lc_rs::aead::LessSafeKey::new)
        .map_err(|_| recovery_error())
}

fn recovery_key_identifier(key: &[u8; 32]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(key))
}

fn recovery_error() -> ErrorResponse {
    ErrorResponse::ServiceUnavailable("Refresh recovery temporarily unavailable.".to_string())
}

fn recovery_aad(session: Uuid, refresh: Uuid, request: Uuid, key_identifier: &str) -> Vec<u8> {
    [
        session.as_bytes().as_slice(),
        refresh.as_bytes(),
        request.as_bytes(),
        key_identifier.as_bytes(),
    ]
    .concat()
}

pub async fn refresh(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    SensitiveJson(request): SensitiveJson<RefreshRequest>,
) -> Result<Response, ErrorResponse> {
    let invalid = ErrorResponse::Credential("REFRESH_TOKEN_INVALID");
    let cookie_token = cookie(&headers, REFRESH_COOKIE, "REFRESH_TOKEN_INVALID")?;
    let browser = cookie_token.is_some();
    if browser {
        browser_origin(&state, &headers)?;
    }
    let token = match (request.refresh_token, cookie_token) {
        (Some(token), None) | (None, Some(token)) => token,
        _ => return Err(invalid),
    };
    if request.request_identifier.get_version_num() != 4 {
        return Err(ErrorResponse::Validation(
            "Invalid request identifier.".to_string(),
        ));
    }
    let digest = credential_digest(&token, "bhr_", "REFRESH_TOKEN_INVALID")?;
    let user_identifier: Uuid = sqlx::query_scalar("SELECT sessions.user_id FROM session_refresh_tokens tokens JOIN user_sessions sessions ON sessions.id = tokens.session_id WHERE tokens.token_digest = $1")
        .bind(&digest).fetch_optional(&state.pool).await?.ok_or(ErrorResponse::Credential("REFRESH_TOKEN_INVALID"))?;
    let mut transaction = state.pool.begin().await?;
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(user_identifier)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(ErrorResponse::Credential("REFRESH_TOKEN_INVALID"))?;
    let query = format!(
        "SELECT tokens.*, sessions.device_id, sessions.credential_transport, sessions.created_at AS session_created_at, sessions.last_used_at, sessions.expires_at AS session_expires_at, sessions.idle_expires_at, {SESSION_STATUS} AS session_status, GREATEST(clock_timestamp(), tokens.created_at, sessions.created_at, sessions.last_used_at) AS current_time FROM session_refresh_tokens tokens JOIN user_sessions sessions ON sessions.id = tokens.session_id JOIN users ON users.id = sessions.user_id JOIN login_devices devices ON devices.id = sessions.device_id WHERE tokens.token_digest = $1 FOR UPDATE OF tokens, sessions"
    );
    let row = sqlx::query(&query)
        .bind(&digest)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(ErrorResponse::Credential("REFRESH_TOKEN_INVALID"))?;
    if row.get::<String, _>("credential_transport") != if browser { "browser" } else { "native" } {
        return Err(ErrorResponse::Credential("REFRESH_TOKEN_INVALID"));
    }
    check_session_status(row.get::<Option<String>, _>("session_status").as_deref())?;
    let now: DateTime<Utc> = row.get("current_time");
    let session_identifier: Uuid = row.get("session_id");
    if !state
        .session_refresh_rate_limiter
        .allow(session_identifier)
        .await
    {
        return Err(ErrorResponse::TooManyRequests(
            "Too many session refresh attempts.".to_string(),
        ));
    }
    let refresh_identifier: Uuid = row.get("id");
    let consumed: Option<DateTime<Utc>> = row.get("consumed_at");
    let retry_window =
        Duration::seconds(state.configuration.user.refresh_retry_window_seconds.into());
    if consumed.is_some_and(|time| now >= time + retry_window) {
        sqlx::query("UPDATE user_sessions SET revoked_at = $2, revocation_reason = 'refresh_reused' WHERE id = $1").bind(session_identifier).bind(now).execute(&mut *transaction).await?;
        transaction.commit().await?;
        state
            .connection_manager
            .revoke_session_connections(session_identifier);
        return Err(ErrorResponse::Credential("REFRESH_TOKEN_REUSED"));
    }
    let previous = sqlx::query("SELECT tokens.id, tokens.successor_id, retries.nonce, retries.response_ciphertext, retries.encryption_key_identifier, retries.expires_at, EXISTS(SELECT 1 FROM session_refresh_tokens successor WHERE successor.id = tokens.successor_id AND successor.consumed_at IS NULL AND successor.revoked_at IS NULL) AS current FROM session_refresh_tokens tokens LEFT JOIN session_refresh_retries retries ON retries.refresh_token_id = tokens.id WHERE tokens.session_id = $1 AND tokens.consumed_request_identifier = $2")
        .bind(session_identifier).bind(request.request_identifier).fetch_optional(&mut *transaction).await?;
    if let Some(previous) = previous {
        let original: Uuid = previous.get("id");
        let successor: Uuid = previous.get("successor_id");
        if (refresh_identifier != original && refresh_identifier != successor)
            || !previous.get::<bool, _>("current")
            || previous
                .get::<Option<DateTime<Utc>>, _>("expires_at")
                .is_none_or(|expiration| expiration <= now)
        {
            return Err(ErrorResponse::SessionConflict("REFRESH_RESULT_SUPERSEDED"));
        }
        let nonce: Vec<u8> = previous.get("nonce");
        let mut ciphertext: Vec<u8> = previous.get("response_ciphertext");
        let nonce = aws_lc_rs::aead::Nonce::try_assume_unique_for_key(&nonce)
            .map_err(|_| recovery_error())?;
        let key_identifier: String = previous.get("encryption_key_identifier");
        let key = std::iter::once(&state.session_retry_key)
            .chain(state.previous_session_retry_key.as_ref())
            .find(|key| recovery_key_identifier(key) == key_identifier)
            .ok_or_else(recovery_error)?;
        let plaintext = recovery_key(key)?
            .open_in_place(
                nonce,
                aws_lc_rs::aead::Aad::from(recovery_aad(
                    session_identifier,
                    original,
                    request.request_identifier,
                    &key_identifier,
                )),
                &mut ciphertext,
            )
            .map_err(|_| recovery_error())?;
        let pair: TokenPair = serde_json::from_slice(plaintext).map_err(|_| recovery_error())?;
        transaction.commit().await?;
        return Ok(session_response(
            "Session refreshed successfully.",
            json!(pair),
            &pair,
            browser,
        ));
    }
    if consumed.is_some() {
        return Err(ErrorResponse::SessionConflict("REFRESH_IN_PROGRESS"));
    }
    if row.get::<Option<DateTime<Utc>>, _>("revoked_at").is_some() {
        return Err(ErrorResponse::Credential("REFRESH_TOKEN_INVALID"));
    }
    if row.get::<DateTime<Utc>, _>("expires_at") <= now {
        return Err(ErrorResponse::Credential("REFRESH_TOKEN_EXPIRED"));
    }
    let generation: i64 = row.get("generation");
    if generation > 0
        && now
            < row.get::<DateTime<Utc>, _>("last_used_at")
                + Duration::seconds(
                    state
                        .configuration
                        .user
                        .refresh_minimum_interval_seconds
                        .into(),
                )
    {
        let mut response =
            ErrorResponse::TooManyRequests("Refresh too frequent.".to_string()).into_response();
        if let Ok(value) = state
            .configuration
            .user
            .refresh_minimum_interval_seconds
            .to_string()
            .parse()
        {
            response.headers_mut().insert("retry-after", value);
        }
        return Ok(response);
    }
    let expiration: DateTime<Utc> = row.get("session_expires_at");
    let session = UserSession {
        id: session_identifier,
        device_id: row.get("device_id"),
        device_name: None,
        created_at: row.get("session_created_at"),
        last_used_at: now,
        idle_expires_at: expiration.min(
            now + Duration::seconds(
                state
                    .configuration
                    .user
                    .session_idle_lifetime_seconds
                    .into(),
            ),
        ),
        expires_at: expiration,
        current: true,
    };
    let successor = Uuid::now_v7();
    sqlx::query("UPDATE session_refresh_tokens SET consumed_at = $2, consumed_request_identifier = $3, successor_id = $4 WHERE id = $1")
        .bind(refresh_identifier).bind(now).bind(request.request_identifier).bind(successor).execute(&mut *transaction).await?;
    sqlx::query("UPDATE user_sessions SET last_used_at = $2, idle_expires_at = $3 WHERE id = $1")
        .bind(session_identifier)
        .bind(now)
        .bind(session.idle_expires_at)
        .execute(&mut *transaction)
        .await?;
    sqlx::query("UPDATE login_devices SET last_seen_at = GREATEST($2, created_at, last_seen_at) WHERE id = $1")
        .bind(session.device_id)
        .bind(now)
        .execute(&mut *transaction)
        .await?;
    let pair = issue_pair(
        &state,
        &mut transaction,
        &session,
        generation + 1,
        successor,
    )
    .await?;
    let nonce: [u8; 12] = rand::random();
    let mut ciphertext = serde_json::to_vec(&pair).map_err(|_| recovery_error())?;
    let key_identifier = recovery_key_identifier(&state.session_retry_key);
    recovery_key(&state.session_retry_key)?
        .seal_in_place_append_tag(
            aws_lc_rs::aead::Nonce::assume_unique_for_key(nonce),
            aws_lc_rs::aead::Aad::from(recovery_aad(
                session_identifier,
                refresh_identifier,
                request.request_identifier,
                &key_identifier,
            )),
            &mut ciphertext,
        )
        .map_err(|_| recovery_error())?;
    sqlx::query("INSERT INTO session_refresh_retries (session_id, refresh_token_id, request_identifier, encryption_key_identifier, nonce, response_ciphertext, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7)")
        .bind(session_identifier).bind(refresh_identifier).bind(request.request_identifier).bind(key_identifier).bind(nonce.as_slice()).bind(ciphertext).bind(now + retry_window).execute(&mut *transaction).await?;
    transaction.commit().await?;
    Ok(session_response(
        "Session refreshed successfully.",
        json!(pair),
        &pair,
        browser,
    ))
}

pub async fn logout_current(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
) -> Result<Response, ErrorResponse> {
    let mut transaction = state.pool.begin().await?;
    lock_account_session(&mut transaction, &user).await?;
    sqlx::query("UPDATE user_sessions SET revoked_at = GREATEST(clock_timestamp(), created_at, last_used_at), revocation_reason = 'logout_current' WHERE id = $1").bind(user.session_id).execute(&mut *transaction).await?;
    transaction.commit().await?;
    state
        .connection_manager
        .revoke_session_connections(user.session_id);
    let response = StandardResponse::success(
        StatusCode::OK,
        "Logged out successfully.".to_string(),
        json!(null),
    )
    .into_response();
    Ok(if user.credential_transport == "browser" {
        clear_session_cookies(response)
    } else {
        response
    })
}

pub async fn list_devices(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
) -> Result<StandardResponse, ErrorResponse> {
    let rows = sqlx::query("SELECT devices.*, (SELECT count(*) FROM user_sessions sessions WHERE sessions.device_id = devices.id AND sessions.revoked_at IS NULL AND sessions.expires_at > now() AND sessions.idle_expires_at > now()) AS active_session_count FROM login_devices devices WHERE devices.user_id = $1 AND devices.revoked_at IS NULL ORDER BY devices.created_at DESC, devices.id DESC")
        .bind(user.user_id).fetch_all(&state.pool).await?;
    let devices: Vec<_> = rows.into_iter().map(|row| json!({"id": row.get::<Uuid,_>("id"), "device_name": row.get::<Option<String>,_>("display_name"), "created_at": row.get::<DateTime<Utc>,_>("created_at"), "last_seen_at": row.get::<DateTime<Utc>,_>("last_seen_at"), "current": row.get::<Uuid,_>("id") == user.device_id, "active_session_count": row.get::<i64,_>("active_session_count")})).collect();
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Devices retrieved successfully.".to_string(),
        json!({"devices":devices}),
    ))
}

#[derive(Deserialize)]
pub struct DeviceRevocation {
    password: super::Password,
}

pub async fn revoke_device(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(device): Path<String>,
    SensitiveJson(request): SensitiveJson<DeviceRevocation>,
) -> Result<Response, ErrorResponse> {
    let device = Uuid::parse_str(&device)
        .map_err(|_| ErrorResponse::Validation("Invalid device identifier.".to_string()))?;
    super::validate_password_length(&request.password)?;
    let password_hash: String = sqlx::query_scalar("SELECT password FROM users WHERE id = $1")
        .bind(user.user_id)
        .fetch_one(&state.pool)
        .await?;
    let attempt = state.password_attempts.begin(user.user_id.to_string())?;
    let verified = super::verify_password(request.password, password_hash.clone()).await?;
    attempt.complete(verified);
    if !verified {
        return Err(ErrorResponse::Authentication(
            "Invalid password.".to_string(),
        ));
    }
    let mut transaction = state.pool.begin().await?;
    lock_account_session(&mut transaction, &user).await?;
    let unchanged: bool = sqlx::query_scalar("SELECT password = $2 FROM users WHERE id = $1")
        .bind(user.user_id)
        .bind(password_hash)
        .fetch_one(&mut *transaction)
        .await?;
    if !unchanged {
        return Err(ErrorResponse::Credential("SESSION_REVOKED"));
    }
    let result = sqlx::query("UPDATE login_devices SET revoked_at = GREATEST(clock_timestamp(), created_at, last_seen_at) WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL").bind(device).bind(user.user_id).execute(&mut *transaction).await?;
    if result.rows_affected() != 1 {
        return Err(ErrorResponse::NotFound("Device not found.".to_string()));
    }
    let sessions: Vec<Uuid> = sqlx::query_scalar("UPDATE user_sessions SET revoked_at = GREATEST(clock_timestamp(), created_at, last_used_at), revocation_reason = 'device_revoked' WHERE device_id = $1 AND revoked_at IS NULL RETURNING id").bind(device).fetch_all(&mut *transaction).await?;
    transaction.commit().await?;
    for identifier in sessions {
        state
            .connection_manager
            .revoke_session_connections(identifier);
    }
    let response = StandardResponse::success(
        StatusCode::OK,
        "Device revoked successfully.".to_string(),
        json!(null),
    )
    .into_response();
    Ok(
        if device == user.device_id && user.credential_transport == "browser" {
            clear_session_cookies(response)
        } else {
            response
        },
    )
}

pub(crate) async fn cleanup(state: &ServerState) -> Result<(), ErrorResponse> {
    let configuration = &state.configuration.user;
    let accounts: Vec<Uuid> = sqlx::query_scalar("SELECT users.id FROM users WHERE EXISTS (SELECT 1 FROM user_sessions sessions WHERE sessions.user_id = users.id AND (sessions.expires_at <= now() - make_interval(secs => $1) OR (sessions.revoked_at IS NULL AND (sessions.expires_at <= now() OR sessions.idle_expires_at <= now())) OR EXISTS (SELECT 1 FROM session_access_tokens tokens WHERE tokens.session_id = sessions.id AND tokens.expires_at <= now() - make_interval(secs => $2)) OR EXISTS (SELECT 1 FROM session_refresh_retries retries WHERE retries.session_id = sessions.id AND retries.expires_at <= now()))) OR EXISTS (SELECT 1 FROM login_devices devices WHERE devices.user_id = users.id AND devices.revoked_at <= now() - make_interval(secs => $1) AND NOT EXISTS (SELECT 1 FROM user_sessions WHERE device_id = devices.id)) OR EXISTS (SELECT 1 FROM password_change_requests requests WHERE requests.user_id = users.id AND requests.expires_at <= now()) ORDER BY users.id LIMIT 100")
        .bind(f64::from(configuration.expired_session_retention_seconds)).bind(f64::from(configuration.access_token_retention_seconds)).fetch_all(&state.pool).await?;
    for account in accounts {
        let mut transaction = state.pool.begin().await?;
        if sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE SKIP LOCKED")
            .bind(account)
            .fetch_optional(&mut *transaction)
            .await?
            .is_none()
        {
            continue;
        }
        let expired: Vec<Uuid> = sqlx::query_scalar("UPDATE user_sessions SET revoked_at = GREATEST(clock_timestamp(), created_at, last_used_at), revocation_reason = 'expired' WHERE user_id = $1 AND revoked_at IS NULL AND (expires_at <= clock_timestamp() OR idle_expires_at <= clock_timestamp()) RETURNING id")
            .bind(account).fetch_all(&mut *transaction).await?;
        sqlx::query("DELETE FROM session_access_tokens tokens USING user_sessions sessions WHERE tokens.session_id = sessions.id AND sessions.user_id = $1 AND tokens.expires_at <= now() - make_interval(secs => $2)")
            .bind(account).bind(f64::from(configuration.access_token_retention_seconds)).execute(&mut *transaction).await?;
        sqlx::query("DELETE FROM session_refresh_retries retries USING user_sessions sessions WHERE retries.session_id = sessions.id AND sessions.user_id = $1 AND retries.expires_at <= now()")
            .bind(account).execute(&mut *transaction).await?;
        sqlx::query("DELETE FROM user_sessions WHERE user_id = $1 AND expires_at <= now() - make_interval(secs => $2)")
            .bind(account).bind(f64::from(configuration.expired_session_retention_seconds)).execute(&mut *transaction).await?;
        sqlx::query("DELETE FROM login_devices devices WHERE user_id = $1 AND revoked_at <= now() - make_interval(secs => $2) AND NOT EXISTS (SELECT 1 FROM user_sessions WHERE device_id = devices.id)")
            .bind(account).bind(f64::from(configuration.expired_session_retention_seconds.max(86400))).execute(&mut *transaction).await?;
        sqlx::query(
            "DELETE FROM password_change_requests WHERE user_id = $1 AND expires_at <= now()",
        )
        .bind(account)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        for identifier in expired {
            state
                .connection_manager
                .revoke_session_connections(identifier);
        }
    }
    Ok(())
}
