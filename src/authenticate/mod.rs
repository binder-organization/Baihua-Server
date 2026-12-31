use crate::common::error::ErrorResponse;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use sqlx::{Executor, Postgres, Row};
use uuid::Uuid;

pub(crate) fn generate_token(prefix: &str) -> (String, Vec<u8>) {
    let secret: [u8; 32] = rand::random();
    (
        format!("{prefix}{}", URL_SAFE_NO_PAD.encode(secret)),
        Sha256::digest(secret).to_vec(),
    )
}

pub(crate) fn credential_digest(
    token: &str,
    prefix: &str,
    invalid: &'static str,
) -> Result<Vec<u8>, ErrorResponse> {
    let secret = token
        .strip_prefix(prefix)
        .filter(|value| value.len() == 43)
        .ok_or(ErrorResponse::Credential(invalid))?;
    let decoded = URL_SAFE_NO_PAD
        .decode(secret)
        .map_err(|_| ErrorResponse::Credential(invalid))?;
    if decoded.len() != 32 || URL_SAFE_NO_PAD.encode(&decoded) != secret {
        return Err(ErrorResponse::Credential(invalid));
    }
    Ok(Sha256::digest(decoded).to_vec())
}

pub(crate) fn extract_token_from_header(header: &str) -> Result<&str, ErrorResponse> {
    header
        .strip_prefix("Bearer ")
        .ok_or(ErrorResponse::Credential("ACCESS_TOKEN_INVALID"))
}

#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    pub user_id: Uuid,
    pub token_version: i64,
    pub session_id: Uuid,
    pub device_id: Uuid,
    pub access_token_id: Uuid,
    pub generation: i64,
    pub expires_at: DateTime<Utc>,
    pub credential_transport: String,
}

pub(crate) const SESSION_STATUS: &str = "CASE WHEN NOT users.is_enabled OR users.email_verified_at IS NULL THEN 'ACCOUNT_UNAVAILABLE'
    WHEN (sessions.revoked_at IS NOT NULL AND sessions.revocation_reason <> 'expired') OR sessions.token_version <> users.token_version OR devices.revoked_at IS NOT NULL THEN 'SESSION_REVOKED'
    WHEN sessions.revoked_at IS NOT NULL OR sessions.expires_at <= statement_timestamp() OR sessions.idle_expires_at <= statement_timestamp() THEN 'SESSION_EXPIRED' END";

pub(crate) fn check_session_status(status: Option<&str>) -> Result<(), ErrorResponse> {
    match status {
        Some("ACCOUNT_UNAVAILABLE") => Err(ErrorResponse::Credential("ACCOUNT_UNAVAILABLE")),
        Some("SESSION_REVOKED") => Err(ErrorResponse::Credential("SESSION_REVOKED")),
        Some("SESSION_EXPIRED") => Err(ErrorResponse::Credential("SESSION_EXPIRED")),
        _ => Ok(()),
    }
}

async fn lookup<'executor>(
    executor: impl Executor<'executor, Database = Postgres>,
    digest: Option<Vec<u8>>,
    identifier: Option<Uuid>,
    transport: Option<&str>,
) -> Result<AuthenticatedUser, ErrorResponse> {
    let query = format!("SELECT tokens.id, tokens.generation, tokens.expires_at, tokens.revoked_at IS NOT NULL AS token_revoked,
        tokens.expires_at <= statement_timestamp() AS token_expired, sessions.id AS session_id, sessions.user_id, sessions.device_id,
        sessions.token_version, sessions.credential_transport, {SESSION_STATUS} AS session_status
        FROM session_access_tokens tokens JOIN user_sessions sessions ON sessions.id = tokens.session_id
        JOIN users ON users.id = sessions.user_id JOIN login_devices devices ON devices.id = sessions.device_id
        WHERE {}", if digest.is_some() {"tokens.token_digest = $1"} else {"tokens.id = $1"});
    let query = sqlx::query(&query);
    let query = if let Some(digest) = digest {
        query.bind(digest)
    } else {
        query.bind(identifier)
    };
    let row = query
        .fetch_optional(executor)
        .await?
        .ok_or(ErrorResponse::Credential("ACCESS_TOKEN_INVALID"))?;
    if transport.is_some_and(|transport| row.get::<String, _>("credential_transport") != transport)
    {
        return Err(ErrorResponse::Credential("ACCESS_TOKEN_INVALID"));
    }
    check_session_status(row.get::<Option<String>, _>("session_status").as_deref())?;
    if row.get::<bool, _>("token_revoked") {
        return Err(ErrorResponse::Credential("ACCESS_TOKEN_INVALID"));
    }
    if row.get::<bool, _>("token_expired") {
        return Err(ErrorResponse::Credential("ACCESS_TOKEN_EXPIRED"));
    }
    Ok(AuthenticatedUser {
        user_id: row.get("user_id"),
        token_version: row.get("token_version"),
        session_id: row.get("session_id"),
        device_id: row.get("device_id"),
        access_token_id: row.get("id"),
        generation: row.get("generation"),
        expires_at: row.get("expires_at"),
        credential_transport: row.get("credential_transport"),
    })
}

pub(crate) async fn authenticate_token(
    pool: &sqlx::PgPool,
    token: &str,
    transport: Option<&str>,
) -> Result<AuthenticatedUser, ErrorResponse> {
    lookup(
        pool,
        Some(credential_digest(token, "bha_", "ACCESS_TOKEN_INVALID")?),
        None,
        transport,
    )
    .await
}

impl AuthenticatedUser {
    // Only an upload admitted with a valid token may outlive that token's ordinary expiry.
    pub(crate) async fn require_upload_session(
        &self,
        connection: &mut sqlx::PgConnection,
    ) -> Result<(), ErrorResponse> {
        let status = sqlx::query_scalar::<_, Option<String>>(&format!(
            "SELECT {SESSION_STATUS}
             FROM user_sessions sessions
             JOIN users ON users.id = sessions.user_id
             JOIN login_devices devices ON devices.id = sessions.device_id
             WHERE sessions.id = $1 AND sessions.user_id = $2 AND sessions.device_id = $3
               AND sessions.token_version = $4
               AND NOT EXISTS (SELECT 1 FROM session_access_tokens
                               WHERE id = $5 AND revoked_at IS NOT NULL)"
        ))
        .bind(self.session_id)
        .bind(self.user_id)
        .bind(self.device_id)
        .bind(self.token_version)
        .bind(self.access_token_id)
        .fetch_optional(connection)
        .await?
        .ok_or(ErrorResponse::Credential("SESSION_REVOKED"))?;
        check_session_status(status.as_deref())
    }

    pub(crate) async fn require_active_session<'executor>(
        &self,
        executor: impl Executor<'executor, Database = Postgres>,
    ) -> Result<(), ErrorResponse> {
        lookup(executor, None, Some(self.access_token_id), None)
            .await
            .map(|_| ())
    }
}
