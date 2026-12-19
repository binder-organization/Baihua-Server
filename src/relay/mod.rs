mod invitations;
mod policy;

use crate::common::{StandardResponse, StandardResponseBody};
use anyhow::{Context, Result, ensure};
use aws_lc_rs::{constant_time::verify_slices_are_equal, hmac};
use axum::extract::{DefaultBodyLimit, FromRequest, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

const BASELINE: &str = include_str!("../../migrations/003_messages.sql");
const MAXIMUM_MESSAGE_BYTES: usize = 65536;
const MAXIMUM_ATTACHMENT_BYTES: usize = 8 * 1024 * 1024;
const MAXIMUM_QUEUES: i64 = 100000;
const MAXIMUM_QUEUE_OBJECTS: i64 = 100000;
const MAXIMUM_QUEUE_PENDING: i64 = 4096;
const MAXIMUM_SERVER_OBJECTS: i64 = 1000000;
const MAXIMUM_QUEUE_BYTES: i64 = 128 * 1024 * 1024;
const MAXIMUM_SERVER_BYTES: i64 = 16 * 1024 * 1024 * 1024;
const TERMINAL_RETENTION_SECONDS: i64 = 21 * 86400;
const QUEUE_LIFETIME_SECONDS: i64 = 180 * 86400;

type RelayResult<T> = std::result::Result<T, RelayError>;

#[derive(Debug)]
struct RelayError(StatusCode, &'static str, &'static str);

impl RelayError {
    fn invalid() -> Self {
        Self(
            StatusCode::BAD_REQUEST,
            "VALIDATION_ERROR",
            "Invalid relay request.",
        )
    }
    fn unauthorized() -> Self {
        Self(
            StatusCode::UNAUTHORIZED,
            "AUTHENTICATION_ERROR",
            "Queue authorization is required.",
        )
    }
    fn missing() -> Self {
        Self(
            StatusCode::NOT_FOUND,
            "NOT_FOUND_ERROR",
            "Relay object is unavailable.",
        )
    }
    fn conflict() -> Self {
        Self(
            StatusCode::CONFLICT,
            "CONFLICT_ERROR",
            "Relay operation conflicts with its current state.",
        )
    }
    fn policy() -> Self {
        Self(
            StatusCode::FORBIDDEN,
            "FORBIDDEN_ERROR",
            "Protocol version or suite is not currently approved.",
        )
    }
    fn capacity() -> Self {
        Self(
            StatusCode::TOO_MANY_REQUESTS,
            "RATE_LIMIT_ERROR",
            "Relay capacity reached.",
        )
    }
}

impl From<sqlx::Error> for RelayError {
    fn from(_: sqlx::Error) -> Self {
        Self(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE_ERROR",
            "Relay storage is temporarily unavailable.",
        )
    }
}

impl IntoResponse for RelayError {
    fn into_response(self) -> Response {
        (
            self.0,
            Json(StandardResponseBody {
                reason: None,
                response_id: Uuid::now_v7().to_string(),
                code: self.1.to_string(),
                message: self.2.to_string(),
                data: None,
            }),
        )
            .into_response()
    }
}

struct RelayJson<T>(T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for RelayJson<T> {
    type Rejection = RelayError;

    async fn from_request(request: Request, state: &S) -> RelayResult<Self> {
        let Json(value) = Json::<T>::from_request(request, state)
            .await
            .map_err(|error| {
                if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
                    RelayError(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "PAYLOAD_TOO_LARGE_ERROR",
                        "Relay payload too large.",
                    )
                } else {
                    RelayError::invalid()
                }
            })?;
        Ok(Self(value))
    }
}

struct RelayState {
    pool: PgPool,
    policy: policy::Policy,
    capability_key: hmac::Key,
    message_seconds: i64,
    attachment_seconds: i64,
    proxy_digest: Option<[u8; 32]>,
    request_slots: tokio::sync::Semaphore,
}

pub(crate) async fn run() -> Result<()> {
    let production =
        crate::infrastructure::environment::Environment::from_environment().is_production();
    let connection =
        std::env::var("BAIHUA_RELAY_DB_URL").context("A dedicated relay DB URL is required.")?;
    let mut options = PgConnectOptions::from_str(&connection)
        .map_err(|_| anyhow::anyhow!("Invalid relay DB URL."))?;
    if production {
        let directory = std::env::var("BAIHUA_RELAY_DB_SOCKET_DIRECTORY")
            .context("Production relay requires a local DB socket.")?;
        ensure!(
            std::path::Path::new(&directory).is_absolute(),
            "Invalid relay DB socket directory."
        );
        options = options.socket(directory).ssl_mode(PgSslMode::Disable);
    }
    let pool = PgPoolOptions::new()
        .max_connections(20)
        .connect_with(options)
        .await
        .map_err(|_| anyhow::anyhow!("Unable to connect to the relay DB."))?;
    initialize_schema(&pool).await?;
    let policy = policy::Policy::load(&pool).await?;
    let secret = std::env::var("BAIHUA_RELAY_CAPABILITY_SECRET")
        .context("Relay capability secret is required.")?;
    let key = URL_SAFE_NO_PAD
        .decode(secret)
        .context("Invalid relay capability secret.")?;
    ensure!(
        key.len() == 32,
        "Relay capability secret must contain 32 random bytes."
    );
    let proxy_digest = if production {
        let secret = std::env::var("BAIHUA_RELAY_PROXY_SECRET")
            .context("Relay proxy secret is required.")?;
        ensure!(
            secret.len() == 64 && secret.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "Invalid relay proxy secret."
        );
        Some(Sha256::digest(secret.as_bytes()).into())
    } else {
        None
    };
    let state = Arc::new(RelayState {
        pool,
        policy,
        capability_key: hmac::Key::new(hmac::HMAC_SHA256, &key),
        message_seconds: retention("BAIHUA_RELAY_MESSAGE_RETENTION_SECONDS", 21 * 86400)?,
        attachment_seconds: retention("BAIHUA_RELAY_ATTACHMENT_RETENTION_SECONDS", 48 * 3600)?,
        proxy_digest,
        request_slots: tokio::sync::Semaphore::new(64),
    });
    let app = Router::new()
        .route("/health", get(relay_health))
        .route("/api/v1/relay/policy", get(policy_document))
        .route("/api/v1/relay/queues", post(create_queue))
        .route("/api/v1/relay/send/{address}/objects", post(send_object))
        .route(
            "/api/v1/relay/send/{address}/objects/{sequence}",
            delete(withdraw_object),
        )
        .route(
            "/api/v1/relay/receive/{address}/objects",
            get(receive_objects),
        )
        .route(
            "/api/v1/relay/receive/{address}/attachments/{sequence}",
            get(download_attachment),
        )
        .route(
            "/api/v1/relay/receive/{address}/objects/{sequence}/acknowledge",
            post(acknowledge),
        )
        .route(
            "/api/v1/relay/manage/{address}/credentials",
            put(rotate_queue),
        )
        .route(
            "/api/v1/relay/manage/{address}",
            get(queue_information).delete(delete_queue),
        )
        .merge(invitations::routes())
        .layer(DefaultBodyLimit::max(12 * 1024 * 1024))
        .layer(axum::middleware::from_fn(normalize_error_response))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            enforce_transport,
        ))
        .layer(axum::middleware::from_fn(
            crate::middleware::encrypted_transport::security_headers,
        ))
        .with_state(state.clone());
    let cleaner = tokio::spawn(cleaner(state));
    let result = if production {
        let socket = PathBuf::from(
            std::env::var("BAIHUA_RELAY_PROXY_SOCKET")
                .context("Production relay requires a private proxy socket.")?,
        );
        ensure!(socket.is_absolute(), "Relay proxy socket must be absolute.");
        let listener = crate::server::bind_proxy_socket(&socket).await?;
        let result = axum::serve(listener, app)
            .with_graceful_shutdown(crate::shutdown_signal())
            .await;
        let _ = tokio::fs::remove_file(socket).await;
        result
    } else {
        let address =
            std::env::var("BAIHUA_RELAY_LISTEN").unwrap_or_else(|_| "127.0.0.1:2425".to_string());
        let address: std::net::SocketAddr =
            address.parse().context("Invalid relay listen address.")?;
        ensure!(
            address.ip().is_loopback(),
            "Development relay may only listen on loopback."
        );
        let listener = tokio::net::TcpListener::bind(address).await?;
        axum::serve(listener, app)
            .with_graceful_shutdown(crate::shutdown_signal())
            .await
    };
    cleaner.abort();
    result?;
    Ok(())
}

fn retention(name: &str, maximum: i64) -> Result<i64> {
    let value = match std::env::var(name) {
        Ok(value) => value.parse::<i64>().context("Invalid relay retention.")?,
        Err(std::env::VarError::NotPresent) => maximum,
        Err(error) => return Err(error.into()),
    };
    ensure!(
        (1..=maximum).contains(&value),
        "Relay retention is outside the permitted range."
    );
    Ok(value)
}

async fn initialize_schema(pool: &PgPool) -> Result<()> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('anonymous-relay-baseline', 0))")
        .execute(&mut *transaction)
        .await?;
    let has_accounts: bool = sqlx::query_scalar("SELECT to_regclass('public.users') IS NOT NULL")
        .fetch_one(&mut *transaction)
        .await?;
    ensure!(
        !has_accounts,
        "Relay DB must be separate from the account DB."
    );
    let schema = BASELINE
        .split_once("-- Anonymous relay baseline begins here.")
        .context("Anonymous relay baseline missing.")?
        .1;
    let checksum = Sha256::digest(schema.as_bytes());
    let exists: bool = sqlx::query_scalar("SELECT to_regnamespace('anonymous_relay') IS NOT NULL")
        .fetch_one(&mut *transaction)
        .await?;
    if exists {
        let stored: Vec<u8> = sqlx::query_scalar(
            "SELECT checksum FROM anonymous_relay.baseline_version WHERE singleton",
        )
        .fetch_one(&mut *transaction)
        .await?;
        ensure!(
            stored == checksum.as_slice(),
            "Relay DB baseline differs from the current development baseline."
        );
    } else {
        sqlx::raw_sql(schema).execute(&mut *transaction).await?;
        sqlx::query(
            "INSERT INTO anonymous_relay.baseline_version (singleton, checksum) VALUES (true, $1)",
        )
        .bind(checksum.as_slice())
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(())
}

async fn relay_health(State(state): State<Arc<RelayState>>) -> RelayResult<StandardResponse> {
    sqlx::query("SELECT 1").execute(&state.pool).await?;
    Ok(success(StatusCode::OK, json!(null)))
}

async fn normalize_error_response(request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    if (response.status().is_client_error() || response.status().is_server_error())
        && !response
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|value| value.as_bytes().starts_with(b"application/json"))
    {
        let status = response.status();
        let code = match status {
            StatusCode::NOT_FOUND => "NOT_FOUND_ERROR",
            StatusCode::METHOD_NOT_ALLOWED => "METHOD_NOT_ALLOWED_ERROR",
            StatusCode::PAYLOAD_TOO_LARGE => "PAYLOAD_TOO_LARGE_ERROR",
            _ => "VALIDATION_ERROR",
        };
        return RelayError(status, code, "Invalid relay request.").into_response();
    }
    response
}

async fn enforce_transport(
    State(state): State<Arc<RelayState>>,
    request: Request,
    next: Next,
) -> Response {
    if let Some(expected) = &state.proxy_digest
        && request.uri().path() != "/health"
    {
        let secret = request.headers().get("x-baihua-proxy-secret");
        let valid = secret.is_some_and(|value| {
            verify_slices_are_equal(Sha256::digest(value.as_bytes()).as_slice(), expected).is_ok()
        });
        if !valid
            || !request
                .headers()
                .get("x-forwarded-proto")
                .is_some_and(|value| value == "https")
            || !request
                .headers()
                .get("x-baihua-post-quantum")
                .is_some_and(|value| value == "required")
        {
            return RelayError::unauthorized().into_response();
        }
    }
    let Ok(_permit) = state.request_slots.try_acquire() else {
        return RelayError::capacity().into_response();
    };
    next.run(request).await
}

fn success(status: StatusCode, data: Value) -> StandardResponse {
    StandardResponse::success(status, "Relay operation completed.".to_string(), data)
}

async fn policy_document(State(state): State<Arc<RelayState>>) -> StandardResponse {
    success(StatusCode::OK, json!(state.policy.signed))
}

fn valid_identifier(value: &str) -> bool {
    value.len() == 43
        && URL_SAFE_NO_PAD
            .decode(value)
            .is_ok_and(|bytes| bytes.len() == 32)
}

fn capability_digest(state: &RelayState, scope: &str, role: &str, secret: &str) -> Vec<u8> {
    let data = format!("{scope}:{role}:{secret}");
    hmac::sign(&state.capability_key, data.as_bytes())
        .as_ref()
        .to_vec()
}

fn authorization(headers: &HeaderMap) -> RelayResult<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|header| header.to_str().ok())
        .and_then(|header| header.strip_prefix("Bearer "))
        .filter(|value| valid_identifier(value))
        .ok_or_else(RelayError::unauthorized)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credentials {
    send_address: String,
    receive_address: String,
    manage_address: String,
    send_credential: String,
    receive_credential: String,
    manage_credential: String,
}

impl Credentials {
    fn validate(&self) -> RelayResult<()> {
        let values = [
            &self.send_address,
            &self.receive_address,
            &self.manage_address,
            &self.send_credential,
            &self.receive_credential,
            &self.manage_credential,
        ];
        if values.iter().any(|value| !valid_identifier(value))
            || values
                .into_iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != 6
        {
            return Err(RelayError::invalid());
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct Addresses {
    send_address: String,
    receive_address: String,
    manage_address: String,
    expires_at: DateTime<Utc>,
}

impl Addresses {
    fn from_credentials(credentials: &Credentials) -> Self {
        Self {
            send_address: credentials.send_address.clone(),
            receive_address: credentials.receive_address.clone(),
            manage_address: credentials.manage_address.clone(),
            expires_at: Utc::now() + chrono::Duration::seconds(QUEUE_LIFETIME_SECONDS),
        }
    }
}

async fn create_queue(
    State(state): State<Arc<RelayState>>,
    RelayJson(credentials): RelayJson<Credentials>,
) -> RelayResult<StandardResponse> {
    credentials.validate()?;
    let addresses = Addresses::from_credentials(&credentials);
    let mut transaction = state.pool.begin().await?;
    storage_lock(&mut transaction).await?;
    let existing = sqlx::query(
        "SELECT send_address, receive_address, manage_address, send_digest, receive_digest, manage_digest, expires_at,
                revoked_at IS NOT NULL OR expires_at<=clock_timestamp() AS inactive
         FROM anonymous_relay.queues WHERE manage_address=$1",
    ).bind(&addresses.manage_address).fetch_optional(&mut *transaction).await?;
    if let Some(existing) = existing {
        for (role, address, secret) in [
            (
                "send",
                &addresses.send_address,
                &credentials.send_credential,
            ),
            (
                "receive",
                &addresses.receive_address,
                &credentials.receive_credential,
            ),
            (
                "manage",
                &addresses.manage_address,
                &credentials.manage_credential,
            ),
        ] {
            let old_address: &str = existing.get(format!("{role}_address").as_str());
            let old_digest: Vec<u8> = existing.get(format!("{role}_digest").as_str());
            if address != old_address
                || verify_slices_are_equal(
                    &capability_digest(&state, address, role, secret),
                    &old_digest,
                )
                .is_err()
            {
                return Err(RelayError::conflict());
            }
        }
        if existing.get::<bool, _>("inactive") {
            return Err(RelayError::conflict());
        }
        return Ok(success(
            StatusCode::OK,
            json!(Addresses {
                expires_at: existing.get("expires_at"),
                ..addresses
            }),
        ));
    }
    let (count, recent): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE created_at >= clock_timestamp() - interval '1 minute')
         FROM anonymous_relay.queues",
    ).fetch_one(&mut *transaction).await?;
    if count >= MAXIMUM_QUEUES || recent >= 120 {
        return Err(RelayError::capacity());
    }
    let inserted = sqlx::query(
        "INSERT INTO anonymous_relay.queues (send_address, receive_address, manage_address,
         send_digest, receive_digest, manage_digest, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING",
    )
    .bind(&addresses.send_address)
    .bind(&addresses.receive_address)
    .bind(&addresses.manage_address)
    .bind(capability_digest(
        &state,
        &addresses.send_address,
        "send",
        &credentials.send_credential,
    ))
    .bind(capability_digest(
        &state,
        &addresses.receive_address,
        "receive",
        &credentials.receive_credential,
    ))
    .bind(capability_digest(
        &state,
        &addresses.manage_address,
        "manage",
        &credentials.manage_credential,
    ))
    .bind(addresses.expires_at)
    .execute(&mut *transaction)
    .await?.rows_affected();
    if inserted == 0 {
        return Err(RelayError::conflict());
    }
    transaction.commit().await?;
    Ok(success(StatusCode::CREATED, json!(addresses)))
}

#[derive(Clone, Copy)]
enum QueueRole {
    Send,
    Receive,
    Manage,
}

impl QueueRole {
    fn name(self) -> &'static str {
        match self {
            Self::Send => "send",
            Self::Receive => "receive",
            Self::Manage => "manage",
        }
    }
}

async fn lock_queue(
    state: &RelayState,
    transaction: &mut Transaction<'_, Postgres>,
    address: &str,
    headers: &HeaderMap,
    role: QueueRole,
    allow_revoked: bool,
) -> RelayResult<i64> {
    let credential = authorization(headers)?;
    if !valid_identifier(address) {
        return Err(RelayError::unauthorized());
    }
    let role = role.name();
    let row = sqlx::query(&format!(
        "SELECT id, {role}_digest AS digest, revoked_at IS NOT NULL OR expires_at <= clock_timestamp() AS inactive
         FROM anonymous_relay.queues WHERE {role}_address = $1 FOR UPDATE",
    )).bind(address).fetch_optional(&mut **transaction).await?.ok_or_else(RelayError::unauthorized)?;
    let digest: Vec<u8> = row.get("digest");
    verify_slices_are_equal(
        &capability_digest(state, address, role, credential),
        &digest,
    )
    .map_err(|_| RelayError::unauthorized())?;
    if !allow_revoked && row.get::<bool, _>("inactive") {
        return Err(RelayError::missing());
    }
    Ok(row.get("id"))
}

async fn storage_lock(transaction: &mut Transaction<'_, Postgres>) -> RelayResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('anonymous-relay-capacity', 0))")
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ObjectKind {
    Message,
    Attachment,
}
impl ObjectKind {
    fn name(self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::Attachment => "attachment",
        }
    }
    fn maximum(self) -> usize {
        match self {
            Self::Message => MAXIMUM_MESSAGE_BYTES,
            Self::Attachment => MAXIMUM_ATTACHMENT_BYTES,
        }
    }
    fn maximum_retention(self, state: &RelayState) -> i64 {
        match self {
            Self::Message => state.message_seconds,
            Self::Attachment => state.attachment_seconds,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmitObject {
    transaction_identifier: String,
    protocol_version: i32,
    suite: String,
    kind: ObjectKind,
    ciphertext: String,
    ciphertext_digest: String,
    deletion_credential: String,
    retention_seconds: Option<i64>,
    submitted_at: DateTime<Utc>,
}

fn object_state(row: &sqlx::postgres::PgRow) -> Value {
    json!({"sequence": row.get::<i64, _>("sequence"), "status": row.get::<&str, _>("status"),
        "expires_at": row.get::<DateTime<Utc>, _>("expires_at")})
}

async fn send_object(
    State(state): State<Arc<RelayState>>,
    Path(address): Path<String>,
    headers: HeaderMap,
    RelayJson(request): RelayJson<SubmitObject>,
) -> RelayResult<StandardResponse> {
    if !valid_identifier(&request.transaction_identifier)
        || !valid_identifier(&request.deletion_credential)
        || request.ciphertext.len() > request.kind.maximum().div_ceil(3) * 4
    {
        return Err(RelayError::invalid());
    }
    let ciphertext = STANDARD
        .decode(&request.ciphertext)
        .map_err(|_| RelayError::invalid())?;
    if !(28..=request.kind.maximum()).contains(&ciphertext.len()) {
        return Err(RelayError::invalid());
    }
    let digest = Sha256::digest(&ciphertext);
    if format!("{digest:x}") != request.ciphertext_digest {
        return Err(RelayError::invalid());
    }
    let retention = request
        .retention_seconds
        .unwrap_or(request.kind.maximum_retention(&state));
    if !(1..=request.kind.maximum_retention(&state)).contains(&retention) {
        return Err(RelayError::invalid());
    }
    let mut transaction = state.pool.begin().await?;
    let queue = lock_queue(
        &state,
        &mut transaction,
        &address,
        &headers,
        QueueRole::Send,
        false,
    )
    .await?;
    // Bind deletion authorization to its local transaction, so address rotation preserves outstanding permissions.
    let deletion_scope = format!("{queue}:{}", request.transaction_identifier);
    let deletion_digest = capability_digest(
        &state,
        &deletion_scope,
        "delete",
        &request.deletion_credential,
    );
    let request_digest = Sha256::digest(
        serde_json::to_vec(&json!([
            request.protocol_version,
            request.suite,
            request.kind.name(),
            request.ciphertext_digest,
            request.retention_seconds,
            request.submitted_at,
            STANDARD.encode(&deletion_digest)
        ]))
        .map_err(|_| RelayError::invalid())?,
    );
    let existing = sqlx::query(
        "SELECT sequence, request_digest, expires_at,
           CASE WHEN status = 'pending' AND expires_at <= clock_timestamp() THEN 'expired' ELSE status END AS status
         FROM anonymous_relay.objects WHERE queue_id = $1 AND transaction_identifier = $2",
    ).bind(queue).bind(&request.transaction_identifier).fetch_optional(&mut *transaction).await?;
    if let Some(existing) = existing {
        if existing.get::<Vec<u8>, _>("request_digest") != request_digest.as_slice() {
            return Err(RelayError::conflict());
        }
        return Ok(success(StatusCode::OK, object_state(&existing)));
    }
    // A retry whose tombstone was retired must not recreate a previously expired submission.
    let now = Utc::now();
    let expires_at = request
        .submitted_at
        .checked_add_signed(chrono::Duration::seconds(retention))
        .ok_or_else(RelayError::invalid)?;
    if request.submitted_at > now + chrono::Duration::seconds(60) || expires_at <= now {
        return Err(RelayError::conflict());
    }
    if state
        .policy
        .suite(request.protocol_version, &request.suite)
        .is_none()
    {
        return Err(RelayError::policy());
    }
    storage_lock(&mut transaction).await?;
    let counts = sqlx::query(
        "SELECT count(*) AS total, count(*) FILTER (WHERE queue_id = $1) AS queue_total,
         count(*) FILTER (WHERE queue_id = $1 AND status = 'pending') AS queue_pending,
         count(*) FILTER (WHERE queue_id = $1 AND received_at >= clock_timestamp() - interval '1 minute') AS queue_recent,
         COALESCE(sum(byte_size) FILTER (WHERE queue_id = $1 AND status = 'pending'),0)::BIGINT AS queue_bytes,
         COALESCE(sum(byte_size) FILTER (WHERE status = 'pending'),0)::BIGINT AS total_bytes
         FROM anonymous_relay.objects",
    ).bind(queue).fetch_one(&mut *transaction).await?;
    let stored_bytes = ciphertext.len() as i64;
    if counts.get::<i64, _>("total") >= MAXIMUM_SERVER_OBJECTS
        || counts.get::<i64, _>("queue_total") >= MAXIMUM_QUEUE_OBJECTS
        || counts.get::<i64, _>("queue_pending") >= MAXIMUM_QUEUE_PENDING
        || counts.get::<i64, _>("queue_recent") >= 120
        || counts.get::<i64, _>("queue_bytes") + stored_bytes > MAXIMUM_QUEUE_BYTES
        || counts.get::<i64, _>("total_bytes") + stored_bytes > MAXIMUM_SERVER_BYTES
    {
        return Err(RelayError::capacity());
    }
    let row = sqlx::query(
        "WITH allocated AS (UPDATE anonymous_relay.queues SET next_sequence = next_sequence + 1
          WHERE id = $1 RETURNING next_sequence - 1 AS sequence, expires_at)
         INSERT INTO anonymous_relay.objects (queue_id, sequence, transaction_identifier, protocol_version,
           suite, kind, ciphertext, ciphertext_digest, request_digest, deletion_digest, byte_size, expires_at)
         SELECT $1, sequence, $2, $3, $4, $5, $6, $7, $8, $9, $10,
           least(expires_at, $11::TIMESTAMPTZ, clock_timestamp() + make_interval(secs => $12::double precision)) FROM allocated
         RETURNING sequence, status, expires_at",
    ).bind(queue).bind(request.transaction_identifier).bind(request.protocol_version).bind(request.suite)
        .bind(request.kind.name()).bind(ciphertext).bind(digest.as_slice()).bind(request_digest.as_slice())
        .bind(deletion_digest).bind(stored_bytes as i32).bind(expires_at).bind(retention as f64)
        .fetch_one(&mut *transaction).await?;
    transaction.commit().await?;
    Ok(success(StatusCode::CREATED, object_state(&row)))
}

#[derive(Deserialize)]
struct ReceiveQuery {
    cursor: Option<String>,
    limit: Option<i64>,
    wait_seconds: Option<u64>,
}

fn cursor_sequence(cursor: Option<&str>, address: &str) -> RelayResult<i64> {
    let Some(cursor) = cursor else {
        return Ok(0);
    };
    let (bound, sequence) = cursor.split_once('.').ok_or_else(RelayError::invalid)?;
    let sequence = sequence.parse::<i64>().map_err(|_| RelayError::invalid())?;
    if bound != address || sequence < 0 {
        return Err(RelayError::invalid());
    }
    Ok(sequence)
}

async fn receive_objects(
    State(state): State<Arc<RelayState>>,
    Path(address): Path<String>,
    headers: HeaderMap,
    Query(query): Query<ReceiveQuery>,
) -> RelayResult<StandardResponse> {
    let after = cursor_sequence(query.cursor.as_deref(), &address)?;
    let limit = query.limit.unwrap_or(25);
    let wait = query.wait_seconds.unwrap_or(0);
    if !(1..=50).contains(&limit) || wait > 10 {
        return Err(RelayError::invalid());
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(wait);
    loop {
        let mut transaction = state.pool.begin().await?;
        let queue = lock_queue(
            &state,
            &mut transaction,
            &address,
            &headers,
            QueueRole::Receive,
            false,
        )
        .await?;
        let rows = sqlx::query(
            "SELECT sequence, protocol_version, suite, kind, byte_size, ciphertext_digest, expires_at,
              CASE WHEN kind = 'message' THEN ciphertext END AS ciphertext
             FROM anonymous_relay.objects WHERE queue_id = $1 AND sequence > $2 AND status = 'pending'
              AND expires_at > clock_timestamp() ORDER BY sequence LIMIT $3",
        ).bind(queue).bind(after).bind(limit + 1).fetch_all(&mut *transaction).await?;
        let mut objects = Vec::new();
        let mut next = after;
        for row in rows.iter().take(limit as usize) {
            next = row.get("sequence");
            let version: i32 = row.get("protocol_version");
            let suite: &str = row.get("suite");
            if state.policy.suite(version, suite).is_none() {
                // Report the blocked sequence so clients detect policy retirement rather than silently skipping data.
                objects.push(json!({"sequence":next, "status":"policy_blocked"}));
                continue;
            }
            objects.push(json!({"sequence": next, "status":"pending", "protocol_version":version, "suite":suite,
               "kind":row.get::<&str,_>("kind"), "byte_size":row.get::<i32,_>("byte_size"),
               "ciphertext":row.get::<Option<Vec<u8>>,_>("ciphertext").map(|bytes| STANDARD.encode(bytes)),
               "ciphertext_digest":row.get::<Vec<u8>,_>("ciphertext_digest").iter().map(|byte|format!("{byte:02x}")).collect::<String>(),
               "expires_at":row.get::<DateTime<Utc>,_>("expires_at")}));
        }
        transaction.commit().await?;
        if !objects.is_empty() || tokio::time::Instant::now() >= deadline {
            return Ok(success(
                StatusCode::OK,
                json!({"objects":objects, "next_cursor":format!("{address}.{next}"), "has_more": rows.len() > limit as usize}),
            ));
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn download_attachment(
    State(state): State<Arc<RelayState>>,
    Path((address, sequence)): Path<(String, i64)>,
    headers: HeaderMap,
) -> RelayResult<Response> {
    let mut transaction = state.pool.begin().await?;
    let queue = lock_queue(
        &state,
        &mut transaction,
        &address,
        &headers,
        QueueRole::Receive,
        false,
    )
    .await?;
    let row = sqlx::query(
        "SELECT ciphertext, protocol_version, suite FROM anonymous_relay.objects
         WHERE queue_id = $1 AND sequence = $2 AND status = 'pending' AND kind = 'attachment'
         AND expires_at > clock_timestamp()",
    )
    .bind(queue)
    .bind(sequence)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(RelayError::missing)?;
    if state
        .policy
        .suite(row.get("protocol_version"), row.get::<&str, _>("suite"))
        .is_none()
    {
        return Err(RelayError::policy());
    }
    let bytes: Vec<u8> = row.get("ciphertext");
    transaction.commit().await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CONTENT_DISPOSITION, "attachment"),
        ],
        bytes,
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Withdrawal {
    deletion_credential: String,
}

async fn withdraw_object(
    State(state): State<Arc<RelayState>>,
    Path((address, sequence)): Path<(String, i64)>,
    headers: HeaderMap,
    RelayJson(request): RelayJson<Withdrawal>,
) -> RelayResult<StandardResponse> {
    if !valid_identifier(&request.deletion_credential) {
        return Err(RelayError::unauthorized());
    }
    let mut transaction = state.pool.begin().await?;
    let queue = lock_queue(
        &state,
        &mut transaction,
        &address,
        &headers,
        QueueRole::Send,
        false,
    )
    .await?;
    let (identifier, digest): (String,Vec<u8>) = sqlx::query_as(
        "SELECT transaction_identifier, deletion_digest FROM anonymous_relay.objects WHERE queue_id = $1 AND sequence = $2",
    ).bind(queue).bind(sequence).fetch_optional(&mut *transaction).await?.ok_or_else(RelayError::missing)?;
    let scope = format!("{queue}:{identifier}");
    verify_slices_are_equal(
        &capability_digest(&state, &scope, "delete", &request.deletion_credential),
        &digest,
    )
    .map_err(|_| RelayError::unauthorized())?;
    let data = finish_object(&mut transaction, queue, sequence, "withdrawn").await?;
    transaction.commit().await?;
    Ok(success(StatusCode::OK, data))
}

async fn acknowledge(
    State(state): State<Arc<RelayState>>,
    Path((address, sequence)): Path<(String, i64)>,
    headers: HeaderMap,
) -> RelayResult<StandardResponse> {
    let mut transaction = state.pool.begin().await?;
    let queue = lock_queue(
        &state,
        &mut transaction,
        &address,
        &headers,
        QueueRole::Receive,
        false,
    )
    .await?;
    let data = finish_object(&mut transaction, queue, sequence, "received").await?;
    transaction.commit().await?;
    Ok(success(StatusCode::OK, data))
}

async fn finish_object(
    transaction: &mut Transaction<'_, Postgres>,
    queue: i64,
    sequence: i64,
    status: &str,
) -> RelayResult<Value> {
    sqlx::query(
        "UPDATE anonymous_relay.objects SET status = CASE WHEN expires_at <= clock_timestamp() THEN 'expired' ELSE $3 END,
           ciphertext = NULL, purge_at = clock_timestamp() + make_interval(secs => $4::double precision)
         WHERE queue_id = $1 AND sequence = $2 AND status = 'pending'",
    ).bind(queue).bind(sequence).bind(status).bind(TERMINAL_RETENTION_SECONDS as f64).execute(&mut **transaction).await?;
    let row = sqlx::query("SELECT sequence,status,expires_at FROM anonymous_relay.objects WHERE queue_id = $1 AND sequence = $2")
        .bind(queue).bind(sequence).fetch_optional(&mut **transaction).await?.ok_or_else(RelayError::missing)?;
    Ok(object_state(&row))
}

async fn rotate_queue(
    State(state): State<Arc<RelayState>>,
    Path(address): Path<String>,
    headers: HeaderMap,
    RelayJson(credentials): RelayJson<Credentials>,
) -> RelayResult<StandardResponse> {
    credentials.validate()?;
    let mut transaction = state.pool.begin().await?;
    let queue = lock_queue(
        &state,
        &mut transaction,
        &address,
        &headers,
        QueueRole::Manage,
        false,
    )
    .await?;
    let addresses = Addresses::from_credentials(&credentials);
    sqlx::query(
        "UPDATE anonymous_relay.queues SET send_address=$2,receive_address=$3,manage_address=$4,
         send_digest=$5,receive_digest=$6,manage_digest=$7,expires_at=$8 WHERE id=$1",
    )
    .bind(queue)
    .bind(&addresses.send_address)
    .bind(&addresses.receive_address)
    .bind(&addresses.manage_address)
    .bind(capability_digest(
        &state,
        &addresses.send_address,
        "send",
        &credentials.send_credential,
    ))
    .bind(capability_digest(
        &state,
        &addresses.receive_address,
        "receive",
        &credentials.receive_credential,
    ))
    .bind(capability_digest(
        &state,
        &addresses.manage_address,
        "manage",
        &credentials.manage_credential,
    ))
    .bind(addresses.expires_at)
    .execute(&mut *transaction)
    .await?;
    sqlx::query("DELETE FROM anonymous_relay.invitations WHERE queue_id = $1")
        .bind(queue)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(success(StatusCode::OK, json!(addresses)))
}

async fn queue_information(
    State(state): State<Arc<RelayState>>,
    Path(address): Path<String>,
    headers: HeaderMap,
) -> RelayResult<StandardResponse> {
    let mut transaction = state.pool.begin().await?;
    let queue = lock_queue(
        &state,
        &mut transaction,
        &address,
        &headers,
        QueueRole::Manage,
        false,
    )
    .await?;
    let row = sqlx::query("SELECT send_address,receive_address,manage_address,expires_at FROM anonymous_relay.queues WHERE id=$1")
        .bind(queue).fetch_one(&mut *transaction).await?;
    Ok(success(
        StatusCode::OK,
        json!(Addresses {
            send_address: row.get("send_address"),
            receive_address: row.get("receive_address"),
            manage_address: row.get("manage_address"),
            expires_at: row.get("expires_at")
        }),
    ))
}

async fn delete_queue(
    State(state): State<Arc<RelayState>>,
    Path(address): Path<String>,
    headers: HeaderMap,
) -> RelayResult<StandardResponse> {
    let mut transaction = state.pool.begin().await?;
    let queue = lock_queue(
        &state,
        &mut transaction,
        &address,
        &headers,
        QueueRole::Manage,
        true,
    )
    .await?;
    destroy_queue(&mut transaction, queue).await?;
    transaction.commit().await?;
    Ok(success(StatusCode::OK, json!({"status":"revoked"})))
}

async fn destroy_queue(transaction: &mut Transaction<'_, Postgres>, queue: i64) -> RelayResult<()> {
    sqlx::query("UPDATE anonymous_relay.queues SET revoked_at = COALESCE(revoked_at, clock_timestamp()) WHERE id = $1")
        .bind(queue).execute(&mut **transaction).await?;
    sqlx::query(
        "UPDATE anonymous_relay.objects SET status='queue_revoked',ciphertext=NULL,
                 purge_at=clock_timestamp()+make_interval(secs => $2::double precision)
                 WHERE queue_id=$1 AND status='pending'",
    )
    .bind(queue)
    .bind(TERMINAL_RETENTION_SECONDS as f64)
    .execute(&mut **transaction)
    .await?;
    sqlx::query("DELETE FROM anonymous_relay.invitations WHERE queue_id=$1")
        .bind(queue)
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

async fn clean_expired(state: &RelayState) -> RelayResult<()> {
    let mut transaction = state.pool.begin().await?;
    let queues: Vec<i64> = sqlx::query_scalar(
        "SELECT q.id FROM anonymous_relay.queues q WHERE
          (q.revoked_at IS NULL AND q.expires_at <= clock_timestamp()) OR
          (q.revoked_at IS NOT NULL AND q.revoked_at <= clock_timestamp()-make_interval(secs => $1::double precision)) OR
          EXISTS (SELECT 1 FROM anonymous_relay.objects o WHERE o.queue_id=q.id AND
            ((o.status='pending' AND o.expires_at<=clock_timestamp()) OR o.purge_at<=clock_timestamp())) OR
          EXISTS (SELECT 1 FROM anonymous_relay.invitations i WHERE i.queue_id=q.id AND i.expires_at<=clock_timestamp())
          ORDER BY q.id LIMIT 32 FOR UPDATE SKIP LOCKED",
    ).bind(TERMINAL_RETENTION_SECONDS as f64).fetch_all(&mut *transaction).await?;
    for queue in queues {
        let expired: bool = sqlx::query_scalar("SELECT expires_at <= clock_timestamp() AND revoked_at IS NULL FROM anonymous_relay.queues WHERE id=$1")
            .bind(queue).fetch_one(&mut *transaction).await?;
        if expired {
            destroy_queue(&mut transaction, queue).await?;
        }
        sqlx::query(
            "UPDATE anonymous_relay.objects SET status='expired',ciphertext=NULL,
          purge_at=clock_timestamp()+make_interval(secs => $2::double precision)
          WHERE queue_id=$1 AND status='pending' AND expires_at<=clock_timestamp()",
        )
        .bind(queue)
        .bind(TERMINAL_RETENTION_SECONDS as f64)
        .execute(&mut *transaction)
        .await?;
        sqlx::query(
            "DELETE FROM anonymous_relay.objects WHERE queue_id=$1 AND purge_at<=clock_timestamp()",
        )
        .bind(queue)
        .execute(&mut *transaction)
        .await?;
        sqlx::query("DELETE FROM anonymous_relay.invitations WHERE queue_id=$1 AND expires_at<=clock_timestamp()")
            .bind(queue).execute(&mut *transaction).await?;
        sqlx::query(
            "DELETE FROM anonymous_relay.queues WHERE id=$1
          AND revoked_at<=clock_timestamp()-make_interval(secs => $2::double precision)",
        )
        .bind(queue)
        .bind(TERMINAL_RETENTION_SECONDS as f64)
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(())
}

async fn cleaner(state: Arc<RelayState>) {
    loop {
        if clean_expired(&state).await.is_err() {
            tracing::warn!("Anonymous relay cleanup temporarily unavailable.");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
