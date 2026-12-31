use crate::ServerState;
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::common::extractor::JsonBody;
use crate::middleware::authenticate::AuthenticatedUser;
use aws_lc_rs::constant_time::verify_slices_are_equal;
use axum::Extension;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Row, Transaction};
use std::sync::Arc;
use uuid::Uuid;

pub(super) fn routes() -> Router<Arc<ServerState>> {
    Router::new()
        .route(
            "/encryption/devices/{device_id}/revoke",
            post(revoke_device),
        )
        .route("/encryption/devices/{device_id}/sync", get(synchronize))
        .route(
            "/encryption/devices/{device_id}/acknowledgements",
            put(acknowledge),
        )
        .route(
            "/encryption/devices/{device_id}/attachments/{event_id}",
            get(download_attachment),
        )
}

fn success(status: StatusCode, message: &str, data: Value) -> StandardResponse {
    StandardResponse::success(status, message.to_string(), data)
}

fn validation(message: &str) -> ErrorResponse {
    ErrorResponse::Validation(message.to_string())
}

fn device_authentication_error() -> ErrorResponse {
    ErrorResponse::Authentication("An active device credential is required.".to_string())
}

async fn lock_accounts(
    transaction: &mut Transaction<'_, Postgres>,
    user: &AuthenticatedUser,
    accounts: &[Uuid],
) -> Result<(), ErrorResponse> {
    let rows = sqlx::query(
        "SELECT id, token_version FROM users WHERE id = ANY($1)
          AND is_enabled AND email_verified_at IS NOT NULL ORDER BY id FOR NO KEY UPDATE",
    )
    .bind(accounts)
    .fetch_all(&mut **transaction)
    .await?;
    if !rows.iter().any(|row| {
        row.get::<Uuid, _>("id") == user.user_id
            && row.get::<i64, _>("token_version") == user.token_version
    }) {
        return Err(ErrorResponse::Authentication(
            "Account session is unavailable.".to_string(),
        ));
    }
    user.require_active_session(&mut **transaction).await
}

async fn verify_device(
    transaction: &mut Transaction<'_, Postgres>,
    user: &AuthenticatedUser,
    headers: &HeaderMap,
    device_id: Uuid,
) -> Result<String, ErrorResponse> {
    let secret = headers
        .get("x-baihua-device-credential")
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() == 43)
        .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
        .ok_or_else(device_authentication_error)?;
    let row = sqlx::query(
        "SELECT protocol, credential_digest FROM encryption_devices
         WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(device_id)
    .bind(user.user_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(device_authentication_error)?;
    let digest = row.get::<Vec<u8>, _>("credential_digest");
    verify_slices_are_equal(&Sha256::digest(secret), &digest)
        .map_err(|_| device_authentication_error())?;
    Ok(row.get("protocol"))
}

async fn revoke_device(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(device_id): Path<Uuid>,
) -> Result<StandardResponse, ErrorResponse> {
    let mut transaction = state.pool.begin().await?;
    lock_accounts(&mut transaction, &user, &[user.user_id]).await?;
    let version: i64 = sqlx::query_scalar(
        "UPDATE encryption_devices SET revoked_at = COALESCE(revoked_at, clock_timestamp()),
         revoked_version = COALESCE(revoked_version, nextval('encryption_device_directory_version'))
         WHERE id = $1 AND user_id = $2 RETURNING revoked_version",
    )
    .bind(device_id)
    .bind(user.user_id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| ErrorResponse::NotFound("Device is unavailable.".to_string()))?;
    transaction.commit().await?;
    state.connection_manager.notify_encryption_device(device_id);
    Ok(success(
        StatusCode::OK,
        "Device revoked.",
        json!({"revoked_version": version}),
    ))
}

#[derive(Deserialize)]
struct SynchronizationQuery {
    after: Option<String>,
    limit: Option<i64>,
    wait_seconds: Option<u64>,
}

fn device_cursor(account_id: Uuid, device_id: Uuid, sequence: i64) -> String {
    let mut bytes = [0_u8; 40];
    bytes[..16].copy_from_slice(account_id.as_bytes());
    bytes[16..32].copy_from_slice(device_id.as_bytes());
    bytes[32..].copy_from_slice(&sequence.to_be_bytes());
    URL_SAFE_NO_PAD.encode(bytes)
}

fn read_cursor(
    cursor: Option<&str>,
    account_id: Uuid,
    device_id: Uuid,
) -> Result<i64, ErrorResponse> {
    let Some(cursor) = cursor else {
        return Ok(0);
    };
    let bytes = URL_SAFE_NO_PAD
        .decode(cursor)
        .map_err(|_| validation("Invalid device cursor."))?;
    if bytes.len() != 40
        || bytes[..16] != *account_id.as_bytes()
        || bytes[16..32] != *device_id.as_bytes()
    {
        return Err(validation(
            "Cursor belongs to a different account or device.",
        ));
    }
    let mut sequence_bytes = [0_u8; 8];
    sequence_bytes.copy_from_slice(&bytes[32..]);
    let sequence = i64::from_be_bytes(sequence_bytes);
    if sequence < 0 {
        return Err(validation("Invalid delivery sequence."));
    }
    Ok(sequence)
}

async fn synchronize(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(device_id): Path<Uuid>,
    Query(query): Query<SynchronizationQuery>,
    headers: HeaderMap,
) -> Result<StandardResponse, ErrorResponse> {
    let limit = query.limit.unwrap_or(25);
    let wait = query.wait_seconds.unwrap_or(0);
    if !(1..=50).contains(&limit) || wait > 10 {
        return Err(validation(
            "Supply a limit of 1 to 50 and a wait of up to 10 seconds.",
        ));
    }
    let after = read_cursor(query.after.as_deref(), user.user_id, device_id)?;
    let mut notifications = state.connection_manager.encryption_device_notifications();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(wait);
    let rows = loop {
        let mut transaction = state.pool.begin().await?;
        lock_accounts(&mut transaction, &user, &[user.user_id]).await?;
        verify_device(&mut transaction, &user, &headers, device_id).await?;
        let rows = sqlx::query(
            "SELECT delivery.sequence AS delivery_sequence, delivery.acknowledged_at,
                    event.id, event.room_id, event.sequence, event.sender_device_id,
                    event.protocol, event.event_kind, event.created_at, event.directory_version,
                    CASE WHEN event.event_kind = 'message' THEN delivery.ciphertext END AS ciphertext,
                    octet_length(delivery.ciphertext) AS byte_size
             FROM end_to_end_deliveries AS delivery
             JOIN end_to_end_events AS event ON event.id = delivery.event_id
             JOIN room_members ON room_members.room_id = event.room_id AND room_members.user_id = $2
             WHERE delivery.device_id = $1 AND delivery.sequence > $3
             ORDER BY delivery.sequence LIMIT $4",
        ).bind(device_id).bind(user.user_id).bind(after).bind(limit + 1)
            .fetch_all(&mut *transaction).await?;
        transaction.commit().await?;
        if !rows.is_empty() || tokio::time::Instant::now() >= deadline {
            break rows;
        }
        let _ = tokio::time::timeout_at(deadline, async {
            while let Ok(changed_device) = notifications.recv().await {
                if changed_device == device_id {
                    break;
                }
            }
        })
        .await;
    };
    let page = rows.iter().take(limit as usize);
    let next = page
        .clone()
        .last()
        .map_or(after, |row| row.get("delivery_sequence"));
    let deliveries: Vec<_> = page.map(|row| {
        let event_id: Uuid = row.get("id");
        let kind: &str = row.get("event_kind");
        json!({
            "event_id": event_id,
            "room_id": row.get::<Uuid, _>("room_id"),
            "room_sequence": row.get::<i64, _>("sequence"),
            "sender_device_id": row.get::<Uuid, _>("sender_device_id"),
            "protocol": row.get::<&str, _>("protocol"),
            "kind": kind,
            "created_at": row.get::<DateTime<Utc>, _>("created_at"),
            "directory_version": row.get::<i64, _>("directory_version"),
            "ciphertext": row.get::<Option<Vec<u8>>, _>("ciphertext").map(|bytes| STANDARD.encode(bytes)),
            "byte_size": row.get::<i32, _>("byte_size"),
            "acknowledged_at": row.get::<Option<DateTime<Utc>>, _>("acknowledged_at"),
            "download_url": (kind == "attachment").then(|| format!(
                "/api/v1/chat/encryption/devices/{device_id}/attachments/{event_id}"
            )),
        })
    }).collect();
    Ok(success(
        StatusCode::OK,
        "Device deliveries retrieved.",
        json!({
            "deliveries": deliveries, "next_cursor": device_cursor(user.user_id, device_id, next),
            "has_more": rows.len() > limit as usize,
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Acknowledgement {
    event_ids: Vec<Uuid>,
}

async fn acknowledge(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(device_id): Path<Uuid>,
    headers: HeaderMap,
    JsonBody(request): JsonBody<Acknowledgement>,
) -> Result<StandardResponse, ErrorResponse> {
    let mut event_ids = request.event_ids;
    if event_ids.is_empty() || event_ids.len() > 50 {
        return Err(validation("Supply between 1 and 50 event identifiers."));
    }
    event_ids.sort_unstable();
    event_ids.dedup();
    let mut transaction = state.pool.begin().await?;
    lock_accounts(&mut transaction, &user, &[user.user_id]).await?;
    verify_device(&mut transaction, &user, &headers, device_id).await?;
    let updated = sqlx::query(
        "UPDATE end_to_end_deliveries AS delivery
         SET acknowledged_at = COALESCE(delivery.acknowledged_at, clock_timestamp())
         FROM end_to_end_events AS event JOIN room_members
           ON room_members.room_id = event.room_id AND room_members.user_id = $2
         WHERE delivery.device_id = $1 AND delivery.event_id = event.id AND event.id = ANY($3)",
    )
    .bind(device_id)
    .bind(user.user_id)
    .bind(&event_ids)
    .execute(&mut *transaction)
    .await?
    .rows_affected();
    if updated != event_ids.len() as u64 {
        return Err(ErrorResponse::NotFound(
            "A delivery is unavailable.".to_string(),
        ));
    }
    transaction.commit().await?;
    Ok(success(
        StatusCode::OK,
        "Deliveries acknowledged.",
        json!({"count": updated}),
    ))
}

async fn download_attachment(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path((device_id, event_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<([(axum::http::HeaderName, &'static str); 2], Vec<u8>), ErrorResponse> {
    let mut transaction = state.pool.begin().await?;
    lock_accounts(&mut transaction, &user, &[user.user_id]).await?;
    verify_device(&mut transaction, &user, &headers, device_id).await?;
    let bytes = sqlx::query_scalar(
        "SELECT delivery.ciphertext FROM end_to_end_deliveries AS delivery
         JOIN end_to_end_events AS event ON event.id = delivery.event_id
         JOIN room_members ON room_members.room_id = event.room_id AND room_members.user_id = $2
         WHERE delivery.device_id = $1 AND event.id = $3 AND event.event_kind = 'attachment'",
    )
    .bind(device_id)
    .bind(user.user_id)
    .bind(event_id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| ErrorResponse::NotFound("Attachment is unavailable.".to_string()))?;
    transaction.commit().await?;
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, "application/octet-stream"),
            (axum::http::header::CONTENT_DISPOSITION, "attachment"),
        ],
        bytes,
    ))
}
