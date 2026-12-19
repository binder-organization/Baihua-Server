use super::{
    QueueRole, RelayError, RelayJson, RelayResult, RelayState, authorization, capability_digest,
    lock_queue, success, valid_identifier,
};
use crate::common::StandardResponse;
use aws_lc_rs::{
    constant_time::verify_slices_are_equal,
    signature::{ML_DSA_65, ML_DSA_87, UnparsedPublicKey},
};
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, post};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;
use std::sync::Arc;

pub(super) fn routes() -> Router<Arc<RelayState>> {
    Router::new()
        .route("/api/v1/relay/manage/{address}/invitations", post(create))
        .route(
            "/api/v1/relay/manage/{address}/invitations/{invitation_address}",
            delete(revoke),
        )
        .route(
            "/api/v1/relay/invitations/{invitation_address}/claim",
            post(claim),
        )
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PublicBundle {
    protocol_version: i32,
    suite: String,
    identity_key: String,
    classical_public_key: String,
    encapsulation_public_key: String,
    signature: String,
    credential_envelope: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInvitation {
    invitation_address: String,
    invitation_credential: String,
    retention_seconds: i64,
    bundle: PublicBundle,
}

fn decode_exact(value: &str, length: usize) -> RelayResult<Vec<u8>> {
    if value.len() != length.div_ceil(3) * 4 {
        return Err(RelayError::invalid());
    }
    let bytes = STANDARD.decode(value).map_err(|_| RelayError::invalid())?;
    if bytes.len() != length {
        return Err(RelayError::invalid());
    }
    Ok(bytes)
}

async fn create(
    State(state): State<Arc<RelayState>>,
    Path(address): Path<String>,
    headers: HeaderMap,
    RelayJson(request): RelayJson<CreateInvitation>,
) -> RelayResult<StandardResponse> {
    if !valid_identifier(&request.invitation_address)
        || !valid_identifier(&request.invitation_credential)
        || !(1..=86400).contains(&request.retention_seconds)
    {
        return Err(RelayError::invalid());
    }
    let suite = state
        .policy
        .suite(request.bundle.protocol_version, &request.bundle.suite)
        .ok_or_else(RelayError::policy)?;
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
    let (send_address, queue_expiry): (String, DateTime<Utc>) =
        sqlx::query_as("SELECT send_address, expires_at FROM anonymous_relay.queues WHERE id=$1")
            .bind(queue)
            .fetch_one(&mut *transaction)
            .await?;
    let classical = decode_exact(&request.bundle.classical_public_key, 32)?;
    if classical.iter().all(|byte| *byte == 0) {
        return Err(RelayError::invalid());
    }
    let encapsulation = decode_exact(
        &request.bundle.encapsulation_public_key,
        suite.encapsulation_public_key_bytes(),
    )?;
    let algorithm = if suite.encapsulation_public_key_bytes() == 1568 {
        &aws_lc_rs::kem::ML_KEM_1024
    } else {
        &aws_lc_rs::kem::ML_KEM_768
    };
    aws_lc_rs::kem::EncapsulationKey::new(algorithm, &encapsulation)
        .map_err(|_| RelayError::invalid())?;
    let envelope = STANDARD
        .decode(&request.bundle.credential_envelope)
        .map_err(|_| RelayError::invalid())?;
    if !(28..=512).contains(&envelope.len()) {
        return Err(RelayError::invalid());
    }
    let signed = serde_json::to_vec(&json!([
        "baihua-relay-invitation-v1",
        send_address,
        request.invitation_address,
        request.bundle.protocol_version,
        request.bundle.suite,
        request.bundle.identity_key,
        request.bundle.classical_public_key,
        request.bundle.encapsulation_public_key,
        request.bundle.credential_envelope
    ]))
    .map_err(|_| RelayError::invalid())?;
    let (identity, signature) = if suite.identity_signature == "ML-DSA-87" {
        (
            decode_exact(&request.bundle.identity_key, 2592)?,
            decode_exact(&request.bundle.signature, 4627)?,
        )
    } else {
        (
            decode_exact(&request.bundle.identity_key, 1952)?,
            decode_exact(&request.bundle.signature, 3309)?,
        )
    };
    let verified = if suite.identity_signature == "ML-DSA-87" {
        UnparsedPublicKey::new(&ML_DSA_87, identity).verify(&signed, &signature)
    } else {
        UnparsedPublicKey::new(&ML_DSA_65, identity).verify(&signed, &signature)
    };
    verified.map_err(|_| RelayError::invalid())?;

    let digest = capability_digest(
        &state,
        &request.invitation_address,
        "invite",
        &request.invitation_credential,
    );
    let bundle = json!(request.bundle);
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM anonymous_relay.invitations WHERE queue_id=$1")
            .bind(queue)
            .fetch_one(&mut *transaction)
            .await?;
    if count >= 16 {
        return Err(RelayError::capacity());
    }
    let expiry =
        (Utc::now() + chrono::Duration::seconds(request.retention_seconds)).min(queue_expiry);
    let inserted = sqlx::query(
        "INSERT INTO anonymous_relay.invitations (address,queue_id,invitation_digest,public_bundle,protocol_version,suite,expires_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING",
    ).bind(&request.invitation_address).bind(queue).bind(digest).bind(bundle)
       .bind(request.bundle.protocol_version).bind(&request.bundle.suite).bind(expiry)
       .execute(&mut *transaction).await?.rows_affected();
    if inserted == 0 {
        return Err(RelayError::conflict());
    }
    transaction.commit().await?;
    Ok(success(
        StatusCode::CREATED,
        json!({"invitation_address":request.invitation_address,"expires_at":expiry}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimInvitation {
    claim_credential: String,
}

async fn claim(
    State(state): State<Arc<RelayState>>,
    Path(address): Path<String>,
    headers: HeaderMap,
    RelayJson(request): RelayJson<ClaimInvitation>,
) -> RelayResult<StandardResponse> {
    let credential = authorization(&headers)?;
    if !valid_identifier(&address) || !valid_identifier(&request.claim_credential) {
        return Err(RelayError::unauthorized());
    }
    let mut transaction = state.pool.begin().await?;
    // Lock the queue ahead of the invitation to serialize revocation, rotation and claiming.
    let queue: i64 = sqlx::query_scalar(
        "SELECT q.id FROM anonymous_relay.queues q JOIN anonymous_relay.invitations i ON i.queue_id=q.id
         WHERE i.address=$1 AND q.revoked_at IS NULL AND q.expires_at>clock_timestamp() FOR UPDATE OF q",
    ).bind(&address).fetch_optional(&mut *transaction).await?.ok_or_else(RelayError::missing)?;
    let row = sqlx::query(
        "SELECT invitation_digest, claim_digest, public_bundle, protocol_version, suite FROM anonymous_relay.invitations
         WHERE address=$1 AND queue_id=$2 AND expires_at>clock_timestamp() FOR UPDATE",
    ).bind(&address).bind(queue).fetch_optional(&mut *transaction).await?.ok_or_else(RelayError::missing)?;
    verify_slices_are_equal(
        &row.get::<Vec<u8>, _>("invitation_digest"),
        &capability_digest(&state, &address, "invite", credential),
    )
    .map_err(|_| RelayError::unauthorized())?;
    if state
        .policy
        .suite(row.get("protocol_version"), row.get::<&str, _>("suite"))
        .is_none()
    {
        return Err(RelayError::policy());
    }
    let claim_digest = capability_digest(&state, &address, "claim", &request.claim_credential);
    if let Some(existing) = row.get::<Option<Vec<u8>>, _>("claim_digest") {
        verify_slices_are_equal(&existing, &claim_digest).map_err(|_| RelayError::conflict())?;
    } else {
        sqlx::query("UPDATE anonymous_relay.invitations SET claim_digest=$2 WHERE address=$1")
            .bind(&address)
            .bind(claim_digest)
            .execute(&mut *transaction)
            .await?;
    }
    let send_address: String =
        sqlx::query_scalar("SELECT send_address FROM anonymous_relay.queues WHERE id=$1")
            .bind(queue)
            .fetch_one(&mut *transaction)
            .await?;
    let bundle: Value = row.get("public_bundle");
    transaction.commit().await?;
    Ok(success(
        StatusCode::OK,
        json!({"send_address":send_address,"bundle":bundle}),
    ))
}

async fn revoke(
    State(state): State<Arc<RelayState>>,
    Path((address, invitation_address)): Path<(String, String)>,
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
    sqlx::query("DELETE FROM anonymous_relay.invitations WHERE queue_id=$1 AND address=$2")
        .bind(queue)
        .bind(invitation_address)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(success(StatusCode::OK, json!({"status":"revoked"})))
}
