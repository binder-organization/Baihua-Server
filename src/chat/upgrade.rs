use super::file::{self, StoredAttachment};
use super::managed::{self, VaultTransit};
use super::message::{self, ProtectedMessage};
use super::{invitation, reaction, request};
use crate::ServerState;
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::middleware::authenticate::AuthenticatedUser;
use axum::Extension;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::{Acquire, Postgres, Row, Transaction};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

pub(super) async fn start(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(room_id): Path<Uuid>,
) -> Result<StandardResponse, ErrorResponse> {
    let mut transaction = state.pool.begin().await?;
    super::lock_active_user(&mut transaction, user.user_id).await?;
    user.require_active_session(&mut *transaction).await?;
    // Wait for existing uploads before enabling the encrypted write policy.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("room-encryption-upload:{room_id}"))
        .execute(&mut *transaction)
        .await?;
    let end_to_end = super::lock_room(&mut transaction, room_id).await?;
    super::require_room_administrator(&mut transaction, room_id, user.user_id).await?;
    if end_to_end {
        return Err(ErrorResponse::Conflict(
            "Only ordinary rooms can start a managed upgrade.".to_string(),
        ));
    }
    let mut status = status_data(&mut transaction, room_id).await?;
    if status["status"] != "completed"
        && status["status"] != "not_started"
        && status["direction"] == "downgrade"
    {
        return Err(ErrorResponse::Conflict(
            "A downgrade is already active.".to_string(),
        ));
    }
    if status["encryption_mode"] == "ordinary"
        && matches!(status["status"].as_str(), Some("not_started" | "completed"))
    {
        let name: String = sqlx::query_scalar("SELECT name FROM rooms WHERE id = $1")
            .bind(room_id)
            .fetch_one(&mut *transaction)
            .await?;
        let (protected_name, index_key) = managed::provision_room(&state, room_id, &name).await?;
        sqlx::query(
            "UPDATE rooms SET name = NULL, managed_name = $2, managed_reaction_key = $3, managed_writes = true WHERE id = $1",
        ).bind(room_id).bind(protected_name).bind(index_key).execute(&mut *transaction).await?;
        sqlx::query(
            "INSERT INTO room_encryption_upgrades (room_id, id, requested_by, direction, status, converted_objects, switched_at)
             VALUES ($1, $2, $3, 'upgrade', 'running', 1, clock_timestamp())
             ON CONFLICT (room_id) DO UPDATE SET id = EXCLUDED.id, requested_by = EXCLUDED.requested_by,
             direction = 'upgrade', status = 'running', converted_objects = 1, switched_at = EXCLUDED.switched_at,
             completed_at = NULL, retry_at = NULL, failure_reason = NULL, confirmation_expires_at = NULL,
             member_snapshot = NULL, remaining_confirmations = '{}', notice_id = NULL",
        ).bind(room_id).bind(Uuid::now_v7()).bind(user.user_id).execute(&mut *transaction).await?;
        status = status_data(&mut transaction, room_id).await?;
    } else if status["status"] == "failed" {
        sqlx::query(
            "UPDATE room_encryption_upgrades SET retry_at = clock_timestamp() WHERE room_id = $1",
        )
        .bind(room_id)
        .execute(&mut *transaction)
        .await?;
        status = status_data(&mut transaction, room_id).await?;
    }
    transaction.commit().await?;
    let response_status = if status["status"] == "completed" {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    Ok(StandardResponse::success(
        response_status,
        "Room upgrade status retrieved.".to_string(),
        status,
    ))
}

pub(super) async fn downgrade(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(room_id): Path<Uuid>,
) -> Result<StandardResponse, ErrorResponse> {
    let mut transaction = state.pool.begin().await?;
    super::lock_active_user(&mut transaction, user.user_id).await?;
    user.require_active_session(&mut *transaction).await?;
    super::lock_room(&mut transaction, room_id).await?;
    super::require_room_administrator(&mut transaction, room_id, user.user_id).await?;
    let status = status_data(&mut transaction, room_id).await?;
    let status_name = status["status"].as_str().unwrap_or_default();
    if matches!(status_name, "running" | "failed") {
        if status["direction"] != "downgrade" {
            return Err(ErrorResponse::Conflict(
                "An upgrade is already active.".to_string(),
            ));
        }
        if status_name == "failed" {
            sqlx::query("UPDATE room_encryption_upgrades SET retry_at = clock_timestamp() WHERE room_id = $1")
                .bind(room_id).execute(&mut *transaction).await?;
        }
        let data = status_data(&mut transaction, room_id).await?;
        transaction.commit().await?;
        return Ok(StandardResponse::success(
            StatusCode::ACCEPTED,
            "Room downgrade status retrieved.".to_string(),
            data,
        ));
    }
    if status["encryption_mode"] == "ordinary"
        && status["direction"] == "downgrade"
        && status_name == "completed"
    {
        return Ok(StandardResponse::success(
            StatusCode::OK,
            "Room already downgraded.".to_string(),
            status,
        ));
    }
    if status["encryption_mode"] != "server_managed" {
        return Err(ErrorResponse::Conflict(
            "Only managed rooms can be downgraded.".to_string(),
        ));
    }
    if status_name == "awaiting_confirmation" {
        let available: bool = sqlx::query_scalar(
            "SELECT confirmation_expires_at > clock_timestamp()
             AND member_snapshot = (SELECT jsonb_agg(jsonb_build_array(user_id, role, joined_at) ORDER BY user_id)
                                    FROM room_members WHERE room_id = $1)
             FROM room_encryption_upgrades WHERE room_id = $1",
        ).bind(room_id).fetch_one(&mut *transaction).await?;
        if available {
            transaction.commit().await?;
            return Ok(StandardResponse::success(
                StatusCode::ACCEPTED,
                "Downgrade confirmation required.".to_string(),
                status,
            ));
        }
    }
    let vault = managed::vault(&state)?;
    let name: Vec<u8> = sqlx::query_scalar("SELECT managed_name FROM rooms WHERE id = $1")
        .bind(room_id)
        .fetch_one(&mut *transaction)
        .await?;
    let _: String = vault
        .open(managed::room_name_context(room_id), &name)
        .await?;
    let confirmation_id = Uuid::now_v7();
    let notice = super::record_room_event(
        &state,
        &mut transaction,
        room_id,
        user.user_id,
        "Room encryption downgrade requested. Confirmation is required.",
        json!({"type": "encryption_downgrade_requested", "transition_id": confirmation_id}),
    )
    .await?;
    let notice_id = serde_json::from_str::<Value>(&notice)
        .map_err(|_| managed::integrity_failure())?["data"]["id"]
        .as_str()
        .and_then(|value| Uuid::parse_str(value).ok());
    sqlx::query(
        "INSERT INTO room_encryption_upgrades
         (room_id, id, requested_by, direction, status, confirmation_expires_at, member_snapshot,
          remaining_confirmations, notice_id)
         SELECT rooms.id, $2, $3, 'downgrade', 'awaiting_confirmation',
                clock_timestamp() + interval '15 minutes',
                (SELECT jsonb_agg(jsonb_build_array(user_id, role, joined_at) ORDER BY user_id)
                 FROM room_members WHERE room_id = $1),
                ARRAY[$3]::UUID[], $4
         FROM rooms WHERE rooms.id = $1
         ON CONFLICT (room_id) DO UPDATE SET id = EXCLUDED.id, requested_by = EXCLUDED.requested_by,
         direction = 'downgrade', status = 'awaiting_confirmation', converted_objects = 0,
         switched_at = NULL, completed_at = NULL, retry_at = NULL, failure_reason = NULL,
         confirmation_expires_at = EXCLUDED.confirmation_expires_at,
         member_snapshot = EXCLUDED.member_snapshot, remaining_confirmations = EXCLUDED.remaining_confirmations,
         notice_id = EXCLUDED.notice_id",
    ).bind(room_id).bind(confirmation_id).bind(user.user_id).bind(notice_id).execute(&mut *transaction).await?;
    let data = status_data(&mut transaction, room_id).await?;
    transaction.commit().await?;
    state.connection_manager.broadcast(room_id, &notice);
    Ok(StandardResponse::success(
        StatusCode::ACCEPTED,
        "Downgrade confirmation required.".to_string(),
        data,
    ))
}

pub(super) async fn confirm_downgrade(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path((room_id, transition_id)): Path<(Uuid, Uuid)>,
) -> Result<StandardResponse, ErrorResponse> {
    let mut transaction = state.pool.begin().await?;
    super::lock_active_user(&mut transaction, user.user_id).await?;
    user.require_active_session(&mut *transaction).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("room-encryption-upload:{room_id}"))
        .execute(&mut *transaction)
        .await?;
    super::lock_room(&mut transaction, room_id).await?;
    if !super::is_room_member(&mut *transaction, room_id, user.user_id).await? {
        return Err(ErrorResponse::Forbidden(
            "You are not a member of this room.".to_string(),
        ));
    }
    super::require_room_administrator(&mut transaction, room_id, user.user_id).await?;
    let task = sqlx::query(
        "SELECT status,
          confirmation_expires_at > clock_timestamp() AS unexpired,
          member_snapshot = (SELECT jsonb_agg(jsonb_build_array(user_id, role, joined_at) ORDER BY user_id)
                              FROM room_members WHERE room_id = $1) AS members_unchanged
         FROM room_encryption_upgrades WHERE room_id = $1 AND id = $2 AND direction = 'downgrade'",
    ).bind(room_id).bind(transition_id).fetch_optional(&mut *transaction).await?
        .ok_or_else(|| ErrorResponse::NotFound("Downgrade confirmation not found.".to_string()))?;
    if task.get::<&str, _>("status") != "awaiting_confirmation" {
        return Ok(StandardResponse::success(
            StatusCode::OK,
            "Room downgrade status retrieved.".to_string(),
            status_data(&mut transaction, room_id).await?,
        ));
    }
    if !task.get::<bool, _>("unexpired") || !task.get::<bool, _>("members_unchanged") {
        return Err(ErrorResponse::Conflict(
            "The confirmation expired or room membership changed. Request a new downgrade."
                .to_string(),
        ));
    }
    // Any current administrator can confirm the pending downgrade.
    let vault = managed::vault(&state)?;
    let name: Vec<u8> = sqlx::query_scalar("SELECT managed_name FROM rooms WHERE id = $1")
        .bind(room_id)
        .fetch_one(&mut *transaction)
        .await?;
    let name: String = vault
        .open(managed::room_name_context(room_id), &name)
        .await?;
    sqlx::query(
        "UPDATE rooms SET name = $2, managed_name = NULL, managed_writes = false WHERE id = $1",
    )
    .bind(room_id)
    .bind(name)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "UPDATE room_encryption_upgrades SET status = 'running', switched_at = clock_timestamp(),
                 converted_objects = 1, remaining_confirmations = '{}' WHERE id = $1",
    )
    .bind(transition_id)
    .execute(&mut *transaction)
    .await?;
    let data = status_data(&mut transaction, room_id).await?;
    transaction.commit().await?;
    state.connection_manager.broadcast(
        room_id,
        &json!({"type":"room_encryption_transition_changed", "data":{"room_id":room_id}})
            .to_string(),
    );
    Ok(StandardResponse::success(
        StatusCode::ACCEPTED,
        "Downgrade confirmation recorded.".to_string(),
        data,
    ))
}

pub(super) async fn cancel_downgrade(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path((room_id, transition_id)): Path<(Uuid, Uuid)>,
) -> Result<StandardResponse, ErrorResponse> {
    let mut transaction = state.pool.begin().await?;
    super::lock_active_user(&mut transaction, user.user_id).await?;
    user.require_active_session(&mut *transaction).await?;
    super::lock_room(&mut transaction, room_id).await?;
    super::require_room_administrator(&mut transaction, room_id, user.user_id).await?;
    let deleted = sqlx::query("DELETE FROM room_encryption_upgrades WHERE room_id = $1 AND id = $2 AND status = 'awaiting_confirmation' AND direction = 'downgrade'")
        .bind(room_id).bind(transition_id).execute(&mut *transaction).await?.rows_affected();
    if deleted == 0 {
        return Err(ErrorResponse::Conflict(
            "Only a downgrade awaiting confirmation may be cancelled.".to_string(),
        ));
    }
    transaction.commit().await?;
    state.connection_manager.broadcast(
        room_id,
        &json!({"type":"room_encryption_transition_changed","data":{"room_id":room_id}})
            .to_string(),
    );
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Downgrade cancelled.".to_string(),
        json!({"room_id":room_id}),
    ))
}

pub(super) async fn get(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(room_id): Path<Uuid>,
) -> Result<StandardResponse, ErrorResponse> {
    let mut transaction = state.pool.begin().await?;
    if super::lock_room(&mut transaction, room_id).await? {
        return Err(ErrorResponse::Conflict(
            "This room has no managed upgrade.".to_string(),
        ));
    }
    if !super::is_room_member(&mut *transaction, room_id, user.user_id).await? {
        return Err(ErrorResponse::Forbidden(
            "You are not a member of this room.".to_string(),
        ));
    }
    let status = status_data(&mut transaction, room_id).await?;
    transaction.commit().await?;
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Room upgrade status retrieved.".to_string(),
        status,
    ))
}

async fn status_data(
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
) -> Result<Value, ErrorResponse> {
    let row = sqlx::query(
        "SELECT upgrade.id, rooms.encryption_mode, upgrade.status, upgrade.converted_objects,
                upgrade.switched_at, upgrade.completed_at, upgrade.retry_at, upgrade.failure_reason,
                upgrade.direction, upgrade.confirmation_expires_at, upgrade.remaining_confirmations, rooms.managed_writes
         FROM rooms LEFT JOIN room_encryption_upgrades AS upgrade ON upgrade.room_id = rooms.id
         WHERE rooms.id = $1",
    )
    .bind(room_id)
    .fetch_one(&mut **transaction)
    .await?;
    let mode: &str = row.get("encryption_mode");
    let status = row
        .get::<Option<&str>, _>("status")
        .unwrap_or(if mode == "server_managed" {
            "completed"
        } else {
            "not_started"
        });
    Ok(json!({
        "room_id": room_id, "upgrade_id": row.get::<Option<Uuid>, _>("id"),
        "transition_id": row.get::<Option<Uuid>, _>("id"),
        "direction": row.get::<Option<String>, _>("direction"),
        "target_mode": row.get::<Option<String>, _>("direction").map(|direction| if direction == "upgrade" { "server_managed" } else { "ordinary" }),
        "encryption_write_mode": if row.get::<bool, _>("managed_writes") { "server_managed" } else { "ordinary" },
        "confirmation_expires_at": row.get::<Option<DateTime<Utc>>, _>("confirmation_expires_at"),
        "remaining_confirmations": row.get::<Option<Vec<Uuid>>, _>("remaining_confirmations").unwrap_or_default().len(),
        "encryption_mode": mode, "status": status,
        "converted_objects": row.get::<Option<i64>, _>("converted_objects").unwrap_or(0),
        "switched_at": row.get::<Option<DateTime<Utc>>, _>("switched_at"),
        "completed_at": row.get::<Option<DateTime<Utc>>, _>("completed_at"),
        "retry_at": row.get::<Option<DateTime<Utc>>, _>("retry_at"),
        "failure_reason": row.get::<Option<String>, _>("failure_reason"),
        "active_data_encrypted": mode == "server_managed" && row.get::<bool, _>("managed_writes"),
        "historical_plaintext_media_retired": null,
    }))
}

pub(crate) async fn worker(state: Arc<ServerState>) {
    let mut shutdown = state.connection_manager.shutdown_notification();
    loop {
        tokio::select! {
            _ = shutdown.recv() => break,
            result = run_one_batch(&state) => {
                let delay = match result {
                    Ok(true) => Duration::from_millis(100),
                    Ok(false) => Duration::from_secs(2),
                    Err(error) => {
                        tracing::warn!("Managed room upgrade worker interrupted: {error}");
                        Duration::from_secs(2)
                    }
                };
                tokio::select! {
                    _ = shutdown.recv() => break,
                    _ = tokio::time::sleep(delay) => {}
                }
            }
        }
    }
}

struct Batch {
    converted: i64,
    backup_attachment: Option<(String, StoredAttachment)>,
    notification: Option<String>,
}

async fn run_one_batch(state: &ServerState) -> Result<bool, ErrorResponse> {
    let mut transaction = state.pool.begin().await?;
    let work = sqlx::query(
        "SELECT rooms.id, upgrade.direction FROM room_encryption_upgrades AS upgrade
         JOIN rooms ON rooms.id = upgrade.room_id
         WHERE upgrade.status IN ('running', 'failed') AND (upgrade.retry_at IS NULL OR upgrade.retry_at <= clock_timestamp())
         ORDER BY upgrade.switched_at, rooms.id LIMIT 1 FOR UPDATE OF rooms SKIP LOCKED",
    ).fetch_optional(&mut *transaction).await?;
    let Some(work) = work else {
        return Ok(false);
    };
    let room_id = work.get("id");
    let mut savepoint = transaction.begin().await?;
    let direction: String = work.get("direction");
    let result = if direction == "downgrade" {
        convert_downgrade(state, &mut savepoint, room_id).await
    } else {
        convert_batch(state, &mut savepoint, room_id).await
    };
    match result {
        Ok(mut batch) => {
            savepoint.commit().await?;
            let completed = batch.notification.is_some();
            sqlx::query(
                "UPDATE room_encryption_upgrades SET status = CASE WHEN $3 THEN 'completed' ELSE 'running' END,
                    converted_objects = converted_objects + $2,
                    completed_at = CASE WHEN $3 THEN clock_timestamp() ELSE NULL END,
                    retry_at = NULL, failure_reason = NULL WHERE room_id = $1",
            ).bind(room_id).bind(batch.converted).bind(completed).execute(&mut *transaction).await?;
            let (old_attachment, new_attachment) = match batch.backup_attachment.take() {
                Some((previous_hash, stored)) => (Some(previous_hash), Some(stored)),
                None => (None, None),
            };
            file::commit_with_attachment(state, transaction, new_attachment).await?;
            if let Some(previous_hash) = old_attachment {
                file::delete_unreferenced_files(state, vec![previous_hash]).await?;
            }
            if let Some(notification) = batch.notification {
                state.connection_manager.broadcast(room_id, &notification);
            }
        }
        Err(error) => {
            savepoint.rollback().await?;
            let failure_reason = match error {
                ErrorResponse::ServiceUnavailable(_) => "key_service_unavailable",
                ErrorResponse::PayloadTooLarge(_) => "storage_capacity",
                _ => "conversion_failed",
            };
            sqlx::query(
                "UPDATE room_encryption_upgrades SET status = 'failed', failure_reason = $2,
                    retry_at = clock_timestamp() + interval '30 seconds' WHERE room_id = $1",
            )
            .bind(room_id)
            .bind(failure_reason)
            .execute(&mut *transaction)
            .await?;
            transaction.commit().await?;
            tracing::warn!(%room_id, failure_reason, "Managed room upgrade batch failed.");
        }
    }
    Ok(true)
}

async fn convert_batch(
    state: &ServerState,
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
) -> Result<Batch, ErrorResponse> {
    let vault = managed::vault(state)?;
    let mut batch = Batch {
        converted: 0,
        backup_attachment: None,
        notification: None,
    };
    batch.converted += convert_messages(vault, transaction, room_id).await?;
    if batch.converted != 0 {
        return Ok(batch);
    }
    batch.converted += convert_message_revisions(vault, transaction, room_id).await?;
    if batch.converted != 0 {
        return Ok(batch);
    }
    batch.converted += convert_invitations_and_requests(vault, transaction, room_id).await?;
    if batch.converted != 0 {
        return Ok(batch);
    }
    batch.converted += convert_reactions(vault, transaction, room_id).await?;
    if batch.converted != 0 {
        return Ok(batch);
    }
    if let Some(replacement) = file::convert_one_attachment(state, transaction, room_id).await? {
        batch.backup_attachment = Some(replacement);
        batch.converted = 1;
        return Ok(batch);
    }

    // The room lock also protects the final absence checks above and the new write policy.
    sqlx::query(
        "UPDATE rooms SET encryption_mode = 'server_managed'
         WHERE id = $1 AND managed_writes AND managed_name IS NOT NULL",
    )
    .bind(room_id)
    .execute(&mut **transaction)
    .await?;
    let event_id = Uuid::now_v7();
    let timestamp = Utc::now();
    let event =
        json!({"type": "encryption_upgrade_completed", "encryption_mode": "server_managed"});
    let payload = ProtectedMessage {
        content: Some("Managed encryption upgrade completed.".to_string()),
        system_event: Some(event.clone()),
        ..ProtectedMessage::default()
    };
    let ciphertext = vault
        .seal(message::message_context(room_id, event_id), &payload)
        .await?;
    sqlx::query(
        "INSERT INTO messages (id, room_id, sender_id, created_at, managed_payload)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(event_id)
    .bind(room_id)
    .bind(Option::<Uuid>::None)
    .bind(timestamp)
    .bind(ciphertext)
    .execute(&mut **transaction)
    .await?;
    batch.notification = Some(
        json!({
            "type": "room_encryption_upgrade_completed",
            "data": {"room_id": room_id, "event_id": event_id, "encryption_mode": "server_managed"},
        })
        .to_string(),
    );
    Ok(batch)
}

async fn convert_messages(
    vault: &VaultTransit,
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
) -> Result<i64, ErrorResponse> {
    let rows = sqlx::query(
        "SELECT id, content, system_event, quote, sticker_emoji, sticker_position
         FROM messages WHERE room_id = $1 AND managed_payload IS NULL AND deleted_at IS NULL
         ORDER BY room_sequence LIMIT 8 FOR UPDATE",
    )
    .bind(room_id)
    .fetch_all(&mut **transaction)
    .await?;
    for (index, row) in rows.iter().enumerate() {
        let message_id = row.get("id");
        let context = message::message_context(room_id, message_id);
        let payload = ProtectedMessage {
            content: row.get("content"),
            system_event: row.get("system_event"),
            quote: row.get("quote"),
            sticker_emoji: row.get("sticker_emoji"),
            sticker_position: row.get("sticker_position"),
        };
        let sealed = vault.seal(context, &payload).await?;
        if index == 0 {
            let verified: ProtectedMessage = vault.open(context, &sealed).await?;
            if serde_json::to_value(&verified).ok() != serde_json::to_value(&payload).ok() {
                return Err(managed::integrity_failure());
            }
        }
        sqlx::query(
            "UPDATE messages SET content = NULL, system_event = NULL, quote = $2, sticker_emoji = NULL,
                sticker_position = NULL, managed_payload = $3 WHERE id = $1",
        ).bind(message_id).bind(message::quote_target(payload.quote.as_ref())).bind(sealed)
            .execute(&mut **transaction).await?;
    }
    Ok(rows.len() as i64)
}

async fn convert_message_revisions(
    vault: &VaultTransit,
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
) -> Result<i64, ErrorResponse> {
    let rows = sqlx::query(
        "SELECT message_revisions.message_id, message_revisions.revision, message_revisions.content
         FROM message_revisions
         JOIN messages ON messages.id = message_revisions.message_id
         WHERE messages.room_id = $1 AND messages.deleted_at IS NULL
           AND message_revisions.managed_payload IS NULL
         ORDER BY messages.room_sequence, message_revisions.revision
         LIMIT 8 FOR UPDATE OF message_revisions",
    )
    .bind(room_id)
    .fetch_all(&mut **transaction)
    .await?;
    for row in &rows {
        let message_id: Uuid = row.get("message_id");
        let revision: i64 = row.get("revision");
        let payload = ProtectedMessage {
            content: row.get("content"),
            ..ProtectedMessage::default()
        };
        let sealed = vault
            .seal(message::message_context(room_id, message_id), &payload)
            .await?;
        sqlx::query(
            "UPDATE message_revisions SET content = NULL, managed_payload = $3
             WHERE message_id = $1 AND revision = $2",
        )
        .bind(message_id)
        .bind(revision)
        .bind(sealed)
        .execute(&mut **transaction)
        .await?;
    }
    Ok(rows.len() as i64)
}

async fn convert_message_revisions_downgrade(
    vault: &VaultTransit,
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
) -> Result<i64, ErrorResponse> {
    let rows = sqlx::query(
        "SELECT message_revisions.message_id, message_revisions.revision,
                message_revisions.managed_payload
         FROM message_revisions
         JOIN messages ON messages.id = message_revisions.message_id
         WHERE messages.room_id = $1
           AND message_revisions.managed_payload IS NOT NULL
         ORDER BY messages.room_sequence, message_revisions.revision
         LIMIT 8 FOR UPDATE OF message_revisions",
    )
    .bind(room_id)
    .fetch_all(&mut **transaction)
    .await?;
    for row in &rows {
        let message_id: Uuid = row.get("message_id");
        let revision: i64 = row.get("revision");
        let sealed: Vec<u8> = row.get("managed_payload");
        let payload: ProtectedMessage = vault
            .open(message::message_context(room_id, message_id), &sealed)
            .await?;
        sqlx::query(
            "UPDATE message_revisions SET content = $3, managed_payload = NULL
             WHERE message_id = $1 AND revision = $2",
        )
        .bind(message_id)
        .bind(revision)
        .bind(payload.content)
        .execute(&mut **transaction)
        .await?;
    }
    Ok(rows.len() as i64)
}

async fn convert_invitations_and_requests(
    vault: &VaultTransit,
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
) -> Result<i64, ErrorResponse> {
    let invitations: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id, message FROM room_invitations WHERE room_id = $1 AND message IS NOT NULL
         ORDER BY id LIMIT 8 FOR UPDATE",
    )
    .bind(room_id)
    .fetch_all(&mut **transaction)
    .await?;
    for (id, message) in &invitations {
        let sealed = vault
            .seal(invitation::invitation_context(room_id, *id), message)
            .await?;
        sqlx::query(
            "UPDATE room_invitations SET message = NULL, managed_message = $2 WHERE id = $1",
        )
        .bind(id)
        .bind(sealed)
        .execute(&mut **transaction)
        .await?;
    }
    let requests: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id, message FROM room_requests WHERE accepted_room_id = $1 AND message IS NOT NULL
         ORDER BY id LIMIT 8 FOR UPDATE",
    )
    .bind(room_id)
    .fetch_all(&mut **transaction)
    .await?;
    for (id, message) in &requests {
        let sealed = vault.seal(request::request_context(*id), message).await?;
        sqlx::query("UPDATE room_requests SET message = NULL, managed_message = $2 WHERE id = $1")
            .bind(id)
            .bind(sealed)
            .execute(&mut **transaction)
            .await?;
    }
    Ok((invitations.len() + requests.len()) as i64)
}

async fn convert_reactions(
    vault: &VaultTransit,
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
) -> Result<i64, ErrorResponse> {
    let reactions: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
        "SELECT reaction.message_id, reaction.user_id, reaction.emoji
         FROM message_reactions AS reaction JOIN messages ON messages.id = reaction.message_id
         WHERE messages.room_id = $1 AND reaction.managed_emoji IS NULL
         ORDER BY reaction.message_id, reaction.user_id, reaction.emoji LIMIT 8 FOR UPDATE OF reaction",
    ).bind(room_id).fetch_all(&mut **transaction).await?;
    if reactions.is_empty() {
        return Ok(0);
    }
    let key = reaction::load_index_key(vault, transaction, room_id).await?;
    for (message_id, user_id, emoji) in &reactions {
        let index = reaction::index_emoji(&key, emoji);
        let context = reaction::reaction_context(room_id, *message_id, *user_id, &index);
        let envelope = vault.seal(context, emoji).await?;
        sqlx::query(
            "UPDATE message_reactions SET emoji = $4, managed_emoji = $5
             WHERE message_id = $1 AND user_id = $2 AND emoji = $3",
        )
        .bind(message_id)
        .bind(user_id)
        .bind(emoji)
        .bind(index)
        .bind(envelope)
        .execute(&mut **transaction)
        .await?;
    }
    Ok(reactions.len() as i64)
}

async fn convert_downgrade(
    state: &ServerState,
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
) -> Result<Batch, ErrorResponse> {
    let vault = managed::vault(state)?;
    let mut batch = Batch {
        converted: 0,
        backup_attachment: None,
        notification: None,
    };
    let messages: Vec<(Uuid, Vec<u8>)> = sqlx::query_as(
        "SELECT id, managed_payload FROM messages
         WHERE room_id = $1 AND managed_payload IS NOT NULL AND deleted_at IS NULL
         ORDER BY room_sequence LIMIT 8 FOR UPDATE",
    )
    .bind(room_id)
    .fetch_all(&mut **transaction)
    .await?;
    for (message_id, sealed) in &messages {
        let payload: ProtectedMessage = vault
            .open(message::message_context(room_id, *message_id), sealed)
            .await?;
        sqlx::query(
            "UPDATE messages SET content = $2, system_event = $3, quote = $4, sticker_emoji = $5,
              sticker_position = $6, managed_payload = NULL WHERE id = $1",
        )
        .bind(message_id)
        .bind(payload.content)
        .bind(payload.system_event)
        .bind(payload.quote)
        .bind(payload.sticker_emoji)
        .bind(payload.sticker_position)
        .execute(&mut **transaction)
        .await?;
    }
    if !messages.is_empty() {
        batch.converted = messages.len() as i64;
        return Ok(batch);
    }
    batch.converted += convert_message_revisions_downgrade(vault, transaction, room_id).await?;
    if batch.converted != 0 {
        return Ok(batch);
    }
    let invitations: Vec<(Uuid, Vec<u8>)> = sqlx::query_as(
        "SELECT id, managed_message FROM room_invitations WHERE room_id = $1 AND managed_message IS NOT NULL
         ORDER BY id LIMIT 8 FOR UPDATE",
    ).bind(room_id).fetch_all(&mut **transaction).await?;
    for (id, sealed) in &invitations {
        let content: String = vault
            .open(invitation::invitation_context(room_id, *id), sealed)
            .await?;
        sqlx::query(
            "UPDATE room_invitations SET message = $2, managed_message = NULL WHERE id = $1",
        )
        .bind(id)
        .bind(content)
        .execute(&mut **transaction)
        .await?;
    }
    let requests: Vec<(Uuid, Vec<u8>)> = sqlx::query_as(
        "SELECT id, managed_message FROM room_requests WHERE accepted_room_id = $1 AND managed_message IS NOT NULL
         ORDER BY id LIMIT 8 FOR UPDATE",
    ).bind(room_id).fetch_all(&mut **transaction).await?;
    for (id, sealed) in &requests {
        let content: String = vault.open(request::request_context(*id), sealed).await?;
        sqlx::query("UPDATE room_requests SET message = $2, managed_message = NULL WHERE id = $1")
            .bind(id)
            .bind(content)
            .execute(&mut **transaction)
            .await?;
    }
    batch.converted = (invitations.len() + requests.len()) as i64;
    if batch.converted != 0 {
        return Ok(batch);
    }

    let reactions: Vec<(Uuid, Uuid, String, Vec<u8>)> = sqlx::query_as(
        "SELECT reaction.message_id, reaction.user_id, reaction.emoji, reaction.managed_emoji
         FROM message_reactions AS reaction JOIN messages ON messages.id = reaction.message_id
         WHERE messages.room_id = $1 AND reaction.managed_emoji IS NOT NULL
         ORDER BY reaction.message_id, reaction.user_id, reaction.emoji LIMIT 8 FOR UPDATE OF reaction",
    ).bind(room_id).fetch_all(&mut **transaction).await?;
    for (message_id, user_id, index, sealed) in &reactions {
        let context = reaction::reaction_context(room_id, *message_id, *user_id, index);
        let emoji: String = vault.open(context, sealed).await?;
        sqlx::query(
            "UPDATE message_reactions SET emoji = $4, managed_emoji = NULL
                     WHERE message_id = $1 AND user_id = $2 AND emoji = $3",
        )
        .bind(message_id)
        .bind(user_id)
        .bind(index)
        .bind(emoji)
        .execute(&mut **transaction)
        .await?;
    }
    if !reactions.is_empty() {
        batch.converted = reactions.len() as i64;
        return Ok(batch);
    }
    if let Some(replacement) = file::restore_one_attachment(state, transaction, room_id).await? {
        batch.backup_attachment = Some(replacement);
        batch.converted = 1;
        return Ok(batch);
    }
    sqlx::query(
        "UPDATE rooms SET encryption_mode = 'ordinary', managed_reaction_key = NULL
                 WHERE id = $1 AND NOT managed_writes AND managed_name IS NULL",
    )
    .bind(room_id)
    .execute(&mut **transaction)
    .await?;
    let event_id = Uuid::now_v7();
    sqlx::query("INSERT INTO messages (id, room_id, content, system_event)
                 VALUES ($1, $2, 'Managed encryption downgrade completed.',
                   jsonb_build_object('type', 'encryption_downgrade_completed', 'encryption_mode', 'ordinary'))")
        .bind(event_id).bind(room_id).execute(&mut **transaction).await?;
    batch.notification = Some(
        json!({"type":"room_encryption_downgrade_completed",
        "data":{"room_id":room_id,"event_id":event_id,"encryption_mode":"ordinary"}})
        .to_string(),
    );
    Ok(batch)
}
