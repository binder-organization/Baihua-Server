use super::file_encryption::{self, OpeningFile, SealingFile};
use super::managed::{self, ObjectContext, VaultTransit, WrappedDataKey};
use super::message::{NewMessage, ProtectedMessage};
use crate::ServerState;
use crate::chat::message::{MessageQuote, validate_message_quote};
use crate::chat::{find_room_by_id, is_room_member};
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::middleware::authenticate::AuthenticatedUser;
use axum::Extension;
use axum::body::{Body, Bytes};
use axum::extract::DefaultBodyLimit;
use axum::extract::multipart::Field;
use axum::extract::{Multipart, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use futures_util::stream;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::OwnedSemaphorePermit;
use tracing::warn;
use uuid::Uuid;

struct PendingUploadedFile {
    path: PathBuf,
    content_hash: String,
    byte_size: u64,
    wrapped_key: Option<WrappedDataKey>,
    _temporary_reservation: TemporaryUploadReservation,
}

#[derive(Default)]
pub(crate) struct UploadResourceBudget {
    active_uploads: u32,
    temporary_bytes: u64,
}

struct TemporaryUploadReservation {
    budget: Arc<std::sync::Mutex<UploadResourceBudget>>,
    path: Option<PathBuf>,
    bytes: u64,
}

impl TemporaryUploadReservation {
    fn reserve(&mut self, bytes: u64, maximum_bytes: u64) -> Result<(), ErrorResponse> {
        let mut budget = self.budget.lock().map_err(|error| {
            ErrorResponse::InternalError(format!("Failed to track temporary uploads: {error}."))
        })?;
        if budget.temporary_bytes.saturating_add(bytes) > maximum_bytes {
            return Err(ErrorResponse::PayloadTooLarge(
                "Temporary file storage is at capacity.".to_string(),
            ));
        }
        budget.temporary_bytes += bytes;
        self.bytes += bytes;
        Ok(())
    }

    fn mark_saved(&mut self) {
        self.path = None;
    }
}

impl Drop for TemporaryUploadReservation {
    fn drop(&mut self) {
        let removed = if let Some(path) = &self.path {
            match std::fs::remove_file(path) {
                Ok(()) => true,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
                Err(error) => {
                    warn!(
                        "Failed to remove temporary upload {}: {}",
                        path.display(),
                        error
                    );
                    false
                }
            }
        } else {
            true
        };
        if removed && let Ok(mut budget) = self.budget.lock() {
            budget.temporary_bytes = budget.temporary_bytes.saturating_sub(self.bytes);
        }
    }
}

pub(super) struct ActiveFileUpload {
    active_uploads: Arc<std::sync::Mutex<std::collections::HashMap<Uuid, u32>>>,
    budget: Arc<std::sync::Mutex<UploadResourceBudget>>,
    user_id: Uuid,
}

impl Drop for ActiveFileUpload {
    fn drop(&mut self) {
        if let Ok(mut budget) = self.budget.lock() {
            budget.active_uploads = budget.active_uploads.saturating_sub(1);
        }
        let Ok(mut active_uploads) = self.active_uploads.lock() else {
            return;
        };
        if let Some(active_count) = active_uploads.get_mut(&self.user_id) {
            *active_count = active_count.saturating_sub(1);
            if *active_count == 0 {
                active_uploads.remove(&self.user_id);
            }
        }
    }
}

fn device_attachment_required() -> ErrorResponse {
    ErrorResponse::Conflict(
        "End-to-end attachments require the device-scoped endpoint.".to_string(),
    )
}

pub async fn upload_file(
    State(state): State<Arc<ServerState>>,
    Extension(authenticated_user): Extension<AuthenticatedUser>,
    Path(room_id): Path<Uuid>,
    mut multipart: Multipart,
) -> Result<StandardResponse, ErrorResponse> {
    let upload_deadline = tokio::time::Instant::now()
        + Duration::from_secs(state.configuration.file.upload_maximum_duration_secs);
    let _active_upload = begin_file_upload(&state, authenticated_user.user_id)?;
    find_room_by_id(&state.pool, room_id).await?;
    if !is_room_member(&state.pool, room_id, authenticated_user.user_id).await? {
        return Err(ErrorResponse::Forbidden(
            "You are not a member of this room.".to_string(),
        ));
    }
    // Hold the shared upload lock until commit so cutover cannot leave a plaintext upload in flight.
    let mut transaction = state.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))")
        .bind(format!("room-encryption-upload:{room_id}"))
        .execute(&mut *transaction)
        .await?;
    let end_to_end: bool =
        sqlx::query_scalar("SELECT encryption_mode = 'end_to_end' FROM rooms WHERE id = $1")
            .bind(room_id)
            .fetch_one(&mut *transaction)
            .await?;
    if end_to_end {
        return Err(device_attachment_required());
    }
    let message_id = Uuid::now_v7();
    let storage_context = file_context(room_id, message_id);
    let vault = managed::room_vault(&state, &mut transaction, room_id).await?;
    let current_file_bytes = sqlx::query_scalar::<_, i64>(
        "SELECT COALESCE(SUM(file_attachments.byte_size), 0)::BIGINT FROM file_attachments JOIN messages ON messages.id = file_attachments.message_id WHERE messages.sender_id = $1",
    )
    .bind(authenticated_user.user_id)
    .fetch_one(&mut *transaction)
    .await?;
    let available_quota_before_upload = state
        .configuration
        .file
        .per_user_quota_bytes
        .saturating_sub(current_file_bytes.max(0) as u64);
    if available_quota_before_upload == 0 {
        return Err(ErrorResponse::PayloadTooLarge(
            "File storage quota exceeded.".to_string(),
        ));
    }
    let upload_idle_timeout =
        Duration::from_secs(state.configuration.file.upload_idle_timeout_secs);

    let mut supplied_hash = None;
    let mut quote = None;
    let mut uploaded_file: Option<PendingUploadedFile> = None;
    let mut original_name = None;
    let mut media_type = None;

    tokio::time::timeout_at(upload_deadline, async {
        loop {
            let next_field =
                match tokio::time::timeout(upload_idle_timeout, multipart.next_field()).await {
                    Ok(Ok(next_field)) => next_field,
                    Ok(Err(error)) => {
                        if let Some(uploaded_file) = &uploaded_file {
                            remove_file_if_exists(&uploaded_file.path).await;
                        }
                        return Err(ErrorResponse::BadRequest(format!(
                            "Failed to read multipart field: {error}."
                        )));
                    }
                    Err(_) => {
                        if let Some(uploaded_file) = &uploaded_file {
                            remove_file_if_exists(&uploaded_file.path).await;
                        }
                        return Err(upload_stalled_error(
                            state.configuration.file.upload_idle_timeout_secs,
                        ));
                    }
                };
            let Some(mut field) = next_field else {
                break;
            };
            match field.name() {
                Some("sha256") => {
                    supplied_hash = Some(
                        match read_bounded_text(&mut field, 64, "File hash", upload_idle_timeout)
                            .await
                        {
                            Ok(hash) => hash,
                            Err(error @ ErrorResponse::RequestTimeout(_)) => {
                                if let Some(uploaded_file) = &uploaded_file {
                                    remove_file_if_exists(&uploaded_file.path).await;
                                }
                                return Err(error);
                            }
                            Err(error) => {
                                if let Some(uploaded_file) = &uploaded_file {
                                    remove_file_if_exists(&uploaded_file.path).await;
                                }
                                return Err(ErrorResponse::BadRequest(format!(
                                    "Failed to read file hash: {error}."
                                )));
                            }
                        },
                    );
                }
                Some("encrypted_metadata") => {
                    read_bounded_text(
                        &mut field,
                        8192,
                        "Encrypted file metadata",
                        upload_idle_timeout,
                    )
                    .await?;
                }
                Some("quote") => {
                    if quote.is_some() {
                        return Err(ErrorResponse::Validation(
                            "Only one message quote is allowed.".to_string(),
                        ));
                    }
                    let supplied_quote =
                        read_bounded_text(&mut field, 512, "Message quote", upload_idle_timeout)
                            .await?;
                    quote = Some(
                        serde_json::from_str::<MessageQuote>(&supplied_quote).map_err(|error| {
                            ErrorResponse::Validation(format!("Invalid message quote: {error}."))
                        })?,
                    );
                }
                Some("file") => {
                    if uploaded_file.is_some() {
                        if let Some(uploaded_file) = &uploaded_file {
                            remove_file_if_exists(&uploaded_file.path).await;
                        }
                        return Err(ErrorResponse::Validation(
                            "Only one file is allowed.".to_string(),
                        ));
                    }
                    original_name = field.file_name().map(str::to_string);
                    media_type = field.content_type().map(str::to_string);
                    uploaded_file = Some(
                        receive_uploaded_file(
                            &state,
                            &mut field,
                            available_quota_before_upload,
                            vault.zip(Some(storage_context)),
                        )
                        .await?,
                    );
                }
                _ => {}
            }
        }
        Ok::<(), ErrorResponse>(())
    })
    .await
    .map_err(|_| upload_deadline_error(state.configuration.file.upload_maximum_duration_secs))??;

    let mut uploaded_file = uploaded_file
        .ok_or_else(|| ErrorResponse::Validation("Upload field 'file' is required.".to_string()))?;
    if uploaded_file.byte_size == 0 {
        remove_file_if_exists(&uploaded_file.path).await;
        return Err(ErrorResponse::Validation(
            "File cannot be empty.".to_string(),
        ));
    }
    let supplied_hash = supplied_hash.ok_or_else(|| {
        ErrorResponse::Validation("Upload field 'sha256' is required.".to_string())
    })?;
    if supplied_hash.len() != 64
        || !supplied_hash
            .bytes()
            .all(|character| character.is_ascii_hexdigit())
    {
        remove_file_if_exists(&uploaded_file.path).await;
        return Err(ErrorResponse::Validation(
            "File hash must be a SHA-256 hexadecimal string.".to_string(),
        ));
    }
    if !uploaded_file
        .content_hash
        .eq_ignore_ascii_case(&supplied_hash)
    {
        remove_file_if_exists(&uploaded_file.path).await;
        return Err(ErrorResponse::Validation(
            "File hash does not match uploaded bytes.".to_string(),
        ));
    }

    let sender_username =
        match super::lock_active_user(&mut transaction, authenticated_user.user_id).await {
            Ok(username) => username,
            Err(error) => {
                remove_file_if_exists(&uploaded_file.path).await;
                return Err(error);
            }
        };
    if let Err(error) = authenticated_user
        .require_upload_session(&mut transaction)
        .await
    {
        remove_file_if_exists(&uploaded_file.path).await;
        return Err(error);
    }
    let room = match sqlx::query("SELECT encryption_mode FROM rooms WHERE id = $1 FOR UPDATE")
        .bind(room_id)
        .fetch_optional(&mut *transaction)
        .await
    {
        Ok(Some(room)) => room,
        Ok(None) => {
            remove_file_if_exists(&uploaded_file.path).await;
            return Err(ErrorResponse::NotFound("Room not found.".to_string()));
        }
        Err(error) => {
            remove_file_if_exists(&uploaded_file.path).await;
            return Err(error.into());
        }
    };
    let still_member = match sqlx::query(
        "SELECT 1 FROM room_members WHERE room_id = $1 AND user_id = $2 FOR UPDATE",
    )
    .bind(room_id)
    .bind(authenticated_user.user_id)
    .fetch_optional(&mut *transaction)
    .await
    {
        Ok(member) => member.is_some(),
        Err(error) => {
            remove_file_if_exists(&uploaded_file.path).await;
            return Err(error.into());
        }
    };
    if !still_member {
        remove_file_if_exists(&uploaded_file.path).await;
        return Err(ErrorResponse::Forbidden(
            "You are not a member of this room.".to_string(),
        ));
    }
    if room.get::<&str, _>("encryption_mode") == "end_to_end" {
        remove_file_if_exists(&uploaded_file.path).await;
        return Err(device_attachment_required());
    }
    validate_message_quote(
        &state,
        &mut transaction,
        room_id,
        authenticated_user.user_id,
        quote.as_ref(),
    )
    .await?;
    let original_name = original_name.unwrap_or_default();
    if original_name.is_empty()
        || original_name.len() > 255
        || original_name
            .chars()
            .any(|character| character.is_control() || character == '/' || character == '\\')
    {
        remove_file_if_exists(&uploaded_file.path).await;
        return Err(ErrorResponse::Validation(
            "File name is invalid.".to_string(),
        ));
    }
    let media_type = media_type.unwrap_or_else(|| "application/octet-stream".to_string());
    if media_type.len() > 127 || !media_type.is_ascii() || media_type.chars().any(char::is_control)
    {
        remove_file_if_exists(&uploaded_file.path).await;
        return Err(ErrorResponse::Validation(
            "File media type is invalid.".to_string(),
        ));
    }

    if let Err(error) = sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("file-user:{}", authenticated_user.user_id))
        .execute(&mut *transaction)
        .await
    {
        remove_file_if_exists(&uploaded_file.path).await;
        return Err(error.into());
    }
    let current_file_bytes = match sqlx::query_scalar::<_, i64>(
        "SELECT COALESCE(SUM(file_attachments.byte_size), 0)::BIGINT FROM file_attachments JOIN messages ON messages.id = file_attachments.message_id WHERE messages.sender_id = $1",
    )
    .bind(authenticated_user.user_id)
    .fetch_one(&mut *transaction)
    .await
    {
        Ok(current_file_bytes) => current_file_bytes,
        Err(error) => {
            remove_file_if_exists(&uploaded_file.path).await;
            return Err(error.into());
        }
    };
    let available_quota = state
        .configuration
        .file
        .per_user_quota_bytes
        .saturating_sub(current_file_bytes.max(0) as u64);
    if uploaded_file.byte_size > available_quota {
        remove_file_if_exists(&uploaded_file.path).await;
        return Err(ErrorResponse::PayloadTooLarge(
            "File storage quota exceeded.".to_string(),
        ));
    }

    if let Err(error) =
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('stored-files-total', 0))")
            .execute(&mut *transaction)
            .await
    {
        remove_file_if_exists(&uploaded_file.path).await;
        return Err(error.into());
    }
    let stored_file_bytes = match sqlx::query_scalar::<_, i64>(
        "SELECT COALESCE(SUM(byte_size), 0)::BIGINT FROM stored_files",
    )
    .fetch_one(&mut *transaction)
    .await
    {
        Ok(stored_file_bytes) => stored_file_bytes.max(0) as u64,
        Err(error) => {
            remove_file_if_exists(&uploaded_file.path).await;
            return Err(error.into());
        }
    };

    let actual_hash = uploaded_file.content_hash.clone();
    let managed_metadata = match (vault, uploaded_file.wrapped_key.as_ref()) {
        (Some(vault), Some(wrapped_key)) => Some(
            vault
                .seal(
                    file_metadata_context(room_id, message_id),
                    &ProtectedAttachment {
                        sha256: actual_hash.clone(),
                        original_name: original_name.clone(),
                        media_type: media_type.clone(),
                        wrapped_key: wrapped_key.clone(),
                    },
                )
                .await?,
        ),
        (None, None) => None,
        _ => return Err(managed::integrity_failure()),
    };
    let storage_hash = if managed_metadata.is_some() {
        random_storage_hash()
    } else {
        actual_hash.clone()
    };
    let stored_size = if managed_metadata.is_some() {
        file_encryption::storage_size(uploaded_file.byte_size)
    } else {
        uploaded_file.byte_size
    };
    if let Err(error) = sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("stored-file:{storage_hash}"))
        .execute(&mut *transaction)
        .await
    {
        remove_file_if_exists(&uploaded_file.path).await;
        return Err(error.into());
    }
    let file_path = state.files_directory.join(&storage_hash);
    crate::infrastructure::deployment_lock::require_deployment_ownership(&mut transaction).await?;
    let target_exists = match tokio::fs::try_exists(&file_path).await {
        Ok(target_exists) => target_exists,
        Err(error) => {
            remove_file_if_exists(&uploaded_file.path).await;
            return Err(ErrorResponse::InternalError(format!(
                "Failed to inspect stored file: {error}."
            )));
        }
    };
    let newly_saved = if target_exists {
        remove_file_if_exists(&uploaded_file.path).await;
        false
    } else {
        if stored_file_bytes.saturating_add(stored_size)
            > state.configuration.file.maximum_stored_file_bytes
        {
            remove_file_if_exists(&uploaded_file.path).await;
            return Err(ErrorResponse::PayloadTooLarge(
                "Server file storage is at capacity.".to_string(),
            ));
        }
        match tokio::fs::rename(&uploaded_file.path, &file_path).await {
            Ok(()) => {}
            Err(error) => {
                remove_file_if_exists(&uploaded_file.path).await;
                return Err(ErrorResponse::InternalError(format!(
                    "Failed to save file: {error}."
                )));
            }
        }
        uploaded_file._temporary_reservation.mark_saved();
        true
    };

    let now = Utc::now();
    let save_result = async {
        sqlx::query("INSERT INTO stored_files (content_hash, byte_size) VALUES ($1, $2) ON CONFLICT (content_hash) DO NOTHING")
            .bind(&storage_hash).bind(stored_size as i64)
            .execute(&mut *transaction).await?;
        let inserted = NewMessage {
            id: message_id, room_id, author_id: authenticated_user.user_id, created_at: now,
            sticker_kind: None, sticker_target_id: None,
            payload: ProtectedMessage { quote: quote.as_ref().map(|quote| json!(quote)), ..ProtectedMessage::default() },
        }.insert(&state, &mut transaction).await?;
        insert_attachment(&mut transaction, AttachmentWrite {
            message_id, storage_hash: &storage_hash, original_name: &original_name, media_type: &media_type,
            byte_size: uploaded_file.byte_size as i64, managed_metadata: managed_metadata.as_deref(),
        }).await?;
        transaction.commit().await?;
        Ok::<_, ErrorResponse>(inserted)
    }.await;
    let (room_sequence, created_at) = match save_result {
        Ok(sequence) => sequence,
        Err(error) => {
            if newly_saved
                && let Err(cleanup_error) =
                    remove_newly_saved_file_if_unreferenced(&state, &storage_hash, &file_path).await
            {
                warn!("Failed to inspect file after database write error: {cleanup_error}");
            }
            return Err(error);
        }
    };

    let attachment = json!({
        "id": message_id,
        "room_id": room_id,
        "room_sequence": room_sequence,
        "sender_username": sender_username,
        "content": null,
        "file": {
            "sha256": actual_hash,
            "name": original_name,
            "media_type": media_type,
            "byte_size": uploaded_file.byte_size,
            "encrypted": false,
            "encrypted_metadata": null,
            "download_url": format!("/api/v1/chat/rooms/{room_id}/files/{message_id}"),
        },
        "created_at": created_at.to_rfc3339(),
        "quote": quote,
        "edited_at": null,
        "deleted_at": null,
        "deleted_by_username": null,
        "revision": 0,
        "change_sequence": room_sequence,
    });
    state.connection_manager.broadcast(
        room_id,
        &json!({"type": "new_file", "data": attachment}).to_string(),
    );
    Ok(StandardResponse::success(
        StatusCode::CREATED,
        "File sent successfully.".to_string(),
        attachment,
    ))
}

#[derive(Serialize, Deserialize)]
pub(super) struct ProtectedAttachment {
    pub(super) sha256: String,
    pub(super) original_name: String,
    pub(super) media_type: String,
    pub(super) wrapped_key: WrappedDataKey,
}

pub(super) fn file_context(room_id: Uuid, message_id: Uuid) -> ObjectContext {
    ObjectContext {
        scope: room_id,
        object: message_id,
        kind: "attachment_bytes",
    }
}

pub(super) fn file_metadata_context(room_id: Uuid, message_id: Uuid) -> ObjectContext {
    ObjectContext {
        scope: room_id,
        object: message_id,
        kind: "attachment_metadata",
    }
}

fn random_storage_hash() -> String {
    let random: [u8; 32] = rand::random();
    format!("{:x}", Sha256::digest(random))
}

struct AttachmentWrite<'value> {
    message_id: Uuid,
    storage_hash: &'value str,
    original_name: &'value str,
    media_type: &'value str,
    byte_size: i64,
    managed_metadata: Option<&'value [u8]>,
}

async fn insert_attachment(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    attachment: AttachmentWrite<'_>,
) -> Result<(), ErrorResponse> {
    let plain = attachment.managed_metadata.is_none();
    sqlx::query(
        "INSERT INTO file_attachments (message_id, content_hash, original_name, media_type,
                                       byte_size, encrypted, managed_metadata)
         VALUES ($1, $2, $3, $4, $5, false, $6)",
    )
    .bind(attachment.message_id)
    .bind(attachment.storage_hash)
    .bind(plain.then_some(attachment.original_name))
    .bind(plain.then_some(attachment.media_type))
    .bind(attachment.byte_size)
    .bind(attachment.managed_metadata)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

pub(super) async fn attachment_metadata(
    state: &ServerState,
    room_id: Uuid,
    message_id: Uuid,
    row: &sqlx::postgres::PgRow,
) -> Result<Option<ProtectedAttachment>, ErrorResponse> {
    managed::reveal(
        state,
        file_metadata_context(room_id, message_id),
        row.get("managed_metadata"),
        None,
    )
    .await
}

pub(super) async fn message_file_summary(
    state: &ServerState,
    room_id: Uuid,
    message_id: Uuid,
    row: &sqlx::postgres::PgRow,
) -> Result<Option<Value>, ErrorResponse> {
    let Some(storage_hash) = row.get::<Option<String>, _>("content_hash") else {
        return Ok(None);
    };
    let (sha256, name, media_type) =
        if let Some(metadata) = attachment_metadata(state, room_id, message_id, row).await? {
            (metadata.sha256, metadata.original_name, metadata.media_type)
        } else {
            (
                storage_hash.trim().to_string(),
                row.get("original_name"),
                row.get("media_type"),
            )
        };
    Ok(Some(json!({
        "sha256": sha256, "name": name, "media_type": media_type,
        "byte_size": row.get::<i64, _>("byte_size"),
        "encrypted": row.get::<bool, _>("encrypted"),
        "encrypted_metadata": row.get::<Option<String>, _>("encrypted_metadata"),
        "download_url": format!("/api/v1/chat/rooms/{room_id}/files/{message_id}"),
    })))
}

pub async fn download_file(
    State(state): State<Arc<ServerState>>,
    Extension(authenticated_user): Extension<AuthenticatedUser>,
    Path((room_id, message_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Response, ErrorResponse> {
    find_room_by_id(&state.pool, room_id).await?;
    if !is_room_member(&state.pool, room_id, authenticated_user.user_id).await? {
        return Err(ErrorResponse::Forbidden(
            "You are not a member of this room.".to_string(),
        ));
    }
    let mut transaction = state.pool.begin().await?;
    let row = sqlx::query(
        "SELECT file_attachments.content_hash, file_attachments.original_name, file_attachments.media_type, file_attachments.byte_size, file_attachments.encrypted, file_attachments.managed_metadata FROM file_attachments JOIN messages ON messages.id = file_attachments.message_id JOIN rooms ON rooms.id = messages.room_id
         JOIN room_members ON room_members.room_id = rooms.id AND room_members.user_id = $3
         LEFT JOIN messages AS sticker_target ON sticker_target.id = messages.sticker_target_id
         WHERE messages.id = $1 AND messages.room_id = $2
           AND messages.deleted_at IS NULL
           AND (rooms.history_visibility = 'all' OR
                (messages.created_at >= room_members.joined_at AND
                 (sticker_target.id IS NULL OR sticker_target.created_at >= room_members.joined_at))) FOR KEY SHARE OF rooms",
    )
    .bind(message_id).bind(room_id).bind(authenticated_user.user_id).fetch_optional(&mut *transaction).await?
    .ok_or_else(|| ErrorResponse::NotFound("File not found.".to_string()))?;
    let content_hash = row.get::<String, _>("content_hash");
    let byte_size = row.get::<i64, _>("byte_size");
    let range = match DownloadRange::parse(&headers, byte_size as u64) {
        Ok(range) => range,
        Err(response) => return Ok(*response),
    };
    let authorization = DownloadAuthorization {
        pool: state.pool.clone(),
        user: authenticated_user,
        resource: DownloadResource::Attachment {
            room_id,
            message_id,
        },
    };
    if let Some(metadata) = attachment_metadata(&state, room_id, message_id, &row).await? {
        let vault = state
            .vault_transit
            .as_ref()
            .ok_or_else(managed::unavailable)?;
        let file = open_storage_file(&state, &content_hash).await?;
        let reader = OpeningFile::start(
            file,
            vault,
            file_context(room_id, message_id),
            &metadata.wrapped_key,
            byte_size as u64,
        )
        .await?;
        transaction.commit().await?;
        return serve_file_reader(
            &state,
            DownloadReader::Managed(reader),
            &metadata.original_name,
            &metadata.media_type,
            byte_size,
            authorization,
            range,
        )
        .await;
    }
    let original_name = row.get::<String, _>("original_name");
    let media_type = row.get::<String, _>("media_type");
    let encrypted = row.get::<bool, _>("encrypted");
    let content_type = if encrypted {
        "application/octet-stream"
    } else {
        &media_type
    };
    let file = open_storage_file(&state, &content_hash).await?;
    transaction.commit().await?;
    serve_file_reader(
        &state,
        DownloadReader::Ordinary(file),
        &original_name,
        content_type,
        byte_size,
        authorization,
        range,
    )
    .await
}

async fn open_storage_file(
    state: &ServerState,
    storage_hash: &str,
) -> Result<tokio::fs::File, ErrorResponse> {
    tokio::fs::File::open(state.files_directory.join(storage_hash.trim()))
        .await
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => ErrorResponse::NotFound("File not found.".to_string()),
            _ => ErrorResponse::InternalError(format!("Failed to read file: {error}.")),
        })
}

#[derive(Clone, Copy)]
struct DownloadRange {
    start: u64,
    end: u64,
}

impl DownloadRange {
    fn parse(headers: &HeaderMap, total: u64) -> Result<Option<Self>, Box<Response>> {
        let Some(value) = headers.get(header::RANGE) else {
            return Ok(None);
        };
        if headers.contains_key(header::IF_RANGE) {
            return Ok(None);
        }
        let parsed = (|| {
            let bytes = value.to_str().ok()?.strip_prefix("bytes=")?;
            let (start, end) = bytes.split_once('-')?;
            let (start, end) = if start.is_empty() {
                let suffix = end.parse::<u64>().ok()?.min(total);
                if suffix == 0 {
                    return None;
                }
                (total - suffix, total.checked_sub(1)?)
            } else {
                let start = start.parse::<u64>().ok()?;
                let end = if end.is_empty() {
                    total.checked_sub(1)?
                } else {
                    end.parse::<u64>().ok()?.min(total.checked_sub(1)?)
                };
                (start, end)
            };
            (start <= end && end < total).then_some(Self { start, end })
        })();
        parsed.map(Some).ok_or_else(|| {
            let mut response = StandardResponse::error(
                StatusCode::RANGE_NOT_SATISFIABLE,
                "VALIDATION_ERROR".to_string(),
                "Requested attachment range is unavailable.".to_string(),
            )
            .into_response();
            if let Ok(value) = format!("bytes */{total}").parse() {
                response.headers_mut().insert(header::CONTENT_RANGE, value);
            }
            Box::new(response)
        })
    }
}

struct DownloadStream {
    reader: DownloadReader,
    remaining: u64,
}

impl DownloadStream {
    async fn next(&mut self) -> std::io::Result<Option<Bytes>> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let Some(mut bytes) = self.reader.next().await? else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Attachment ended before its expected size.",
            ));
        };
        if bytes.len() as u64 > self.remaining {
            bytes.truncate(self.remaining as usize);
        }
        self.remaining -= bytes.len() as u64;
        Ok(Some(bytes))
    }
}

enum DownloadReader {
    Ordinary(tokio::fs::File),
    Managed(OpeningFile),
}

impl DownloadReader {
    async fn seek(&mut self, offset: u64) -> std::io::Result<()> {
        match self {
            Self::Ordinary(file) => {
                file.seek(std::io::SeekFrom::Start(offset)).await?;
                Ok(())
            }
            Self::Managed(file) => file.seek(offset).await,
        }
    }

    async fn next(&mut self) -> std::io::Result<Option<Bytes>> {
        match self {
            Self::Ordinary(file) => {
                let mut buffer = vec![0_u8; 64 * 1024];
                let length = file.read(&mut buffer).await?;
                buffer.truncate(length);
                Ok((length != 0).then(|| Bytes::from(buffer)))
            }
            Self::Managed(file) => Ok(file.read().await?.map(Bytes::from)),
        }
    }
}

enum DownloadResource {
    Attachment { room_id: Uuid, message_id: Uuid },
    Sticker(Uuid),
}

struct DownloadAuthorization {
    pool: sqlx::PgPool,
    user: AuthenticatedUser,
    resource: DownloadResource,
}

impl DownloadAuthorization {
    async fn check(&self) -> std::io::Result<()> {
        let (resource_filter, resource_id, room_id) = match self.resource {
            DownloadResource::Attachment {
                room_id,
                message_id,
            } => (
                "JOIN room_members ON room_members.user_id = users.id
                 JOIN rooms ON rooms.id = room_members.room_id
                 JOIN messages ON messages.room_id = rooms.id
                 LEFT JOIN messages AS target ON target.id = messages.sticker_target_id
                 WHERE messages.id = $5 AND messages.room_id = $6
                   AND messages.deleted_at IS NULL
                   AND (rooms.history_visibility = 'all' OR
                        (messages.created_at >= room_members.joined_at
                         AND (target.id IS NULL OR target.created_at >= room_members.joined_at)))",
                message_id,
                Some(room_id),
            ),
            DownloadResource::Sticker(sticker_id) => (
                "JOIN saved_stickers ON saved_stickers.user_id = users.id
                 WHERE saved_stickers.id = $5",
                sticker_id,
                None,
            ),
        };
        let statement = format!(
            "SELECT EXISTS (SELECT 1 FROM users
             JOIN user_sessions AS sessions ON sessions.user_id = users.id AND sessions.id = $3
             JOIN login_devices devices ON devices.id = sessions.device_id
             JOIN session_access_tokens tokens ON tokens.session_id = sessions.id AND tokens.id = $4
             {resource_filter}
             AND users.id = $1 AND users.token_version = $2
             AND ({session_status}) IS NULL
             AND tokens.revoked_at IS NULL AND tokens.expires_at > clock_timestamp())",
            session_status = crate::authenticate::SESSION_STATUS,
        );
        let mut query = sqlx::query_scalar::<_, bool>(&statement)
            .bind(self.user.user_id)
            .bind(self.user.token_version)
            .bind(self.user.session_id)
            .bind(self.user.access_token_id)
            .bind(resource_id);
        if let Some(room_id) = room_id {
            query = query.bind(room_id);
        }
        if !query
            .fetch_one(&self.pool)
            .await
            .map_err(std::io::Error::other)?
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Download access changed.",
            ));
        }
        Ok(())
    }
}

async fn serve_file_reader(
    state: &ServerState,
    mut file: DownloadReader,
    original_name: &str,
    content_type: &str,
    byte_size: i64,
    authorization: DownloadAuthorization,
    range: Option<DownloadRange>,
) -> Result<Response, ErrorResponse> {
    let download_slot = state
        .download_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            ErrorResponse::TooManyRequests("Too many file downloads are in progress.".to_string())
        })?;
    let content_disposition = format!(
        "attachment; filename*=UTF-8''{}",
        percent_encode_filename(original_name)
    );
    if let Some(range) = range {
        file.seek(range.start)
            .await
            .map_err(file_encryption::storage_error)?;
    }
    let length = range.map_or(byte_size as u64, |range| range.end - range.start + 1);
    let stream = stream_file(
        DownloadStream {
            reader: file,
            remaining: length,
        },
        state.configuration.file.transfer_rate_limit_enabled,
        state.configuration.file.download_mibps,
        state.configuration.file.maximum_total_download_mibps,
        state.download_bandwidth_schedule.clone(),
        download_slot,
        Arc::new(authorization),
    );
    let body = Body::from_stream(stream);
    let builder = Response::builder()
        .status(if range.is_some() {
            StatusCode::PARTIAL_CONTENT
        } else {
            StatusCode::OK
        })
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_DISPOSITION, content_disposition)
        .header(header::CONTENT_LENGTH, length)
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff");
    let builder = if let Some(range) = range {
        builder.header(
            header::CONTENT_RANGE,
            format!("bytes {}-{}/{}", range.start, range.end, byte_size),
        )
    } else {
        builder
    };
    builder.body(body).map_err(|error| {
        ErrorResponse::InternalError(format!("Failed to build response: {error}."))
    })
}

pub(super) async fn save_sticker_image(
    state: &ServerState,
    user: &AuthenticatedUser,
    image: Vec<u8>,
    width: u32,
    height: u32,
) -> Result<Uuid, ErrorResponse> {
    let user_id = user.user_id;
    let content_hash = format!("{:x}", Sha256::digest(&image));
    let path = state.files_directory.join(&content_hash);
    let byte_size = image.len() as i64;
    let mut transaction = state.pool.begin().await?;
    super::lock_active_user(&mut transaction, user_id).await?;
    user.require_active_session(&mut *transaction).await?;
    for key in [
        format!("file-user:{user_id}"),
        "stored-files-total".to_string(),
        format!("stored-file:{content_hash}"),
    ] {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(key)
            .execute(&mut *transaction)
            .await?;
    }
    if let Some(existing) =
        sqlx::query_scalar("SELECT id FROM saved_stickers WHERE user_id = $1 AND content_hash = $2")
            .bind(user_id)
            .bind(&content_hash)
            .fetch_optional(&mut *transaction)
            .await?
    {
        return Ok(existing);
    }
    super::require_sticker_library_capacity(&mut transaction, user_id).await?;
    let inserted = sqlx::query(
        "INSERT INTO stored_files (content_hash, byte_size) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(&content_hash)
    .bind(byte_size)
    .execute(&mut *transaction)
    .await?
    .rows_affected()
        == 1;
    if inserted {
        let total: i64 =
            sqlx::query_scalar("SELECT COALESCE(SUM(byte_size), 0)::BIGINT FROM stored_files")
                .fetch_one(&mut *transaction)
                .await?;
        if total as u64 > state.configuration.file.maximum_stored_file_bytes {
            return Err(ErrorResponse::PayloadTooLarge(
                "Server file storage is at capacity.".to_string(),
            ));
        }
    }
    let sticker_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO saved_stickers (id, user_id, content_hash, width, height) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(sticker_id)
    .bind(user_id)
    .bind(&content_hash)
    .bind(width as i32)
    .bind(height as i32)
    .execute(&mut *transaction)
    .await?;

    let newly_saved = !tokio::fs::try_exists(&path)
        .await
        .map_err(image_storage_error)?;
    if newly_saved {
        let temporary = state
            .file_uploads_directory
            .join(format!("{}.part", Uuid::now_v7()));
        let _reservation = TemporaryUploadReservation {
            budget: state.upload_resource_budget.clone(),
            path: Some(temporary.clone()),
            bytes: 0,
        };
        tokio::fs::write(&temporary, image)
            .await
            .map_err(image_storage_error)?;
        tokio::fs::rename(&temporary, &path)
            .await
            .map_err(image_storage_error)?;
    }
    if let Err(error) = transaction.commit().await {
        if newly_saved
            && let Err(cleanup_error) =
                remove_newly_saved_file_if_unreferenced(state, &content_hash, &path).await
        {
            warn!("Failed to clean up sticker file after database write error: {cleanup_error}");
        }
        return Err(error.into());
    }
    Ok(sticker_id)
}

fn image_storage_error(error: std::io::Error) -> ErrorResponse {
    ErrorResponse::InternalError(format!("Failed to store sticker image: {error}."))
}

async fn delete_unreferenced_file(
    state: &ServerState,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    hash: &str,
) -> Result<(), ErrorResponse> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("stored-file:{}", hash.trim()))
        .execute(&mut **transaction)
        .await?;
    let reference_count = sqlx::query_scalar::<_, i64>(
        "SELECT reference_count FROM stored_files WHERE content_hash = $1 FOR UPDATE",
    )
    .bind(hash)
    .fetch_optional(&mut **transaction)
    .await?;
    if reference_count != Some(0) {
        return Ok(());
    }
    match tokio::fs::remove_file(state.files_directory.join(hash.trim())).await {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            warn!("Failed to remove unreferenced file {}: {}", hash, error);
            return Ok(());
        }
    }
    sqlx::query("DELETE FROM stored_files WHERE content_hash = $1 AND reference_count = 0")
        .bind(hash)
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

pub(crate) async fn delete_unreferenced_files(
    state: &ServerState,
    hashes: Vec<String>,
) -> Result<(), ErrorResponse> {
    for hash in hashes {
        let mut transaction = state.pool.begin().await?;
        crate::infrastructure::deployment_lock::require_deployment_ownership(&mut transaction)
            .await?;
        delete_unreferenced_file(state, &mut transaction, &hash).await?;
        transaction.commit().await?;
    }
    Ok(())
}

pub(crate) async fn cleanup_pending_files(state: &ServerState) -> Result<(), ErrorResponse> {
    // Hold the ownership row lock until every deletion has completed so a
    // replacement owner cannot reference a file this cleanup is about to remove.
    let mut transaction = state.pool.begin().await?;
    crate::infrastructure::deployment_lock::require_deployment_ownership(&mut transaction).await?;
    let records = sqlx::query_as::<_, (String, i64, i64)>(
        "SELECT content_hash, byte_size, reference_count FROM stored_files",
    )
    .fetch_all(&mut *transaction)
    .await?;
    let mut referenced = HashMap::new();
    let mut unreferenced = Vec::new();
    for (hash, byte_size, reference_count) in records {
        if reference_count == 0 {
            unreferenced.push(hash);
        } else {
            referenced.insert(hash.trim().to_string(), byte_size as u64);
        }
    }
    let orphans = verify_completed_files(state, referenced, &unreferenced).await?;
    for hash in &unreferenced {
        delete_unreferenced_file(state, &mut transaction, hash).await?;
    }
    for path in orphans {
        remove_file_if_exists(&path).await;
    }
    cleanup_temporary_uploads(state).await;
    transaction.commit().await?;
    Ok(())
}

pub(crate) async fn delete_locked_room(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    room_id: Uuid,
) -> Result<Vec<String>, ErrorResponse> {
    let hashes = sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT file_attachments.content_hash FROM file_attachments JOIN messages ON messages.id = file_attachments.message_id WHERE messages.room_id = $1",
    ).bind(room_id).fetch_all(&mut **transaction).await?;
    sqlx::query("DELETE FROM rooms WHERE id = $1")
        .bind(room_id)
        .execute(&mut **transaction)
        .await?;
    Ok(hashes)
}

pub(super) fn begin_file_upload(
    state: &ServerState,
    user_id: Uuid,
) -> Result<ActiveFileUpload, ErrorResponse> {
    let mut active_uploads = state.active_file_uploads.lock().map_err(|error| {
        ErrorResponse::InternalError(format!("Failed to track active file uploads: {error}."))
    })?;
    let active_count = active_uploads.entry(user_id).or_insert(0);
    if *active_count >= state.configuration.file.maximum_concurrent_uploads_per_user {
        return Err(ErrorResponse::TooManyRequests(
            "Too many file uploads are already in progress.".to_string(),
        ));
    }
    let mut budget = state.upload_resource_budget.lock().map_err(|error| {
        ErrorResponse::InternalError(format!("Failed to track file uploads: {error}."))
    })?;
    if budget.active_uploads >= state.configuration.file.maximum_concurrent_uploads {
        return Err(ErrorResponse::TooManyRequests(
            "Too many file uploads are in progress across the server.".to_string(),
        ));
    }
    budget.active_uploads += 1;
    *active_count += 1;
    drop(budget);
    drop(active_uploads);
    Ok(ActiveFileUpload {
        active_uploads: state.active_file_uploads.clone(),
        budget: state.upload_resource_budget.clone(),
        user_id,
    })
}

async fn read_bounded_text(
    field: &mut Field<'_>,
    maximum_bytes: usize,
    field_label: &str,
    upload_idle_timeout: Duration,
) -> Result<String, ErrorResponse> {
    let mut value = Vec::with_capacity(maximum_bytes.min(1024));
    while let Some(chunk) = tokio::time::timeout(upload_idle_timeout, field.chunk())
        .await
        .map_err(|_| upload_stalled_error(upload_idle_timeout.as_secs()))?
        .map_err(|error| {
            ErrorResponse::BadRequest(format!(
                "Failed to read {}: {error}.",
                field_label.to_lowercase()
            ))
        })?
    {
        if value.len().saturating_add(chunk.len()) > maximum_bytes {
            return Err(ErrorResponse::Validation(format!(
                "{field_label} exceeds {maximum_bytes} bytes."
            )));
        }
        value.extend_from_slice(&chunk);
    }
    String::from_utf8(value).map_err(|error| {
        ErrorResponse::Validation(format!("{field_label} is not valid UTF-8: {error}."))
    })
}

pub(crate) fn upload_body_limit_layer(state: &ServerState) -> DefaultBodyLimit {
    let overhead = 1024 * 1024;
    let max_bytes = state
        .configuration
        .file
        .max_bytes
        .saturating_add(overhead)
        .min(usize::MAX as u64) as usize;
    DefaultBodyLimit::max(max_bytes)
}

async fn receive_uploaded_file(
    state: &ServerState,
    field: &mut Field<'_>,
    available_quota_before_upload: u64,
    protection: Option<(&VaultTransit, ObjectContext)>,
) -> Result<PendingUploadedFile, ErrorResponse> {
    let temporary_path = state
        .file_uploads_directory
        .join(format!("{}.part", Uuid::now_v7()));
    let mut temporary_reservation = TemporaryUploadReservation {
        budget: state.upload_resource_budget.clone(),
        path: Some(temporary_path.clone()),
        bytes: 0,
    };
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary_path)
        .await
        .map_err(|error| {
            ErrorResponse::InternalError(format!("Failed to create upload file: {error}."))
        })?;
    let mut protection = if let Some((vault, context)) = protection {
        temporary_reservation.reserve(
            file_encryption::storage_size(0),
            state.configuration.file.maximum_temporary_upload_bytes,
        )?;
        Some(SealingFile::start(&mut file, vault, context).await?)
    } else {
        None
    };
    let mut hasher = Sha256::new();
    let mut byte_size = 0_u64;
    let started_at = Instant::now();
    loop {
        let chunk = match tokio::time::timeout(
            Duration::from_secs(state.configuration.file.upload_idle_timeout_secs),
            field.chunk(),
        )
        .await
        {
            Ok(Ok(Some(chunk))) => chunk,
            Ok(Ok(None)) => break,
            Ok(Err(error)) => {
                remove_file_if_exists(&temporary_path).await;
                return Err(ErrorResponse::BadRequest(format!(
                    "Failed to read file: {error}."
                )));
            }
            Err(_) => {
                remove_file_if_exists(&temporary_path).await;
                return Err(upload_stalled_error(
                    state.configuration.file.upload_idle_timeout_secs,
                ));
            }
        };
        let previous_size = byte_size;
        byte_size = byte_size.saturating_add(chunk.len() as u64);
        if byte_size > state.configuration.file.max_bytes {
            remove_file_if_exists(&temporary_path).await;
            return Err(ErrorResponse::PayloadTooLarge(
                "File exceeds the configured file size.".to_string(),
            ));
        }
        if byte_size > available_quota_before_upload {
            remove_file_if_exists(&temporary_path).await;
            return Err(ErrorResponse::PayloadTooLarge(
                "File storage quota exceeded.".to_string(),
            ));
        }
        let disk_bytes = if protection.is_some() {
            file_encryption::storage_size(byte_size) - file_encryption::storage_size(previous_size)
        } else {
            chunk.len() as u64
        };
        temporary_reservation.reserve(
            disk_bytes,
            state.configuration.file.maximum_temporary_upload_bytes,
        )?;
        if let Some(protection) = &mut protection {
            protection.write(&mut file, &chunk).await?;
        } else {
            file.write_all(&chunk)
                .await
                .map_err(file_encryption::storage_error)?;
        }
        hasher.update(&chunk);
        throttle_transfer(
            state.configuration.file.transfer_rate_limit_enabled,
            state.configuration.file.upload_mibps,
            byte_size,
            started_at,
        )
        .await;
    }
    let wrapped_key = if let Some(protection) = protection {
        Some(protection.finish(&mut file).await?)
    } else {
        None
    };
    if let Err(error) = file.flush().await {
        remove_file_if_exists(&temporary_path).await;
        return Err(ErrorResponse::InternalError(format!(
            "Failed to flush upload file: {error}."
        )));
    }
    if let Err(error) = file.sync_all().await {
        remove_file_if_exists(&temporary_path).await;
        return Err(ErrorResponse::InternalError(format!(
            "Failed to synchronize upload file: {error}."
        )));
    }
    Ok(PendingUploadedFile {
        path: temporary_path,
        content_hash: format!("{:x}", hasher.finalize()),
        byte_size,
        wrapped_key,
        _temporary_reservation: temporary_reservation,
    })
}

fn upload_stalled_error(timeout_seconds: u64) -> ErrorResponse {
    ErrorResponse::RequestTimeout(format!(
        "The file upload received no data for {timeout_seconds} seconds."
    ))
}

fn upload_deadline_error(maximum_duration_seconds: u64) -> ErrorResponse {
    ErrorResponse::RequestTimeout(format!(
        "The file upload exceeded the {maximum_duration_seconds} second maximum duration."
    ))
}

// Check the entire snapshot before deleting anything from a partially restored volume.
async fn verify_completed_files(
    state: &ServerState,
    mut referenced: HashMap<String, u64>,
    unreferenced: &[String],
) -> Result<Vec<PathBuf>, ErrorResponse> {
    let pending: std::collections::HashSet<_> =
        unreferenced.iter().map(|hash| hash.trim()).collect();
    let mut orphans = Vec::new();
    let mut entries = tokio::fs::read_dir(&state.files_directory)
        .await
        .map_err(|error| ErrorResponse::InternalError(format!("Failed to read files: {error}.")))?;
    while let Some(entry) = entries.next_entry().await.map_err(|error| {
        ErrorResponse::InternalError(format!("Failed to read file entry: {error}."))
    })? {
        let file_type = entry.file_type().await.map_err(|error| {
            ErrorResponse::InternalError(format!("Failed to read file type: {error}."))
        })?;
        if !file_type.is_file() {
            continue;
        }
        let filename = entry.file_name().to_string_lossy().to_string();
        let is_hash = filename.len() == 64
            && filename
                .bytes()
                .all(|character| character.is_ascii_hexdigit());
        if !is_hash {
            continue;
        }
        if let Some(expected_size) = referenced.remove(&filename) {
            let metadata = entry
                .metadata()
                .await
                .map_err(file_encryption::storage_error)?;
            if metadata.len() != expected_size {
                return Err(ErrorResponse::InternalError(
                    "Referenced file size differs from the DB.".to_string(),
                ));
            }
        } else if !pending.contains(filename.as_str()) {
            orphans.push(entry.path());
        }
    }
    if !referenced.is_empty() {
        return Err(ErrorResponse::InternalError(
            "File storage is missing referenced files.".to_string(),
        ));
    }
    Ok(orphans)
}

async fn cleanup_temporary_uploads(state: &ServerState) {
    let mut entries = match tokio::fs::read_dir(&state.file_uploads_directory).await {
        Ok(entries) => entries,
        Err(error) => {
            warn!(
                "Failed to read temporary upload directory {}: {}",
                state.file_uploads_directory.display(),
                error
            );
            return;
        }
    };
    loop {
        match entries.next_entry().await {
            Ok(Some(entry)) => {
                let path = entry.path();
                if path.extension().and_then(|extension| extension.to_str()) == Some("part") {
                    remove_file_if_exists(&path).await;
                }
            }
            Ok(None) => break,
            Err(error) => {
                warn!("Failed to read temporary upload entry: {}", error);
                break;
            }
        }
    }
}

fn stream_file(
    file: DownloadStream,
    limit_enabled: bool,
    mibps: u32,
    maximum_total_download_mibps: u32,
    download_bandwidth_schedule: Arc<tokio::sync::Mutex<tokio::time::Instant>>,
    download_slot: OwnedSemaphorePermit,
    authorization: Arc<DownloadAuthorization>,
) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>> {
    stream::unfold(
        (Some(file), 0_u64, Instant::now(), download_slot),
        move |(file, mut sent_bytes, started_at, download_slot)| {
            let schedule = download_bandwidth_schedule.clone();
            let authorization = authorization.clone();
            async move {
                let mut file = file?;
                let chunk = match file.next().await {
                    Ok(Some(chunk)) => chunk,
                    Ok(None) => return None,
                    Err(error) => {
                        return Some((Err(error), (None, sent_bytes, started_at, download_slot)));
                    }
                };
                sent_bytes = sent_bytes.saturating_add(chunk.len() as u64);
                throttle_transfer(limit_enabled, mibps, sent_bytes, started_at).await;
                throttle_total_download(&schedule, maximum_total_download_mibps, chunk.len()).await;
                if let Err(error) = authorization.check().await {
                    return Some((Err(error), (None, sent_bytes, started_at, download_slot)));
                }
                Some((
                    Ok(chunk),
                    (Some(file), sent_bytes, started_at, download_slot),
                ))
            }
        },
    )
}

async fn throttle_total_download(
    schedule: &tokio::sync::Mutex<tokio::time::Instant>,
    mebibits_per_second: u32,
    bytes: usize,
) {
    let duration_nanos =
        bytes as u128 * 8 * 1_000_000_000 / (mebibits_per_second as u128 * 1024 * 1024);
    let ready_at = {
        let mut next_available = schedule.lock().await;
        let now = tokio::time::Instant::now();
        let ready_at = (*next_available).max(now)
            + Duration::from_nanos(duration_nanos.min(u64::MAX as u128) as u64);
        *next_available = ready_at;
        ready_at
    };
    tokio::time::sleep_until(ready_at).await;
}

async fn throttle_transfer(
    limit_enabled: bool,
    mibps: u32,
    transferred_bytes: u64,
    started_at: Instant,
) {
    if !limit_enabled || mibps == 0 {
        return;
    }
    let bits_per_second = mibps as u128 * 1024 * 1024;
    let expected_nanos = transferred_bytes as u128 * 8 * 1_000_000_000 / bits_per_second;
    let elapsed_nanos = started_at.elapsed().as_nanos();
    if expected_nanos > elapsed_nanos {
        let sleep_nanos = (expected_nanos - elapsed_nanos).min(u64::MAX as u128) as u64;
        tokio::time::sleep(std::time::Duration::from_nanos(sleep_nanos)).await;
    }
}

async fn remove_file_if_exists(path: &PathBuf) {
    match tokio::fs::remove_file(path).await {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => warn!("Failed to remove file {}: {}", path.display(), error),
    }
}

async fn remove_newly_saved_file_if_unreferenced(
    state: &ServerState,
    content_hash: &str,
    file_path: &PathBuf,
) -> Result<(), ErrorResponse> {
    let mut transaction = state.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("stored-file:{content_hash}"))
        .execute(&mut *transaction)
        .await?;
    let stored_file_exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM stored_files WHERE content_hash = $1)")
            .bind(content_hash)
            .fetch_one(&mut *transaction)
            .await?;
    crate::infrastructure::deployment_lock::require_deployment_ownership(&mut transaction).await?;
    if !stored_file_exists {
        remove_file_if_exists(file_path).await;
    }
    transaction.commit().await?;
    Ok(())
}

fn percent_encode_filename(filename: &str) -> String {
    let mut encoded = String::new();
    for byte in filename.as_bytes() {
        match *byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'!'
            | b'#'
            | b'$'
            | b'&'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~' => encoded.push(*byte as char),
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

pub(super) struct EncryptedFileSource<'data> {
    pub(super) scope: Uuid,
    pub(super) object: Uuid,
    pub(super) metadata: &'data ProtectedAttachment,
    pub(super) storage_hash: &'data str,
    pub(super) byte_size: i64,
}

pub(super) struct AttachmentContents {
    pub(super) original_name: String,
    pub(super) media_type: String,
    pub(super) byte_size: u64,
}

pub(super) struct StoredAttachment {
    pub(super) storage_hash: String,
    pub(super) envelope: Vec<u8>,
    reservation: TemporaryUploadReservation,
}

impl StoredAttachment {
    fn preserve(mut self) -> String {
        self.reservation.mark_saved();
        self.storage_hash
    }

    pub(super) async fn attach(
        &self,
        transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        message_id: Uuid,
        byte_size: i64,
    ) -> Result<(), ErrorResponse> {
        insert_attachment(
            transaction,
            AttachmentWrite {
                message_id,
                storage_hash: &self.storage_hash,
                original_name: "",
                media_type: "",
                byte_size,
                managed_metadata: Some(&self.envelope),
            },
        )
        .await
    }
}

pub(super) async fn commit_with_attachment(
    state: &ServerState,
    transaction: sqlx::Transaction<'_, sqlx::Postgres>,
    attachment: Option<StoredAttachment>,
) -> Result<(), ErrorResponse> {
    // Retain the file during an ambiguous commit and reclaim it only after checking DB references.
    let preserved = attachment.map(StoredAttachment::preserve);
    if let Err(error) = transaction.commit().await {
        if let Some(storage_hash) = preserved {
            let path = state.files_directory.join(&storage_hash);
            if let Err(cleanup_error) =
                remove_newly_saved_file_if_unreferenced(state, &storage_hash, &path).await
            {
                warn!("Failed to reconcile an attachment after DB commit failure: {cleanup_error}");
            }
        }
        return Err(error.into());
    }
    Ok(())
}

pub(super) async fn store_managed_attachment(
    state: &ServerState,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    scope: Uuid,
    object: Uuid,
    contents: AttachmentContents,
    mut source: impl tokio::io::AsyncRead + Unpin,
) -> Result<StoredAttachment, ErrorResponse> {
    let vault = managed::vault(state)?;
    let storage_hash = random_storage_hash();
    let path = state.files_directory.join(&storage_hash);
    let temporary = state
        .file_uploads_directory
        .join(format!("{}.part", Uuid::now_v7()));
    let mut reservation = TemporaryUploadReservation {
        budget: state.upload_resource_budget.clone(),
        path: Some(temporary.clone()),
        bytes: 0,
    };
    let physical_bytes = file_encryption::storage_size(contents.byte_size);
    reservation.reserve(
        physical_bytes,
        state.configuration.file.maximum_temporary_upload_bytes,
    )?;
    let mut output = tokio::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)
        .await
        .map_err(file_encryption::storage_error)?;
    let mut sealing = SealingFile::start(&mut output, vault, file_context(scope, object)).await?;
    let mut digest = Sha256::new();
    let mut buffer = zeroize::Zeroizing::new(vec![0_u8; 64 * 1024]);
    let mut remaining = contents.byte_size;
    while remaining != 0 {
        let read_length = remaining.min(buffer.len() as u64) as usize;
        source
            .read_exact(&mut buffer[..read_length])
            .await
            .map_err(file_encryption::storage_error)?;
        digest.update(&buffer[..read_length]);
        sealing.write(&mut output, &buffer[..read_length]).await?;
        remaining -= read_length as u64;
    }
    if source
        .read(&mut buffer[..1])
        .await
        .map_err(file_encryption::storage_error)?
        != 0
    {
        return Err(managed::integrity_failure());
    }
    let wrapped_key = sealing.finish(&mut output).await?;
    output
        .sync_all()
        .await
        .map_err(file_encryption::storage_error)?;
    drop(output);
    let sha256 = format!("{:x}", digest.finalize());
    let metadata = ProtectedAttachment {
        sha256,
        original_name: contents.original_name,
        media_type: contents.media_type,
        wrapped_key,
    };
    let envelope = vault
        .seal(file_metadata_context(scope, object), &metadata)
        .await?;

    // Verify the replacement before switching references, including every segment and its plaintext digest.
    let check = tokio::fs::File::open(&temporary)
        .await
        .map_err(file_encryption::storage_error)?;
    let mut opening = OpeningFile::start(
        check,
        vault,
        file_context(scope, object),
        &metadata.wrapped_key,
        contents.byte_size,
    )
    .await?;
    let mut verified_digest = Sha256::new();
    while let Some(bytes) = opening
        .read()
        .await
        .map_err(file_encryption::storage_error)?
    {
        verified_digest.update(zeroize::Zeroizing::new(bytes).as_slice());
    }
    if format!("{:x}", verified_digest.finalize()) != metadata.sha256 {
        return Err(managed::integrity_failure());
    }

    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('stored-files-total', 0))")
        .execute(&mut **transaction)
        .await?;
    let total: i64 =
        sqlx::query_scalar("SELECT COALESCE(sum(byte_size), 0)::BIGINT FROM stored_files")
            .fetch_one(&mut **transaction)
            .await?;
    if (total as u64).saturating_add(physical_bytes)
        > state.configuration.file.maximum_stored_file_bytes
    {
        return Err(ErrorResponse::PayloadTooLarge(
            "Server file storage is at capacity.".to_string(),
        ));
    }
    sqlx::query("INSERT INTO stored_files (content_hash, byte_size) VALUES ($1, $2)")
        .bind(&storage_hash)
        .bind(physical_bytes as i64)
        .execute(&mut **transaction)
        .await?;
    tokio::fs::rename(&temporary, &path)
        .await
        .map_err(file_encryption::storage_error)?;
    reservation.path = Some(path);
    Ok(StoredAttachment {
        storage_hash,
        envelope,
        reservation,
    })
}

pub(super) async fn read_managed_attachment(
    state: &ServerState,
    source: EncryptedFileSource<'_>,
) -> Result<Bytes, ErrorResponse> {
    if !(1..=super::sticker::MAXIMUM_INPUT_BYTES as i64).contains(&source.byte_size) {
        return Err(ErrorResponse::PayloadTooLarge(
            "Sticker source exceeds two mebibytes.".to_string(),
        ));
    }
    let file = open_storage_file(state, source.storage_hash).await?;
    let mut opening = OpeningFile::start(
        file,
        managed::vault(state)?,
        file_context(source.scope, source.object),
        &source.metadata.wrapped_key,
        source.byte_size as u64,
    )
    .await?;
    let mut image = Vec::with_capacity(source.byte_size as usize);
    while let Some(bytes) = opening
        .read()
        .await
        .map_err(file_encryption::storage_error)?
    {
        image.extend_from_slice(&bytes);
    }
    Ok(Bytes::from(image))
}

pub(super) async fn serve_sticker(
    state: &ServerState,
    user: AuthenticatedUser,
    sticker_id: Uuid,
    storage_hash: &str,
    byte_size: i64,
    metadata: Option<ProtectedAttachment>,
) -> Result<Response, ErrorResponse> {
    let file = open_storage_file(state, storage_hash).await?;
    let reader = if let Some(metadata) = metadata {
        DownloadReader::Managed(
            OpeningFile::start(
                file,
                managed::vault(state)?,
                file_context(user.user_id, sticker_id),
                &metadata.wrapped_key,
                byte_size as u64,
            )
            .await?,
        )
    } else {
        DownloadReader::Ordinary(file)
    };
    let authorization = DownloadAuthorization {
        pool: state.pool.clone(),
        user,
        resource: DownloadResource::Sticker(sticker_id),
    };
    serve_file_reader(
        state,
        reader,
        "sticker.webp",
        "image/webp",
        byte_size,
        authorization,
        None,
    )
    .await
}

pub(super) async fn convert_one_attachment(
    state: &ServerState,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    room_id: Uuid,
) -> Result<Option<(String, StoredAttachment)>, ErrorResponse> {
    let row = sqlx::query(
        "SELECT file_attachments.message_id, content_hash, original_name, media_type, byte_size
         FROM file_attachments JOIN messages ON messages.id = file_attachments.message_id
         WHERE messages.room_id = $1 AND file_attachments.managed_metadata IS NULL
           AND messages.deleted_at IS NULL
         ORDER BY messages.room_sequence LIMIT 1 FOR UPDATE OF file_attachments",
    )
    .bind(room_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let message_id = row.get("message_id");
    let previous_hash: String = row.get("content_hash");
    let byte_size: i64 = row.get("byte_size");
    let source = open_storage_file(state, &previous_hash).await?;
    let stored = store_managed_attachment(
        state,
        transaction,
        room_id,
        message_id,
        AttachmentContents {
            original_name: row.get("original_name"),
            media_type: row.get("media_type"),
            byte_size: byte_size as u64,
        },
        source,
    )
    .await?;
    sqlx::query("DELETE FROM file_attachments WHERE message_id = $1")
        .bind(message_id)
        .execute(&mut **transaction)
        .await?;
    stored.attach(transaction, message_id, byte_size).await?;
    Ok(Some((previous_hash, stored)))
}

pub(super) async fn restore_one_attachment(
    state: &ServerState,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    room_id: Uuid,
) -> Result<Option<(String, StoredAttachment)>, ErrorResponse> {
    let row = sqlx::query(
        "SELECT file_attachments.message_id, file_attachments.content_hash, file_attachments.byte_size,
                file_attachments.managed_metadata
         FROM file_attachments JOIN messages ON messages.id = file_attachments.message_id
         WHERE messages.room_id = $1 AND file_attachments.managed_metadata IS NOT NULL
           AND messages.deleted_at IS NULL
         ORDER BY messages.room_sequence LIMIT 1 FOR UPDATE OF file_attachments",
    ).bind(room_id).fetch_optional(&mut **transaction).await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let message_id: Uuid = row.get("message_id");
    let previous_hash: String = row.get("content_hash");
    let byte_size: i64 = row.get("byte_size");
    let metadata = attachment_metadata(state, room_id, message_id, &row)
        .await?
        .ok_or_else(managed::integrity_failure)?;
    let input = open_storage_file(state, &previous_hash).await?;
    let mut opening = OpeningFile::start(
        input,
        managed::vault(state)?,
        file_context(room_id, message_id),
        &metadata.wrapped_key,
        byte_size as u64,
    )
    .await?;
    let temporary = state
        .file_uploads_directory
        .join(format!("{}.part", Uuid::now_v7()));
    let mut reservation = TemporaryUploadReservation {
        budget: state.upload_resource_budget.clone(),
        path: Some(temporary.clone()),
        bytes: 0,
    };
    reservation.reserve(
        byte_size as u64,
        state.configuration.file.maximum_temporary_upload_bytes,
    )?;
    let mut output = tokio::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)
        .await
        .map_err(file_encryption::storage_error)?;
    let mut digest = Sha256::new();
    while let Some(bytes) = opening
        .read()
        .await
        .map_err(file_encryption::storage_error)?
    {
        let bytes = zeroize::Zeroizing::new(bytes);
        digest.update(&*bytes);
        output
            .write_all(&bytes)
            .await
            .map_err(file_encryption::storage_error)?;
    }
    output
        .sync_all()
        .await
        .map_err(file_encryption::storage_error)?;
    drop(output);
    let storage_hash = format!("{:x}", digest.finalize());
    if storage_hash != metadata.sha256 {
        return Err(managed::integrity_failure());
    }
    for key in [
        "stored-files-total".to_string(),
        format!("stored-file:{storage_hash}"),
    ] {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(key)
            .execute(&mut **transaction)
            .await?;
    }
    let existing: Option<i64> =
        sqlx::query_scalar("SELECT byte_size FROM stored_files WHERE content_hash = $1")
            .bind(&storage_hash)
            .fetch_optional(&mut **transaction)
            .await?;
    let path = state.files_directory.join(&storage_hash);
    if let Some(existing_size) = existing {
        if existing_size != byte_size {
            return Err(managed::integrity_failure());
        }
        let mut existing_file = open_storage_file(state, &storage_hash).await?;
        let mut existing_digest = Sha256::new();
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let length = existing_file
                .read(&mut buffer)
                .await
                .map_err(file_encryption::storage_error)?;
            if length == 0 {
                break;
            }
            existing_digest.update(&buffer[..length]);
        }
        if format!("{:x}", existing_digest.finalize()) != storage_hash {
            return Err(managed::integrity_failure());
        }
        tokio::fs::remove_file(&temporary)
            .await
            .map_err(file_encryption::storage_error)?;
        reservation.mark_saved();
    } else {
        let total: i64 =
            sqlx::query_scalar("SELECT COALESCE(sum(byte_size), 0)::BIGINT FROM stored_files")
                .fetch_one(&mut **transaction)
                .await?;
        if (total as u64).saturating_add(byte_size as u64)
            > state.configuration.file.maximum_stored_file_bytes
        {
            return Err(ErrorResponse::PayloadTooLarge(
                "Server file storage is at capacity.".to_string(),
            ));
        }
        sqlx::query("INSERT INTO stored_files (content_hash, byte_size) VALUES ($1, $2)")
            .bind(&storage_hash)
            .bind(byte_size)
            .execute(&mut **transaction)
            .await?;
        tokio::fs::rename(&temporary, &path)
            .await
            .map_err(file_encryption::storage_error)?;
        reservation.path = Some(path);
    }
    sqlx::query("DELETE FROM file_attachments WHERE message_id = $1")
        .bind(message_id)
        .execute(&mut **transaction)
        .await?;
    insert_attachment(
        transaction,
        AttachmentWrite {
            message_id,
            storage_hash: &storage_hash,
            original_name: &metadata.original_name,
            media_type: &metadata.media_type,
            byte_size,
            managed_metadata: None,
        },
    )
    .await?;
    Ok(Some((
        previous_hash,
        StoredAttachment {
            storage_hash,
            envelope: Vec::new(),
            reservation,
        },
    )))
}
