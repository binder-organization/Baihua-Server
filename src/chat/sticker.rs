use super::file::{
    self, AttachmentContents, EncryptedFileSource, begin_file_upload, delete_unreferenced_files,
    save_sticker_image, serve_stored_file,
};
use super::managed::{self, ObjectContext, WrappedDataKey};
use super::message::{self, MessageQuote, NewMessage, ProtectedMessage, validate_message_quote};
use crate::ServerState;
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::common::extractor::JsonBody;
use crate::middleware::authenticate::AuthenticatedUser;
use axum::Extension;
use axum::body::Bytes;
use axum::extract::{FromRequest, Path, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::Utc;
use image::{DynamicImage, ImageEncoder, ImageFormat, ImageReader, Limits};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Row, Transaction};
use std::io::Cursor;
use std::sync::Arc;
use uuid::Uuid;

pub(super) const MAXIMUM_INPUT_BYTES: usize = 2 * 1024 * 1024;
const MAXIMUM_STICKER_BYTES: usize = 1024 * 1024;
const MAXIMUM_INPUT_DIMENSION: u32 = 2048;
const MAXIMUM_STICKER_DIMENSION: u32 = 512;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum StickerKind {
    Sticker,
    Emoticon,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Position {
    x: f64,
    y: f64,
    scale: f64,
    rotation: f64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SendSticker {
    sticker_id: Option<Uuid>,
    emoji: Option<String>,
    kind: StickerKind,
    target_message_id: Option<Uuid>,
    position: Option<Position>,
    quote: Option<MessageQuote>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StickerPack {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StickerPackAssignment {
    pack_id: serde_json::Value,
}

pub(super) async fn upload(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    request: Request,
) -> Result<StandardResponse, ErrorResponse> {
    let upload = begin_file_upload(&state, user.user_id)?;
    let bytes = Bytes::from_request(request, &state)
        .await
        .map_err(|error| {
            if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
                return ErrorResponse::PayloadTooLarge(
                    "Sticker upload exceeds two mebibytes.".to_string(),
                );
            }
            ErrorResponse::BadRequest("Unable to read sticker image.".to_string())
        })?;
    save_image(&state, &user, upload, bytes, false).await
}

pub(super) async fn save_from_message(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path((room_id, message_id)): Path<(Uuid, Uuid)>,
) -> Result<StandardResponse, ErrorResponse> {
    use tokio::io::AsyncReadExt;

    let mut transaction = state.pool.begin().await?;
    super::lock_plaintext_room_member(&mut transaction, room_id, user.user_id).await?;
    user.require_active_session(&mut *transaction).await?;
    super::require_visible_message(&mut transaction, room_id, user.user_id, message_id).await?;
    let source = sqlx::query("SELECT managed_payload, sticker_emoji FROM messages WHERE id = $1")
        .bind(message_id)
        .fetch_one(&mut *transaction)
        .await?;
    let protected_room = managed::room_vault(&state, &mut transaction, room_id)
        .await?
        .is_some();
    let emoji = managed::reveal::<ProtectedMessage>(
        &state,
        message::message_context(room_id, message_id),
        source.get("managed_payload"),
        None,
    )
    .await?
    .and_then(|payload| payload.sticker_emoji)
    .or_else(|| source.get::<Option<String>, _>("sticker_emoji"));
    if let Some(emoji) = emoji {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("file-user:{}", user.user_id))
            .execute(&mut *transaction)
            .await?;
        if protected_room {
            let sticker_id =
                save_managed_emoji(&state, &mut transaction, user.user_id, &emoji).await?;
            transaction.commit().await?;
            return Ok(StandardResponse::success(
                StatusCode::OK,
                "Sticker saved.".to_string(),
                json!({"id": sticker_id, "emoji": emoji}),
            ));
        }
        let existing = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM saved_stickers WHERE user_id = $1 AND emoji = $2",
        )
        .bind(user.user_id)
        .bind(&emoji)
        .fetch_optional(&mut *transaction)
        .await?;
        let sticker_id = if let Some(existing) = existing {
            existing
        } else {
            super::require_sticker_library_capacity(&mut transaction, user.user_id).await?;
            let sticker_id = Uuid::now_v7();
            sqlx::query("INSERT INTO saved_stickers (id, user_id, emoji) VALUES ($1, $2, $3)")
                .bind(sticker_id)
                .bind(user.user_id)
                .bind(&emoji)
                .execute(&mut *transaction)
                .await?;
            sticker_id
        };
        transaction.commit().await?;
        return Ok(StandardResponse::success(
            StatusCode::OK,
            "Sticker saved.".to_string(),
            json!({"id": sticker_id, "emoji": emoji}),
        ));
    }
    let upload = begin_file_upload(&state, user.user_id)?;
    let source = sqlx::query(
        "SELECT content_hash, managed_metadata, byte_size FROM file_attachments
         WHERE message_id = $1 AND NOT encrypted AND byte_size <= $2",
    )
    .bind(message_id)
    .bind(MAXIMUM_INPUT_BYTES as i64)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| {
        ErrorResponse::NotFound("A usable image attachment is unavailable.".to_string())
    })?;
    let hash: String = source.get("content_hash");
    if let Some(metadata) = file::attachment_metadata(&state, room_id, message_id, &source).await? {
        let bytes = file::read_managed_attachment(
            &state,
            EncryptedFileSource {
                scope: room_id,
                object: message_id,
                metadata: &metadata,
                storage_hash: &hash,
                byte_size: source.get("byte_size"),
            },
        )
        .await?;
        transaction.commit().await?;
        return save_image(&state, &user, upload, bytes, true).await;
    }
    let file = tokio::fs::File::open(state.files_directory.join(hash.trim()))
        .await
        .map_err(|error| {
            ErrorResponse::InternalError(format!("Failed to open sticker source: {error}."))
        })?;
    transaction.commit().await?;
    let mut bytes = Vec::new();
    file.take(MAXIMUM_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|error| {
            ErrorResponse::InternalError(format!("Failed to read sticker source: {error}."))
        })?;
    if bytes.len() > MAXIMUM_INPUT_BYTES {
        return Err(ErrorResponse::PayloadTooLarge(
            "Sticker source exceeds two mebibytes.".to_string(),
        ));
    }
    save_image(&state, &user, upload, Bytes::from(bytes), protected_room).await
}

async fn save_image(
    state: &ServerState,
    user: &AuthenticatedUser,
    upload: super::file::ActiveFileUpload,
    bytes: Bytes,
    protected: bool,
) -> Result<StandardResponse, ErrorResponse> {
    let (upload, normalized) =
        tokio::task::spawn_blocking(move || (upload, normalize_image(&bytes)))
            .await
            .map_err(|error| {
                ErrorResponse::InternalError(format!("Sticker image worker failed: {error}."))
            })?;
    let (image, width, height) = normalized?;
    let sticker_id = if protected {
        save_managed_image(state, user, image, width, height).await?
    } else {
        save_sticker_image(state, user, image, width, height).await?
    };
    // Keep the upload slot reserved until storage and its commit have finished.
    drop(upload);
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Sticker saved.".to_string(),
        sticker_response(sticker_id, width, height),
    ))
}

fn normalize_image(bytes: &[u8]) -> Result<(Vec<u8>, u32, u32), ErrorResponse> {
    let invalid = |_| {
        ErrorResponse::Validation(
            "Sticker image is invalid or exceeds the image limits.".to_string(),
        )
    };
    let format = image::guess_format(bytes).map_err(invalid)?;
    let cursor = Cursor::new(bytes);
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAXIMUM_INPUT_DIMENSION);
    limits.max_image_height = Some(MAXIMUM_INPUT_DIMENSION);
    limits.max_alloc = Some(32 * 1024 * 1024);
    let image = match format {
        ImageFormat::Png => {
            let decoder =
                image::codecs::png::PngDecoder::with_limits(cursor, limits).map_err(invalid)?;
            if decoder.is_apng().map_err(invalid)? {
                return Err(ErrorResponse::Validation(
                    "Animated sticker images are not supported.".to_string(),
                ));
            }
            DynamicImage::from_decoder(decoder).map_err(invalid)?
        }
        ImageFormat::Jpeg | ImageFormat::WebP => {
            if format == ImageFormat::WebP
                && image::codecs::webp::WebPDecoder::new(Cursor::new(bytes))
                    .map_err(invalid)?
                    .has_animation()
            {
                return Err(ErrorResponse::Validation(
                    "Animated sticker images are not supported.".to_string(),
                ));
            }
            let mut reader = ImageReader::with_format(cursor, format);
            reader.limits(limits);
            reader.decode().map_err(invalid)?
        }
        _ => {
            return Err(ErrorResponse::Validation(
                "Sticker images must use PNG, JPEG, or WebP.".to_string(),
            ));
        }
    };
    let image = if image.width() <= MAXIMUM_STICKER_DIMENSION
        && image.height() <= MAXIMUM_STICKER_DIMENSION
    {
        image.into_rgba8()
    } else {
        image
            .thumbnail(MAXIMUM_STICKER_DIMENSION, MAXIMUM_STICKER_DIMENSION)
            .into_rgba8()
    };
    let (width, height) = image.dimensions();
    let mut encoded = Vec::new();
    image::codecs::webp::WebPEncoder::new_lossless(&mut encoded)
        .write_image(
            image.as_raw(),
            width,
            height,
            image::ExtendedColorType::Rgba8,
        )
        .map_err(|error| {
            ErrorResponse::InternalError(format!("Failed to encode sticker image: {error}."))
        })?;
    if encoded.len() > MAXIMUM_STICKER_BYTES {
        return Err(ErrorResponse::PayloadTooLarge(
            "Processed sticker exceeds one mebibyte.".to_string(),
        ));
    }
    Ok((encoded, width, height))
}

fn sticker_response(sticker_id: Uuid, width: u32, height: u32) -> serde_json::Value {
    json!({
        "id": sticker_id, "width": width, "height": height,
        "download_url": format!("/api/v1/chat/stickers/{sticker_id}/image"),
    })
}

pub(super) async fn list(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
) -> Result<StandardResponse, ErrorResponse> {
    let stickers = sqlx::query(
        "SELECT id, width, height, pack_id, emoji, managed_metadata FROM saved_stickers WHERE user_id = $1 ORDER BY id DESC",
    )
    .bind(user.user_id)
    .fetch_all(&state.pool)
    .await?;
    let mut displayed_stickers = Vec::with_capacity(stickers.len());
    for row in stickers {
        let identifier: Uuid = row.get("id");
        let width: Option<i32> = row.get("width");
        let mut sticker = if let Some(width) = width {
            sticker_response(identifier, width as u32, row.get::<i32, _>("height") as u32)
        } else {
            let emoji: String = managed::reveal(
                &state,
                library_context(user.user_id, identifier, "saved_emoji"),
                row.get("managed_metadata"),
                row.get("emoji"),
            )
            .await?
            .ok_or_else(managed::integrity_failure)?;
            json!({"id": identifier, "emoji": emoji})
        };
        sticker["pack_id"] = json!(row.get::<Option<Uuid>, _>("pack_id"));
        displayed_stickers.push(sticker);
    }
    let packs: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, name FROM sticker_packs WHERE user_id = $1 ORDER BY name, id")
            .bind(user.user_id)
            .fetch_all(&state.pool)
            .await?;
    let packs: Vec<_> = packs
        .into_iter()
        .map(|(identifier, name)| json!({"id": identifier, "name": name}))
        .collect();
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Stickers retrieved.".to_string(),
        json!({"stickers": displayed_stickers, "packs": packs}),
    ))
}

pub(super) async fn create_pack(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    JsonBody(pack): JsonBody<StickerPack>,
) -> Result<StandardResponse, ErrorResponse> {
    let name = pack.name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(ErrorResponse::Validation("Sticker pack names must contain one to sixty-four characters without control characters.".to_string()));
    }
    let mut transaction = state.pool.begin().await?;
    super::lock_active_user(&mut transaction, user.user_id).await?;
    user.require_active_session(&mut *transaction).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("sticker-pack-user:{}", user.user_id))
        .execute(&mut *transaction)
        .await?;
    if let Some(pack_id) = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM sticker_packs WHERE user_id = $1 AND name = $2",
    )
    .bind(user.user_id)
    .bind(name)
    .fetch_optional(&mut *transaction)
    .await?
    {
        return Ok(StandardResponse::success(
            StatusCode::OK,
            "Sticker pack saved.".to_string(),
            json!({"id": pack_id, "name": name}),
        ));
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sticker_packs WHERE user_id = $1")
        .bind(user.user_id)
        .fetch_one(&mut *transaction)
        .await?;
    if count >= 32 {
        return Err(ErrorResponse::PayloadTooLarge(
            "Sticker pack library is full.".to_string(),
        ));
    }
    let pack_id = Uuid::now_v7();
    sqlx::query("INSERT INTO sticker_packs (id, user_id, name) VALUES ($1, $2, $3)")
        .bind(pack_id)
        .bind(user.user_id)
        .bind(name)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(StandardResponse::success(
        StatusCode::CREATED,
        "Sticker pack saved.".to_string(),
        json!({"id": pack_id, "name": name}),
    ))
}

pub(super) async fn remove_pack(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(pack_id): Path<Uuid>,
) -> Result<StandardResponse, ErrorResponse> {
    let mut transaction = state.pool.begin().await?;
    super::lock_active_user(&mut transaction, user.user_id).await?;
    user.require_active_session(&mut *transaction).await?;
    sqlx::query("DELETE FROM sticker_packs WHERE user_id = $1 AND id = $2")
        .bind(user.user_id)
        .bind(pack_id)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Sticker pack removed.".to_string(),
        json!(null),
    ))
}

pub(super) async fn move_to_pack(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(sticker_id): Path<Uuid>,
    JsonBody(assignment): JsonBody<StickerPackAssignment>,
) -> Result<StandardResponse, ErrorResponse> {
    let pack_id: Option<Uuid> = serde_json::from_value(assignment.pack_id).map_err(|_| {
        ErrorResponse::Validation(
            "Sticker pack identifier must be a valid identifier or null.".to_string(),
        )
    })?;
    let mut transaction = state.pool.begin().await?;
    super::lock_active_user(&mut transaction, user.user_id).await?;
    user.require_active_session(&mut *transaction).await?;
    if let Some(pack_id) = pack_id {
        sqlx::query("SELECT 1 FROM sticker_packs WHERE user_id = $1 AND id = $2 FOR KEY SHARE")
            .bind(user.user_id)
            .bind(pack_id)
            .fetch_optional(&mut *transaction)
            .await?
            .ok_or_else(|| ErrorResponse::NotFound("Sticker pack is unavailable.".to_string()))?;
    }
    let result =
        sqlx::query("UPDATE saved_stickers SET pack_id = $1 WHERE user_id = $2 AND id = $3")
            .bind(pack_id)
            .bind(user.user_id)
            .bind(sticker_id)
            .execute(&mut *transaction)
            .await?;
    if result.rows_affected() == 0 {
        return Err(sticker_unavailable());
    }
    transaction.commit().await?;
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Sticker pack assignment updated.".to_string(),
        json!({"id": sticker_id, "pack_id": pack_id}),
    ))
}

pub(super) async fn download(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(sticker_id): Path<Uuid>,
) -> Result<Response, ErrorResponse> {
    let row = sqlx::query(
        "SELECT saved_stickers.content_hash, saved_stickers.managed_metadata, stored_files.byte_size, saved_stickers.plaintext_bytes
         FROM saved_stickers JOIN stored_files USING (content_hash)
         WHERE saved_stickers.id = $1 AND user_id = $2",
    ).bind(sticker_id).bind(user.user_id).fetch_optional(&state.pool).await?.ok_or_else(sticker_unavailable)?;
    let hash: String = row.get("content_hash");
    if let Some(metadata) =
        file::attachment_metadata(&state, user.user_id, sticker_id, &row).await?
    {
        return file::serve_managed_sticker(
            &state,
            EncryptedFileSource {
                scope: user.user_id,
                object: sticker_id,
                metadata: &metadata,
                storage_hash: &hash,
                byte_size: row.get("plaintext_bytes"),
            },
        )
        .await;
    }
    serve_stored_file(
        &state,
        &hash,
        "sticker.webp",
        "image/webp",
        row.get("byte_size"),
    )
    .await
}

pub(super) async fn remove(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(sticker_id): Path<Uuid>,
) -> Result<StandardResponse, ErrorResponse> {
    let hash = sqlx::query_scalar::<_, Option<String>>(
        "DELETE FROM saved_stickers WHERE id = $1 AND user_id = $2 RETURNING content_hash",
    )
    .bind(sticker_id)
    .bind(user.user_id)
    .fetch_optional(&state.pool)
    .await?;
    if let Some(hash) = hash.flatten() {
        delete_unreferenced_files(&state, vec![hash]).await?;
    }
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Sticker removed.".to_string(),
        json!(null),
    ))
}

pub(super) async fn send(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(room_id): Path<Uuid>,
    JsonBody(request): JsonBody<SendSticker>,
) -> Result<StandardResponse, ErrorResponse> {
    let direct_emoji =
        match (request.sticker_id, request.emoji.as_deref()) {
            (Some(_), None) => None,
            (None, Some(emoji)) => Some(super::emoji::canonical(emoji).ok_or_else(|| {
                ErrorResponse::Validation("Unsupported sticker emoji.".to_string())
            })?),
            _ => {
                return Err(ErrorResponse::Validation(
                    "Supply either a saved sticker identifier or an emoji.".to_string(),
                ));
            }
        };
    match (&request.kind, request.target_message_id, &request.position) {
        (StickerKind::Sticker, Some(_), Some(position))
            if (0.0..=1.0).contains(&position.x)
                && (0.0..=1.0).contains(&position.y)
                && (0.1..=2.0).contains(&position.scale)
                && (-180.0..=180.0).contains(&position.rotation) => {}
        (_, None, None) => {}
        _ => {
            return Err(ErrorResponse::Validation(
                "Sticker placement is invalid.".to_string(),
            ));
        }
    }

    let mut transaction = state.pool.begin().await?;
    super::lock_plaintext_room_member(&mut transaction, room_id, user.user_id).await?;
    user.require_active_session(&mut *transaction).await?;
    if let Some(target) = request.target_message_id
        && super::require_visible_message(&mut transaction, room_id, user.user_id, target).await?
    {
        return Err(ErrorResponse::Validation(
            "A sticker cannot be placed on another placed sticker.".to_string(),
        ));
    }
    validate_message_quote(
        &state,
        &mut transaction,
        room_id,
        user.user_id,
        request.quote.as_ref(),
    )
    .await?;
    let mut protected_image = None;
    let (image, saved_emoji) = if let Some(sticker_id) = request.sticker_id {
        let row = sqlx::query(
            "SELECT saved_stickers.content_hash, stored_files.byte_size, saved_stickers.emoji,
                    saved_stickers.managed_metadata, saved_stickers.plaintext_bytes
             FROM saved_stickers LEFT JOIN stored_files USING (content_hash)
             WHERE saved_stickers.id = $1 AND user_id = $2 FOR KEY SHARE OF saved_stickers",
        )
        .bind(sticker_id)
        .bind(user.user_id)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or_else(sticker_unavailable)?;
        let content_hash: Option<String> = row.get("content_hash");
        if let Some(hash) = &content_hash {
            if let Some(metadata) =
                file::attachment_metadata(&state, user.user_id, sticker_id, &row).await?
            {
                protected_image = Some(
                    file::read_managed_attachment(
                        &state,
                        EncryptedFileSource {
                            scope: user.user_id,
                            object: sticker_id,
                            metadata: &metadata,
                            storage_hash: hash,
                            byte_size: row.get("plaintext_bytes"),
                        },
                    )
                    .await?,
                );
            }
            (
                content_hash.zip(row.get::<Option<i64>, _>("byte_size")),
                None,
            )
        } else {
            let emoji: Option<String> = managed::reveal(
                &state,
                library_context(user.user_id, sticker_id, "saved_emoji"),
                row.get("managed_metadata"),
                row.get("emoji"),
            )
            .await?;
            (None, emoji)
        }
    } else {
        (None, None)
    };
    let emoji = direct_emoji.or(saved_emoji.as_deref());
    if emoji.is_some() && !matches!(request.kind, StickerKind::Sticker) {
        return Err(ErrorResponse::Validation(
            "Unicode emoji require sticker kind.".to_string(),
        ));
    }

    let message_id = Uuid::now_v7();
    let created_at = Utc::now();
    let kind = match request.kind {
        StickerKind::Sticker => "sticker",
        StickerKind::Emoticon => "emoticon",
    };
    let (room_sequence, created_at) = NewMessage {
        id: message_id,
        room_id,
        author_id: user.user_id,
        created_at,
        sticker_kind: Some(kind),
        sticker_target_id: request.target_message_id,
        payload: ProtectedMessage {
            quote: request.quote.map(|quote| json!(quote)),
            sticker_position: request.position.map(|position| json!(position)),
            sticker_emoji: emoji.map(str::to_string),
            ..ProtectedMessage::default()
        },
    }
    .insert(&state, &mut transaction)
    .await?;
    let mut stored = None;
    if let Some((content_hash, byte_size)) = image {
        let protected_room = managed::room_vault(&state, &mut transaction, room_id)
            .await?
            .is_some();
        if let Some(bytes) = protected_image {
            stored = Some(
                store_sticker_attachment(
                    &state,
                    &mut transaction,
                    room_id,
                    message_id,
                    bytes.len() as u64,
                    bytes.as_ref(),
                )
                .await?,
            );
        } else if protected_room {
            let source = tokio::fs::File::open(state.files_directory.join(content_hash.trim()))
                .await
                .map_err(super::file_encryption::storage_error)?;
            stored = Some(
                store_sticker_attachment(
                    &state,
                    &mut transaction,
                    room_id,
                    message_id,
                    byte_size as u64,
                    source,
                )
                .await?,
            );
        } else {
            sqlx::query(
                "INSERT INTO file_attachments (message_id, content_hash, original_name, media_type, byte_size, encrypted)
                 VALUES ($1, $2, 'sticker.webp', 'image/webp', $3, false)",
            ).bind(message_id).bind(content_hash).bind(byte_size).execute(&mut *transaction).await?;
        }
    }
    file::commit_with_attachment(&state, transaction, stored).await?;
    state.connection_manager.broadcast(
        room_id,
        &json!({"type": "room_stickers_changed", "data": {"room_id": room_id, "id": message_id, "room_sequence": room_sequence}}).to_string(),
    );
    Ok(StandardResponse::success(
        StatusCode::CREATED,
        "Sticker message sent.".to_string(),
        json!({"id": message_id,
        "room_sequence": room_sequence, "room_id": room_id, "created_at": created_at.to_rfc3339()}),
    ))
}

fn sticker_unavailable() -> ErrorResponse {
    ErrorResponse::NotFound("Sticker is unavailable.".to_string())
}

pub(super) fn library_context(user_id: Uuid, object: Uuid, kind: &'static str) -> ObjectContext {
    ObjectContext {
        scope: user_id,
        object,
        kind,
    }
}

async fn library_index(
    state: &ServerState,
    transaction: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    value: &str,
) -> Result<String, ErrorResponse> {
    let vault = managed::vault(state)?;
    let context = library_context(user_id, user_id, "sticker_library_index");
    let entry: Option<sqlx::types::Json<WrappedDataKey>> =
        sqlx::query_scalar("SELECT wrapped_key FROM sticker_library_keys WHERE user_id = $1")
            .bind(user_id)
            .fetch_optional(&mut **transaction)
            .await?;
    let key = if let Some(entry) = entry {
        vault.open_data_key(context, &entry.0).await?
    } else {
        let (key, wrapped) = vault.create_data_key(context).await?;
        sqlx::query("INSERT INTO sticker_library_keys (user_id, wrapped_key) VALUES ($1, $2)")
            .bind(user_id)
            .bind(sqlx::types::Json(wrapped))
            .execute(&mut **transaction)
            .await?;
        key
    };
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &key);
    Ok(super::reaction::index_emoji(&key, value))
}

async fn find_managed_sticker(
    transaction: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    index: &str,
) -> Result<Option<Uuid>, ErrorResponse> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM saved_stickers WHERE user_id = $1 AND managed_index = $2",
    )
    .bind(user_id)
    .bind(index)
    .fetch_optional(&mut **transaction)
    .await?)
}

async fn save_managed_emoji(
    state: &ServerState,
    transaction: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    emoji: &str,
) -> Result<Uuid, ErrorResponse> {
    let index = library_index(state, transaction, user_id, &format!("emoji:{emoji}")).await?;
    if let Some(sticker_id) = find_managed_sticker(transaction, user_id, &index).await? {
        return Ok(sticker_id);
    }
    super::require_sticker_library_capacity(transaction, user_id).await?;
    let sticker_id = Uuid::now_v7();
    let envelope = managed::vault(state)?
        .seal(library_context(user_id, sticker_id, "saved_emoji"), &emoji)
        .await?;
    sqlx::query("INSERT INTO saved_stickers (id, user_id, managed_index, managed_metadata) VALUES ($1, $2, $3, $4)")
        .bind(sticker_id).bind(user_id).bind(index).bind(envelope).execute(&mut **transaction).await?;
    Ok(sticker_id)
}

async fn save_managed_image(
    state: &ServerState,
    user: &AuthenticatedUser,
    image: Vec<u8>,
    width: u32,
    height: u32,
) -> Result<Uuid, ErrorResponse> {
    let user_id = user.user_id;
    let mut transaction = state.pool.begin().await?;
    super::lock_active_user(&mut transaction, user_id).await?;
    user.require_active_session(&mut *transaction).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("file-user:{user_id}"))
        .execute(&mut *transaction)
        .await?;
    let index = library_index(
        state,
        &mut transaction,
        user_id,
        &format!("image:{:x}", Sha256::digest(&image)),
    )
    .await?;
    if let Some(sticker_id) = find_managed_sticker(&mut transaction, user_id, &index).await? {
        return Ok(sticker_id);
    }
    super::require_sticker_library_capacity(&mut transaction, user_id).await?;
    let sticker_id = Uuid::now_v7();
    let stored = file::store_managed_attachment(
        state,
        &mut transaction,
        user_id,
        sticker_id,
        AttachmentContents {
            original_name: "sticker.webp".to_string(),
            media_type: "image/webp".to_string(),
            byte_size: image.len() as u64,
        },
        image.as_slice(),
    )
    .await?;
    sqlx::query(
        "INSERT INTO saved_stickers (id, user_id, content_hash, width, height, managed_index, managed_metadata, plaintext_bytes)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    ).bind(sticker_id).bind(user_id).bind(&stored.storage_hash).bind(width as i32).bind(height as i32)
        .bind(index).bind(&stored.envelope).bind(image.len() as i64).execute(&mut *transaction).await?;
    file::commit_with_attachment(state, transaction, Some(stored)).await?;
    Ok(sticker_id)
}

async fn store_sticker_attachment(
    state: &ServerState,
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    message_id: Uuid,
    byte_size: u64,
    source: impl tokio::io::AsyncRead + Unpin,
) -> Result<file::StoredAttachment, ErrorResponse> {
    let stored = file::store_managed_attachment(
        state,
        transaction,
        room_id,
        message_id,
        AttachmentContents {
            original_name: "sticker.webp".to_string(),
            media_type: "image/webp".to_string(),
            byte_size,
        },
        source,
    )
    .await?;
    stored
        .attach(transaction, message_id, byte_size as i64)
        .await?;
    Ok(stored)
}
