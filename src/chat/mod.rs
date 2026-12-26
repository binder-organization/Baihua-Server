mod emoji;
mod encrypted;
pub(crate) mod file;
mod file_encryption;
mod invitation;
pub(crate) mod key_rotation;
pub(crate) mod managed;
pub(crate) mod member;
pub(crate) mod message;
mod reaction;
mod request;
mod room;
mod sticker;
pub(crate) mod upgrade;

use crate::ServerState;
use crate::common::error::ErrorResponse;
use axum::Router;
use axum::routing::{get, post};
use chrono::Utc;
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use std::sync::Arc;
use uuid::Uuid;

pub const ROLE_ADMIN: &str = "admin";
pub const ROLE_MEMBER: &str = "member";

pub(crate) fn validate_message_content(
    mut content: String,
    maximum_bytes: usize,
) -> Result<String, ErrorResponse> {
    // Preserve indentation and trailing spaces that affect Markdown rendering.
    content.retain(|character| !character.is_control() || matches!(character, '\n' | '\t'));
    validate_text_length(&content, maximum_bytes)?;
    Ok(content)
}

fn validate_room_request_message(
    mut message: String,
    maximum_bytes: usize,
) -> Result<String, ErrorResponse> {
    message.retain(|character| !character.is_control() || character == '\n');
    let trimmed = message.trim();
    validate_text_length(trimmed, maximum_bytes)?;
    Ok(trimmed.to_owned())
}

fn validate_text_length(content: &str, maximum_bytes: usize) -> Result<(), ErrorResponse> {
    if content.trim().is_empty() {
        return Err(ErrorResponse::Validation(
            "Message content cannot be empty.".to_string(),
        ));
    }

    if content.len() > maximum_bytes {
        return Err(ErrorResponse::Validation(format!(
            "Message content exceeds {maximum_bytes} bytes."
        )));
    }

    Ok(())
}

// Check if a user is a member of a room.
pub async fn is_room_member<'executor>(
    executor: impl sqlx::PgExecutor<'executor>,
    room_id: Uuid,
    user_id: Uuid,
) -> Result<bool, ErrorResponse> {
    let row = sqlx::query("SELECT 1 FROM room_members WHERE room_id = $1 AND user_id = $2")
        .bind(room_id)
        .bind(user_id)
        .fetch_optional(executor)
        .await?;

    Ok(row.is_some())
}

// Check if a room exists.
pub async fn find_room_by_id(pool: &PgPool, room_id: Uuid) -> Result<Uuid, ErrorResponse> {
    let row = sqlx::query("SELECT 1 FROM rooms WHERE id = $1")
        .bind(room_id)
        .fetch_optional(pool)
        .await?;

    row.map(|_| room_id)
        .ok_or_else(|| ErrorResponse::NotFound("Room not found.".to_string()))
}

pub(crate) async fn lock_active_user(
    transaction: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
) -> Result<String, ErrorResponse> {
    sqlx::query_scalar(
        "SELECT username FROM users WHERE id = $1 AND is_enabled AND email_verified_at IS NOT NULL FOR SHARE",
    ).bind(user_id).fetch_optional(&mut **transaction).await?
        .ok_or_else(|| ErrorResponse::Authentication("Account is unavailable.".to_string()))
}

pub(crate) async fn lock_room(
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
) -> Result<bool, ErrorResponse> {
    sqlx::query_scalar("SELECT encryption_mode = 'end_to_end' FROM rooms WHERE id = $1 FOR UPDATE")
        .bind(room_id)
        .fetch_optional(&mut **transaction)
        .await?
        .ok_or_else(|| ErrorResponse::NotFound("Room not found.".to_string()))
}

async fn lock_plaintext_room_member(
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    user_id: Uuid,
) -> Result<(), ErrorResponse> {
    lock_active_user(transaction, user_id).await?;
    let encrypted = lock_room(transaction, room_id).await?;
    if !is_room_member(&mut **transaction, room_id, user_id).await? {
        return Err(ErrorResponse::Forbidden(
            "You are not a member of this room.".to_string(),
        ));
    }
    if encrypted {
        return Err(ErrorResponse::Conflict(
            "This operation requires an unencrypted room.".to_string(),
        ));
    }
    Ok(())
}

async fn require_sticker_library_capacity(
    transaction: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
) -> Result<(), ErrorResponse> {
    let saved_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM saved_stickers WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&mut **transaction)
            .await?;
    if saved_count >= 250 {
        return Err(ErrorResponse::PayloadTooLarge(
            "Sticker library is full.".to_string(),
        ));
    }
    Ok(())
}

async fn require_visible_message(
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    user_id: Uuid,
    message_id: Uuid,
) -> Result<bool, ErrorResponse> {
    sqlx::query_scalar(
        "SELECT messages.sticker_target_id IS NOT NULL
         FROM messages
         JOIN rooms ON rooms.id = messages.room_id
         JOIN room_members ON room_members.room_id = rooms.id AND room_members.user_id = $3
         LEFT JOIN messages AS target ON target.id = messages.sticker_target_id
         WHERE messages.id = $1 AND messages.room_id = $2
           AND messages.deleted_at IS NULL
           AND (rooms.history_visibility = 'all' OR
                (messages.created_at >= room_members.joined_at AND
                 (target.id IS NULL OR target.created_at >= room_members.joined_at)))
         FOR SHARE OF messages",
    )
    .bind(message_id)
    .bind(room_id)
    .bind(user_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| ErrorResponse::NotFound("Message is unavailable.".to_string()))
}

pub(crate) async fn require_room_administrator(
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    user_id: Uuid,
) -> Result<(), ErrorResponse> {
    let administrator: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM room_members WHERE room_id = $1 AND user_id = $2 AND role = 'admin')",
    ).bind(room_id).bind(user_id).fetch_one(&mut **transaction).await?;
    if !administrator {
        return Err(ErrorResponse::Forbidden(
            "Only room administrators can perform this action.".to_string(),
        ));
    }
    Ok(())
}

pub(crate) async fn record_room_event(
    state: &ServerState,
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    actor_id: Uuid,
    content: &str,
    event: Value,
) -> Result<String, ErrorResponse> {
    let message_id = Uuid::now_v7();
    let created_at = Utc::now();
    let username: Option<String> = sqlx::query_scalar("SELECT username FROM users WHERE id = $1")
        .bind(actor_id)
        .fetch_optional(&mut **transaction)
        .await?;
    let mut message = message::NewMessage::text(
        message_id,
        room_id,
        actor_id,
        created_at,
        content.to_string(),
        None,
    );
    message.payload.system_event = Some(event.clone());
    let (room_sequence, created_at) = message.insert(state, transaction).await?;
    Ok(json!({"type": "new_message", "data": {
        "id": message_id, "room_id": room_id, "sender_username": username,
        "content": content, "created_at": created_at.to_rfc3339(), "system_event": event, "room_sequence": room_sequence,
        "edited_at": null, "deleted_at": null, "deleted_by_username": null,
        "revision": 0, "change_sequence": room_sequence,
    }})
    .to_string())
}

pub fn router(state: Arc<ServerState>) -> Router<Arc<ServerState>> {
    Router::new()
        .merge(encrypted::routes())
        .route(
            "/rooms/{room_id}/encryption/downgrade",
            post(upgrade::downgrade),
        )
        .route(
            "/rooms/{room_id}/encryption/downgrade/{transition_id}/confirm",
            post(upgrade::confirm_downgrade),
        )
        .route(
            "/rooms/{room_id}/encryption/downgrade/{transition_id}",
            axum::routing::delete(upgrade::cancel_downgrade),
        )
        .route("/rooms/{room_id}/encryption/transition", get(upgrade::get))
        .route(
            "/rooms/{room_id}/encryption/upgrade",
            get(upgrade::get).post(upgrade::start),
        )
        .route("/rooms", get(room::list_rooms).post(room::create_room))
        .route("/rooms/requests", post(request::create_room_request))
        .route(
            "/rooms/requests/pending",
            get(request::list_pending_requests),
        )
        .route("/rooms/requests/sent", get(request::list_sent_requests))
        .route(
            "/rooms/requests/{request_id}/accept",
            post(request::accept_room_request),
        )
        .route(
            "/rooms/requests/{request_id}/decline",
            post(request::decline_room_request),
        )
        .route(
            "/rooms/requests/{request_id}/cancel",
            post(request::cancel_room_request),
        )
        .route("/rooms/invitations", get(invitation::list_invitations))
        .route(
            "/rooms/invitations/{invitation_id}/{action}",
            post(invitation::handle_invitation),
        )
        .route(
            "/rooms/{room_id}",
            get(room::get_room_detail).patch(room::update_room),
        )
        .route(
            "/rooms/{room_id}/invitations",
            post(invitation::invite_members),
        )
        .route(
            "/rooms/{room_id}/members",
            get(member::list_members).post(invitation::invite_members),
        )
        .route(
            "/rooms/{room_id}/members/{username}",
            axum::routing::delete(member::remove_member).patch(member::update_member_role),
        )
        .route("/rooms/{room_id}/messages", get(message::get_messages))
        .route(
            "/rooms/{room_id}/messages/{message_id}",
            axum::routing::patch(message::edit_message).delete(message::delete_message),
        )
        .route(
            "/rooms/{room_id}/messages/{message_id}/edits",
            get(message::get_message_edits),
        )
        .route("/reaction-emoji", get(reaction::catalogue))
        .route(
            "/rooms/{room_id}/messages/{message_id}/reactions",
            axum::routing::put(reaction::add)
                .delete(reaction::remove)
                .layer(axum::extract::DefaultBodyLimit::max(4096)),
        )
        .route(
            "/stickers",
            get(sticker::list)
                .post(sticker::upload)
                .layer(axum::extract::DefaultBodyLimit::max(
                    sticker::MAXIMUM_INPUT_BYTES,
                )),
        )
        .route(
            "/stickers/{sticker_id}",
            axum::routing::delete(sticker::remove)
                .patch(sticker::move_to_pack)
                .layer(axum::extract::DefaultBodyLimit::max(4096)),
        )
        .route(
            "/sticker-packs",
            post(sticker::create_pack).layer(axum::extract::DefaultBodyLimit::max(4096)),
        )
        .route(
            "/sticker-packs/{pack_id}",
            axum::routing::delete(sticker::remove_pack),
        )
        .route("/stickers/{sticker_id}/image", get(sticker::download))
        .route(
            "/rooms/{room_id}/messages/{message_id}/save-sticker",
            post(sticker::save_from_message),
        )
        .route(
            "/rooms/{room_id}/stickers",
            post(sticker::send).layer(axum::extract::DefaultBodyLimit::max(4096)),
        )
        .route(
            "/rooms/{room_id}/files",
            post(file::upload_file).layer(file::upload_body_limit_layer(&state)),
        )
        .route(
            "/rooms/{room_id}/files/{message_id}",
            get(file::download_file),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state,
            crate::middleware::authenticate::authenticate,
        ))
}
