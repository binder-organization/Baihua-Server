use super::managed::{self, ObjectContext};
use crate::ServerState;
use crate::chat::{
    ROLE_ADMIN, ROLE_MEMBER, lock_active_user, lock_room, require_room_administrator,
};
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::common::extractor::JsonBody;
use crate::middleware::authenticate::AuthenticatedUser;
use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, TimeDelta, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Postgres, Row, Transaction};
use std::collections::HashSet;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub(crate) struct InviteMembersRequest {
    usernames: Vec<String>,
    message: Option<String>,
}

pub(crate) async fn invite_members(
    State(state): State<Arc<ServerState>>,
    Extension(authenticated_user): Extension<AuthenticatedUser>,
    Path(room_id): Path<Uuid>,
    JsonBody(request): JsonBody<InviteMembersRequest>,
) -> Result<StandardResponse, ErrorResponse> {
    if request.usernames.is_empty() {
        return Err(ErrorResponse::Validation(
            "Supply at least one username.".to_string(),
        ));
    }
    let mut transaction = state.pool.begin().await?;
    lock_active_user(&mut transaction, authenticated_user.user_id).await?;
    authenticated_user
        .require_active_session(&mut *transaction)
        .await?;
    let end_to_end = lock_room(&mut transaction, room_id).await?;
    require_room_administrator(&mut transaction, room_id, authenticated_user.user_id).await?;
    if end_to_end {
        return Err(ErrorResponse::Conflict(
            "End-to-end room membership is fixed.".to_string(),
        ));
    }
    let invitations = create_invitations(
        &state,
        &mut transaction,
        room_id,
        authenticated_user.user_id,
        request.usernames,
        request.message,
    )
    .await?;
    transaction.commit().await?;
    Ok(StandardResponse::success(
        StatusCode::CREATED,
        "Room invitations sent.".to_string(),
        json!({"invitations": invitations}),
    ))
}

pub(crate) async fn create_invitations(
    state: &ServerState,
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    sender_id: Uuid,
    usernames: Vec<String>,
    message: Option<String>,
) -> Result<Vec<Value>, ErrorResponse> {
    if usernames.is_empty() {
        return Ok(Vec::new());
    }
    let configuration = &state.configuration.room_request;
    let message = message
        .map(|message| {
            super::validate_room_request_message(message, configuration.message_max_bytes as usize)
        })
        .transpose()?;
    if usernames.len() as u64 > u64::from(configuration.send_daily_limit) {
        return Err(ErrorResponse::TooManyRequests(
            "Daily room invitation limit exceeded.".to_string(),
        ));
    }
    let mut normalized_usernames = HashSet::new();
    let mut recipients = Vec::with_capacity(usernames.len());
    for username in usernames {
        let username = crate::user::normalize_username(&username)?;
        if !normalized_usernames.insert(username.clone()) {
            return Err(ErrorResponse::Validation(format!(
                "Duplicate username: {username}."
            )));
        }
        let receiver_id = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM users WHERE username = $1 AND is_enabled AND email_verified_at IS NOT NULL",
        ).bind(&username).fetch_optional(&mut **transaction).await?
            .ok_or_else(|| ErrorResponse::NotFound(format!("User not found: {username}.")))?;
        if receiver_id == sender_id {
            return Err(ErrorResponse::Validation(
                "You are already a member of this room.".to_string(),
            ));
        }
        recipients.push((receiver_id, username));
    }

    // Serialize quota checks across rooms and senders until all invitations are committed.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('room-invitation-quotas', 0))")
        .execute(&mut **transaction)
        .await?;
    let created_at = Utc::now();
    let expires_at = created_at + TimeDelta::hours(configuration.expiry_hours as i64);
    let sent_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM room_invitations WHERE sender_id = $1 AND created_at >= $2",
    )
    .bind(sender_id)
    .bind(created_at - TimeDelta::days(1))
    .fetch_one(&mut **transaction)
    .await?;
    if sent_count + recipients.len() as i64 > i64::from(configuration.send_daily_limit) {
        return Err(ErrorResponse::TooManyRequests(
            "Daily room invitation limit exceeded.".to_string(),
        ));
    }

    let vault = managed::room_vault(state, transaction, room_id).await?;
    let mut invitations = Vec::with_capacity(recipients.len());
    for (receiver_id, username) in recipients {
        let already_member: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM room_members WHERE room_id = $1 AND user_id = $2)",
        )
        .bind(room_id)
        .bind(receiver_id)
        .fetch_one(&mut **transaction)
        .await?;
        if already_member {
            return Err(ErrorResponse::Conflict(format!(
                "{username} is already a room member."
            )));
        }
        sqlx::query(
            "UPDATE room_invitations SET status = 'expired'
             WHERE room_id = $1 AND receiver_id = $2 AND status = 'pending' AND expires_at <= $3",
        )
        .bind(room_id)
        .bind(receiver_id)
        .bind(created_at)
        .execute(&mut **transaction)
        .await?;
        let pending_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM room_invitations WHERE receiver_id = $1 AND status = 'pending' AND expires_at > $2",
        ).bind(receiver_id).bind(created_at).fetch_one(&mut **transaction).await?;
        if pending_count >= i64::from(configuration.pending_max) {
            return Err(ErrorResponse::Conflict(
                "The recipient has too many pending invitations.".to_string(),
            ));
        }
        let invitation_id = Uuid::now_v7();
        let protected_message = match (vault, message.as_ref()) {
            (Some(vault), Some(message)) => Some(
                vault
                    .seal(invitation_context(room_id, invitation_id), message)
                    .await?,
            ),
            _ => None,
        };
        let original_message = protected_message
            .is_none()
            .then_some(message.as_deref())
            .flatten();
        let inserted = sqlx::query(
            "INSERT INTO room_invitations (id, room_id, sender_id, receiver_id, message, created_at, expires_at, managed_message)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (room_id, receiver_id) WHERE status = 'pending' DO NOTHING",
        ).bind(invitation_id).bind(room_id).bind(sender_id).bind(receiver_id).bind(original_message)
            .bind(created_at).bind(expires_at).bind(protected_message).execute(&mut **transaction).await?;
        if inserted.rows_affected() == 0 {
            return Err(ErrorResponse::Conflict(format!(
                "{username} already has a pending invitation."
            )));
        }
        invitations.push(json!({
            "id": invitation_id, "room_id": room_id, "receiver_username": username,
            "status": "pending", "expires_at": expires_at.to_rfc3339(),
        }));
    }
    Ok(invitations)
}

#[derive(Debug, Deserialize)]
pub(crate) struct ListInvitationsQuery {
    #[serde(default)]
    sent: bool,
    limit: Option<i64>,
    offset: Option<i64>,
}

pub(crate) async fn list_invitations(
    State(state): State<Arc<ServerState>>,
    Extension(authenticated_user): Extension<AuthenticatedUser>,
    Query(query): Query<ListInvitationsQuery>,
) -> Result<StandardResponse, ErrorResponse> {
    let limit = query.limit.unwrap_or(50);
    let offset = query.offset.unwrap_or(0);
    if !(1..=100).contains(&limit) || offset < 0 {
        return Err(ErrorResponse::Validation(
            "Invalid invitation page.".to_string(),
        ));
    }
    let rows = sqlx::query(
        "SELECT invitation.id, rooms.id AS room_id,
                CASE WHEN access.may_view_room THEN rooms.name END AS name,
                CASE WHEN access.may_view_room THEN rooms.managed_name END AS managed_name,
                CASE WHEN access.may_view_room THEN rooms.history_visibility END AS history_visibility,
                sender.username AS sender_username, receiver.username AS receiver_username,
                invitation.message, invitation.managed_message, invitation.created_at, invitation.expires_at,
                CASE WHEN invitation.status = 'pending' AND invitation.expires_at <= now()
                    THEN 'expired' ELSE invitation.status END AS status
         FROM room_invitations AS invitation
         JOIN rooms ON rooms.id = invitation.room_id
         JOIN users AS receiver ON receiver.id = invitation.receiver_id
         LEFT JOIN users AS sender ON sender.id = invitation.sender_id
         CROSS JOIN LATERAL (
             SELECT (invitation.receiver_id = $1 AND invitation.status = 'pending' AND invitation.expires_at > now())
                    OR EXISTS (SELECT 1 FROM room_members WHERE room_id = rooms.id AND user_id = $1)
                    AS may_view_room
         ) AS access
         WHERE (NOT $2 AND invitation.receiver_id = $1) OR ($2 AND invitation.sender_id = $1)
         ORDER BY invitation.created_at DESC, invitation.id DESC LIMIT $3 OFFSET $4",
    )
    .bind(authenticated_user.user_id)
    .bind(query.sent)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(&state.pool)
    .await?;
    let mut invitations = Vec::new();
    for row in rows.iter().take(limit as usize) {
        let room_id = row.get::<Uuid, _>("room_id");
        let invitation_id = row.get::<Uuid, _>("id");
        let room_name: Option<String> = managed::reveal(
            &state,
            managed::room_name_context(room_id),
            row.get("managed_name"),
            row.get("name"),
        )
        .await?;
        let message: Option<String> = managed::reveal(
            &state,
            invitation_context(room_id, invitation_id),
            row.get("managed_message"),
            row.get("message"),
        )
        .await?;
        invitations.push(json!({
                "id": invitation_id,
                "room_id": room_id,
                "room_name": room_name,
                "history_visibility": row.get::<Option<String>, _>("history_visibility"),
                "sender_username": row.get::<Option<String>, _>("sender_username"),
                "receiver_username": row.get::<String, _>("receiver_username"),
                "message": message,
                "status": row.get::<String, _>("status"),
                "created_at": row.get::<DateTime<Utc>, _>("created_at").to_rfc3339(),
                "expires_at": row.get::<DateTime<Utc>, _>("expires_at").to_rfc3339(),
        }));
    }
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Room invitations retrieved.".to_string(),
        json!({"invitations": invitations, "has_more": rows.len() > limit as usize}),
    ))
}

pub(crate) async fn handle_invitation(
    State(state): State<Arc<ServerState>>,
    Extension(authenticated_user): Extension<AuthenticatedUser>,
    Path((invitation_id, action)): Path<(Uuid, String)>,
) -> Result<StandardResponse, ErrorResponse> {
    let target_status = match action.as_str() {
        "accept" => "accepted",
        "decline" => "declined",
        "cancel" => "cancelled",
        _ => {
            return Err(ErrorResponse::NotFound(
                "Invitation action not found.".to_string(),
            ));
        }
    };
    let mut transaction = state.pool.begin().await?;
    lock_active_user(&mut transaction, authenticated_user.user_id).await?;
    authenticated_user
        .require_active_session(&mut *transaction)
        .await?;
    let room_id = sqlx::query_scalar("SELECT room_id FROM room_invitations WHERE id = $1")
        .bind(invitation_id)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or_else(|| ErrorResponse::NotFound("Room invitation not found.".to_string()))?;
    let end_to_end = lock_room(&mut transaction, room_id).await?;
    let invitation =
        sqlx::query("SELECT receiver_id, status, expires_at FROM room_invitations WHERE id = $1")
            .bind(invitation_id)
            .fetch_optional(&mut *transaction)
            .await?
            .ok_or_else(|| ErrorResponse::NotFound("Room invitation not found.".to_string()))?;
    let receiver_id: Uuid = invitation.get("receiver_id");
    if target_status == "cancelled" {
        require_room_administrator(&mut transaction, room_id, authenticated_user.user_id).await?;
    } else if receiver_id != authenticated_user.user_id {
        return Err(ErrorResponse::Forbidden(
            "Only the recipient may respond to this invitation.".to_string(),
        ));
    }
    let current_status: String = invitation.get("status");
    let now = Utc::now();
    let mut joined = false;
    if current_status != target_status {
        if current_status != "pending" || invitation.get::<DateTime<Utc>, _>("expires_at") <= now {
            return Err(ErrorResponse::Conflict(
                "This invitation has already been handled or has expired.".to_string(),
            ));
        }
        if target_status == "accepted" {
            if end_to_end {
                return Err(ErrorResponse::Conflict(
                    "End-to-end room membership is fixed.".to_string(),
                ));
            }
            let existing_member_count: i64 =
                sqlx::query_scalar("SELECT count(*) FROM room_members WHERE room_id = $1")
                    .bind(room_id)
                    .fetch_one(&mut *transaction)
                    .await?;
            let role = if existing_member_count == 1 {
                ROLE_ADMIN
            } else {
                ROLE_MEMBER
            };
            joined = sqlx::query(
                "INSERT INTO room_members (room_id, user_id, joined_at, role) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (room_id, user_id) DO NOTHING",
            ).bind(room_id).bind(receiver_id).bind(now).bind(role)
                .execute(&mut *transaction).await?.rows_affected() > 0;
        }
        sqlx::query("UPDATE room_invitations SET status = $2 WHERE id = $1")
            .bind(invitation_id)
            .bind(target_status)
            .execute(&mut *transaction)
            .await?;
    }
    transaction.commit().await?;
    if joined {
        state
            .connection_manager
            .room_membership_changed(receiver_id, room_id);
    }
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Room invitation updated.".to_string(),
        json!({"id": invitation_id, "room_id": room_id, "status": target_status}),
    ))
}

pub(super) fn invitation_context(room_id: Uuid, invitation_id: Uuid) -> ObjectContext {
    ObjectContext {
        scope: room_id,
        object: invitation_id,
        kind: "room_invitation",
    }
}
