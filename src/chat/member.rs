use crate::ServerState;
use crate::chat::{
    ROLE_ADMIN, ROLE_MEMBER, is_room_member, lock_room, record_room_event,
    require_room_administrator,
};
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::common::extractor::JsonBody;
use crate::middleware::authenticate::AuthenticatedUser;
use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use sqlx::{Postgres, Row, Transaction};
use std::sync::Arc;
use tracing::warn;
use uuid::Uuid;

pub(crate) async fn room_members(
    pool: &sqlx::PgPool,
    room_id: Uuid,
    viewer: Uuid,
) -> Result<Vec<serde_json::Value>, ErrorResponse> {
    let rows = sqlx::query(
        "SELECT members.role, members.joined_at, users.username, profile.nickname,
                (users.id = $2 OR setting.visibility = 'authenticated') AS show_nickname
         FROM room_members AS members
         JOIN users ON users.id = members.user_id
         JOIN user_profiles AS profile ON profile.user_id = users.id
         JOIN user_profile_visibility AS setting ON setting.user_id = users.id AND setting.field = 'nickname'
         WHERE members.room_id = $1 ORDER BY members.joined_at ASC"
    ).bind(room_id).bind(viewer).fetch_all(pool).await?;
    Ok(rows
        .iter()
        .map(|row| {
            let mut member = crate::user::chat_identity(row);
            member["role"] = json!(row.get::<String, _>("role"));
            member["joined_at"] = json!(row.get::<DateTime<Utc>, _>("joined_at").to_rfc3339());
            member
        })
        .collect())
}

pub async fn list_members(
    State(state): State<Arc<ServerState>>,
    Extension(auth_user): Extension<AuthenticatedUser>,
    Path(room_id): Path<Uuid>,
) -> Result<StandardResponse, ErrorResponse> {
    // Verify the requester is a room member.
    if !is_room_member(&state.pool, room_id, auth_user.user_id).await? {
        return Err(ErrorResponse::Forbidden(
            "You are not a member of this room.".to_string(),
        ));
    }

    let members = room_members(&state.pool, room_id, auth_user.user_id).await?;

    Ok(StandardResponse::success(
        StatusCode::OK,
        "Members listed successfully.".to_string(),
        json!({
            "members": members,
            "count": members.len(),
        }),
    ))
}

#[derive(Debug, Deserialize)]
pub(crate) struct DepartureQuery {
    successor_username: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MemberRole {
    Admin,
    Member,
}

impl MemberRole {
    fn as_str(self) -> &'static str {
        match self {
            Self::Admin => ROLE_ADMIN,
            Self::Member => crate::chat::ROLE_MEMBER,
        }
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpdateMemberRoleRequest {
    role: MemberRole,
    #[serde(default)]
    successor_username: Option<String>,
}

pub(crate) async fn remove_member(
    State(state): State<Arc<ServerState>>,
    Extension(authenticated_user): Extension<AuthenticatedUser>,
    Path((room_id, username)): Path<(Uuid, String)>,
    Query(query): Query<DepartureQuery>,
) -> Result<StandardResponse, ErrorResponse> {
    let username = crate::user::normalize_username(&username)?;
    let mut transaction = state.pool.begin().await?;
    super::lock_active_user(&mut transaction, authenticated_user.user_id).await?;
    authenticated_user
        .require_active_session(&mut *transaction)
        .await?;
    if lock_room(&mut transaction, room_id).await? {
        return Err(ErrorResponse::Conflict(
            "End-to-end room membership is fixed.".to_string(),
        ));
    }
    let target = sqlx::query(
        "SELECT room_members.user_id, room_members.role FROM room_members
         JOIN users ON users.id = room_members.user_id
         WHERE room_members.room_id = $1 AND users.username = $2",
    )
    .bind(room_id)
    .bind(&username)
    .fetch_optional(&mut *transaction)
    .await?;
    let target_id = target.as_ref().map(|row| row.get::<Uuid, _>("user_id"));
    let departure = if target_id == Some(authenticated_user.user_id) {
        depart_room(
            &state,
            &mut transaction,
            room_id,
            authenticated_user.user_id,
            query.successor_username.as_deref(),
        )
        .await?
    } else {
        require_room_administrator(&mut transaction, room_id, authenticated_user.user_id).await?;
        let target =
            target.ok_or_else(|| ErrorResponse::NotFound("Room member not found.".to_string()))?;
        let target_id: Uuid = target.get("user_id");
        delete_membership(&mut transaction, room_id, target_id).await?;
        Departure {
            room_id,
            user_id: target_id,
            room_deleted: false,
            hashes: Vec::new(),
            event: None,
        }
    };
    transaction.commit().await?;
    let room_deleted = departure.room_deleted;
    departure.publish(&state).await;

    let data = if target_id == Some(authenticated_user.user_id) {
        json!({"room_id": room_id, "left_username": username, "room_deleted": room_deleted})
    } else {
        json!({"room_id": room_id, "removed_username": username})
    };
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Room membership removed.".to_string(),
        data,
    ))
}

pub(crate) async fn update_member_role(
    State(state): State<Arc<ServerState>>,
    Extension(authenticated_user): Extension<AuthenticatedUser>,
    Path((room_id, username)): Path<(Uuid, String)>,
    role_update: Option<JsonBody<UpdateMemberRoleRequest>>,
) -> Result<StandardResponse, ErrorResponse> {
    let username = crate::user::normalize_username(&username)?;
    let mut transaction = state.pool.begin().await?;
    let actor_username =
        super::lock_active_user(&mut transaction, authenticated_user.user_id).await?;
    authenticated_user
        .require_active_session(&mut *transaction)
        .await?;
    if lock_room(&mut transaction, room_id).await? {
        return Err(ErrorResponse::Conflict(
            "End-to-end room membership is fixed.".to_string(),
        ));
    }
    let JsonBody(role_update) = role_update.unwrap_or(JsonBody(UpdateMemberRoleRequest {
        role: MemberRole::Admin,
        successor_username: None,
    }));
    let acting_on_self = actor_username == username;
    if !acting_on_self || role_update.role == MemberRole::Admin {
        require_room_administrator(&mut transaction, room_id, authenticated_user.user_id).await?;
    }
    let member = sqlx::query(
        "SELECT room_members.user_id, room_members.role FROM room_members
         JOIN users ON users.id = room_members.user_id
         WHERE room_members.room_id = $1 AND users.username = $2",
    )
    .bind(room_id)
    .bind(&username)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| ErrorResponse::NotFound("Room member not found.".to_string()))?;
    let target_id: Uuid = member.get("user_id");
    let current_role: String = member.get("role");
    let requested_role = role_update.role.as_str();
    if current_role == requested_role {
        if role_update.successor_username.is_some() {
            return Err(ErrorResponse::Validation(
                "A successor is only accepted when removing the last administrator.".to_string(),
            ));
        }
        transaction.commit().await?;
        return Ok(role_response(room_id, &username, role_update.role, None));
    }

    let mut events = Vec::new();
    let mut successor_username = None;
    if role_update.role == MemberRole::Admin {
        if role_update.successor_username.is_some() {
            return Err(ErrorResponse::Validation(
                "A successor is only accepted when removing the last administrator.".to_string(),
            ));
        }
        events.push(
            promote_administrator(
                &state,
                &mut transaction,
                room_id,
                authenticated_user.user_id,
                target_id,
                &username,
            )
            .await?,
        );
    } else {
        let administrator_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM room_members WHERE room_id = $1 AND role = $2",
        )
        .bind(room_id)
        .bind(ROLE_ADMIN)
        .fetch_one(&mut *transaction)
        .await?;
        if administrator_count == 1 {
            let requested_successor = role_update.successor_username.as_deref().ok_or_else(|| {
                ErrorResponse::Conflict(
                    "The last room administrator can only be demoted by transferring the role to another member."
                        .to_string(),
                )
            })?;
            let requested_successor = crate::user::normalize_username(requested_successor)?;
            if requested_successor == username {
                return Err(ErrorResponse::Validation(
                    "The successor must be another room member.".to_string(),
                ));
            }
            let successor = sqlx::query(
                "SELECT room_members.user_id FROM room_members
                 JOIN users ON users.id = room_members.user_id
                 WHERE room_members.room_id = $1 AND users.username = $2
                   AND room_members.role = $3",
            )
            .bind(room_id)
            .bind(&requested_successor)
            .bind(ROLE_MEMBER)
            .fetch_optional(&mut *transaction)
            .await?
            .ok_or_else(|| {
                ErrorResponse::Validation(
                    "The successor must be another current room member.".to_string(),
                )
            })?;
            let successor_id: Uuid = successor.get("user_id");
            events.push(
                promote_administrator(
                    &state,
                    &mut transaction,
                    room_id,
                    authenticated_user.user_id,
                    successor_id,
                    &requested_successor,
                )
                .await?,
            );
            successor_username = Some(requested_successor);
        } else if role_update.successor_username.is_some() {
            return Err(ErrorResponse::Validation(
                "A successor is only accepted when removing the last administrator.".to_string(),
            ));
        }
        events.push(
            demote_administrator(
                &state,
                &mut transaction,
                room_id,
                authenticated_user.user_id,
                target_id,
                &username,
            )
            .await?,
        );
    }
    transaction.commit().await?;
    for event in &events {
        state.connection_manager.broadcast(room_id, event);
    }
    Ok(role_response(
        room_id,
        &username,
        role_update.role,
        successor_username.as_deref(),
    ))
}

fn role_response(
    room_id: Uuid,
    username: &str,
    role: MemberRole,
    successor_username: Option<&str>,
) -> StandardResponse {
    let message = match role {
        MemberRole::Admin => "Room administrator appointed.",
        MemberRole::Member => "Room administrator role removed.",
    };
    let mut data = json!({"room_id": room_id, "username": username, "role": role.as_str()});
    if let Some(successor_username) = successor_username {
        data["successor_username"] = json!(successor_username);
    }
    StandardResponse::success(StatusCode::OK, message.to_string(), data)
}

async fn demote_administrator(
    state: &ServerState,
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    actor_id: Uuid,
    target_id: Uuid,
    target_username: &str,
) -> Result<String, ErrorResponse> {
    sqlx::query("UPDATE room_members SET role = $3 WHERE room_id = $1 AND user_id = $2")
        .bind(room_id)
        .bind(target_id)
        .bind(ROLE_MEMBER)
        .execute(&mut **transaction)
        .await?;
    record_room_event(
        state,
        transaction,
        room_id,
        actor_id,
        "Room administrator role removed.",
        json!({"type": "room_administrator_removed", "username": target_username}),
    )
    .await
}

async fn promote_administrator(
    state: &ServerState,
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    actor_id: Uuid,
    successor_id: Uuid,
    successor_username: &str,
) -> Result<String, ErrorResponse> {
    sqlx::query("UPDATE room_members SET role = $3 WHERE room_id = $1 AND user_id = $2")
        .bind(room_id)
        .bind(successor_id)
        .bind(ROLE_ADMIN)
        .execute(&mut **transaction)
        .await?;
    record_room_event(
        state,
        transaction,
        room_id,
        actor_id,
        "Room administrator appointed.",
        json!({"type": "room_administrator_appointed", "username": successor_username}),
    )
    .await
}

pub(crate) struct Departure {
    room_id: Uuid,
    user_id: Uuid,
    room_deleted: bool,
    hashes: Vec<String>,
    event: Option<String>,
}

impl Departure {
    pub(crate) async fn publish(self, state: &ServerState) {
        state
            .connection_manager
            .cancel_subscription(self.user_id, self.room_id);
        state
            .connection_manager
            .room_membership_changed(self.user_id, self.room_id);
        if let Some(event) = self.event {
            state.connection_manager.broadcast(self.room_id, &event);
        }
        if let Err(error) = super::file::delete_unreferenced_files(state, self.hashes).await {
            warn!(
                "Failed to clean files after leaving room {}: {error}",
                self.room_id
            );
        }
    }
}

pub(crate) async fn depart_room(
    state: &ServerState,
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    user_id: Uuid,
    successor_username: Option<&str>,
) -> Result<Departure, ErrorResponse> {
    let members = sqlx::query(
        "SELECT room_members.user_id, room_members.role, users.username FROM room_members
         JOIN users ON users.id = room_members.user_id WHERE room_members.room_id = $1",
    )
    .bind(room_id)
    .fetch_all(&mut **transaction)
    .await?;
    let departing = members
        .iter()
        .find(|member| member.get::<Uuid, _>("user_id") == user_id)
        .ok_or_else(|| {
            ErrorResponse::Forbidden("You are not a member of this room.".to_string())
        })?;
    let mut departure = Departure {
        room_id,
        user_id,
        room_deleted: false,
        hashes: Vec::new(),
        event: None,
    };
    if members.len() == 1 {
        departure.room_deleted = true;
        departure.hashes = super::file::delete_locked_room(transaction, room_id).await?;
        return Ok(departure);
    }
    let end_to_end: bool =
        sqlx::query_scalar("SELECT encryption_mode = 'end_to_end' FROM rooms WHERE id = $1")
            .bind(room_id)
            .fetch_one(&mut **transaction)
            .await?;
    if end_to_end {
        sqlx::query("UPDATE rooms SET archived = true WHERE id = $1")
            .bind(room_id)
            .execute(&mut **transaction)
            .await?;
        delete_membership(transaction, room_id, user_id).await?;
        return Ok(departure);
    }
    if departing.get::<String, _>("role") == ROLE_ADMIN
        && members
            .iter()
            .filter(|member| member.get::<String, _>("role") == ROLE_ADMIN)
            .count()
            == 1
    {
        let candidates = members
            .iter()
            .filter(|member| member.get::<Uuid, _>("user_id") != user_id);
        let successor_username = successor_username
            .map(crate::user::normalize_username)
            .transpose()?;
        let successor = candidates
            .into_iter()
            .find(|member| successor_username.as_deref() == Some(member.get::<&str, _>("username")))
            .ok_or_else(|| {
                ErrorResponse::Conflict(format!(
                    "Select a current member as the successor for room {room_id}."
                ))
            })?;
        departure.event = Some(
            promote_administrator(
                state,
                transaction,
                room_id,
                user_id,
                successor.get("user_id"),
                successor.get("username"),
            )
            .await?,
        );
    }
    delete_membership(transaction, room_id, user_id).await?;
    Ok(departure)
}

async fn delete_membership(
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    user_id: Uuid,
) -> Result<(), ErrorResponse> {
    sqlx::query(
        "UPDATE room_invitations SET status = 'cancelled'
         WHERE room_id = $1 AND sender_id = $2 AND status = 'pending'",
    )
    .bind(room_id)
    .bind(user_id)
    .execute(&mut **transaction)
    .await?;
    sqlx::query("DELETE FROM room_members WHERE room_id = $1 AND user_id = $2")
        .bind(room_id)
        .bind(user_id)
        .execute(&mut **transaction)
        .await?;
    Ok(())
}
