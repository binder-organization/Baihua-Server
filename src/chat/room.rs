use crate::ServerState;
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::common::extractor::JsonBody;
use crate::middleware::authenticate::AuthenticatedUser;
use crate::user::find_user_by_username;
use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use sqlx::{Postgres, Row, Transaction};
use std::collections::HashMap;
use std::sync::Arc;
use uuid::Uuid;

use crate::chat::{ROLE_ADMIN, ROLE_MEMBER};

#[derive(Debug, Deserialize)]
pub struct CreateRoomRequest {
    // Legacy clients use a username to look up a room created by an accepted request.
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub usernames: Option<Vec<String>>,
    pub(crate) history_visibility: Option<HistoryVisibility>,
    // Whether this room uses end-to-end encryption (private chat only).
    #[serde(default)]
    pub is_encrypted: bool,
}

pub async fn create_or_get_room(
    State(state): State<Arc<ServerState>>,
    Extension(auth_user): Extension<AuthenticatedUser>,
    JsonBody(request): JsonBody<CreateRoomRequest>,
) -> Result<StandardResponse, ErrorResponse> {
    if request.name.is_some() && request.username.is_none() && !request.is_encrypted {
        create_room(&state, &auth_user, request).await
    } else {
        if request.username.is_none()
            || request.usernames.is_some()
            || request.name.is_some()
            || request.history_visibility.is_some()
        {
            return Err(ErrorResponse::Validation(
                "A room name is required for room creation.".to_string(),
            ));
        }
        let target_username = request.username.as_deref().unwrap_or_default();
        let target = find_user_by_username(target_username, &state.pool)
            .await?
            .ok_or_else(|| ErrorResponse::NotFound("Target user not found.".to_string()))?;
        if target.id == auth_user.user_id {
            return Err(ErrorResponse::BadRequest(
                "Supply a room name to create a room for yourself.".to_string(),
            ));
        }
        let mut transaction = state.pool.begin().await?;
        let room_id = find_legacy_room(
            &mut transaction,
            auth_user.user_id,
            target.id,
            request.is_encrypted,
        )
        .await?
        .ok_or_else(|| {
            ErrorResponse::Forbidden(
                "A private room requires an accepted room request.".to_string(),
            )
        })?;
        let data =
            legacy_room_data(&mut transaction, room_id, auth_user.user_id, target.id).await?;
        transaction.commit().await?;
        Ok(StandardResponse::success(
            StatusCode::OK,
            "Room already exists.".to_string(),
            data,
        ))
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HistoryVisibility {
    All,
    SinceJoin,
}

impl HistoryVisibility {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::SinceJoin => "since_join",
        }
    }
}

fn validate_name(name: &str) -> Result<&str, ErrorResponse> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 120 || name.chars().any(char::is_control) {
        return Err(ErrorResponse::Validation(
            "Room name must contain 1 to 120 characters without control characters.".to_string(),
        ));
    }
    Ok(name)
}

async fn create_room(
    state: &ServerState,
    authenticated_user: &AuthenticatedUser,
    request: CreateRoomRequest,
) -> Result<StandardResponse, ErrorResponse> {
    let name = validate_name(request.name.as_deref().unwrap_or_default())?;
    let history_visibility = request
        .history_visibility
        .unwrap_or(HistoryVisibility::All)
        .as_str();
    let room_id = Uuid::now_v7();
    let created_at = Utc::now();
    let mut transaction = state.pool.begin().await?;
    let username =
        crate::chat::lock_active_user(&mut transaction, authenticated_user.user_id).await?;

    sqlx::query("INSERT INTO rooms (id, name, created_by, created_at, history_visibility) VALUES ($1, $2, $3, $4, $5)")
        .bind(room_id).bind(name).bind(authenticated_user.user_id).bind(created_at)
        .bind(history_visibility).execute(&mut *transaction).await?;
    sqlx::query(
        "INSERT INTO room_members (room_id, user_id, joined_at, role) VALUES ($1, $2, $3, $4)",
    )
    .bind(room_id)
    .bind(authenticated_user.user_id)
    .bind(created_at)
    .bind(ROLE_ADMIN)
    .execute(&mut *transaction)
    .await?;

    let invitations = super::invitation::create_invitations(
        state,
        &mut transaction,
        room_id,
        authenticated_user.user_id,
        request.usernames.unwrap_or_default(),
        None,
    )
    .await?;
    transaction.commit().await?;
    state
        .connection_manager
        .room_membership_changed(authenticated_user.user_id, room_id);

    Ok(StandardResponse::success(
        StatusCode::CREATED,
        "Room created successfully.".to_string(),
        json!({
            "id": room_id,
            "name": name,
            "created_by": username,
            "created_at": created_at.to_rfc3339(),
            "history_visibility": history_visibility,
            "is_encrypted": false,
            "members": [username],
            "invitations": invitations,
        }),
    ))
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpdateRoomRequest {
    name: Option<String>,
    history_visibility: Option<HistoryVisibility>,
}

pub(crate) async fn update_room(
    State(state): State<Arc<ServerState>>,
    Extension(authenticated_user): Extension<AuthenticatedUser>,
    Path(room_id): Path<Uuid>,
    JsonBody(request): JsonBody<UpdateRoomRequest>,
) -> Result<StandardResponse, ErrorResponse> {
    let name = request.name.as_deref().map(validate_name).transpose()?;
    let history_visibility = request.history_visibility.map(HistoryVisibility::as_str);
    if name.is_none() && history_visibility.is_none() {
        return Err(ErrorResponse::Validation(
            "Supply a room name or history visibility.".to_string(),
        ));
    }
    let mut transaction = state.pool.begin().await?;
    super::lock_active_user(&mut transaction, authenticated_user.user_id).await?;
    super::lock_room(&mut transaction, room_id).await?;
    super::require_room_administrator(&mut transaction, room_id, authenticated_user.user_id)
        .await?;
    let room = sqlx::query(
        "UPDATE rooms SET name = COALESCE($2, name), history_visibility = COALESCE($3, history_visibility) \
         WHERE id = $1 RETURNING name, history_visibility"
    ).bind(room_id).bind(name).bind(history_visibility).fetch_one(&mut *transaction).await?;
    let data = json!({
        "id": room_id,
        "name": room.get::<String, _>("name"),
        "history_visibility": room.get::<String, _>("history_visibility"),
    });
    let event = super::record_room_event(
        &mut transaction,
        room_id,
        authenticated_user.user_id,
        "Room settings changed.",
        json!({"type": "room_settings_changed", "settings": data}),
    )
    .await?;
    transaction.commit().await?;
    state.connection_manager.broadcast(room_id, &event);
    Ok(StandardResponse::success(
        StatusCode::OK,
        "Room updated.".to_string(),
        data,
    ))
}

pub(crate) async fn find_legacy_room(
    transaction: &mut Transaction<'_, Postgres>,
    first_member_id: Uuid,
    second_member_id: Uuid,
    encrypted: bool,
) -> Result<Option<Uuid>, ErrorResponse> {
    Ok(sqlx::query_scalar(
        "SELECT rooms.id FROM rooms
         JOIN room_members AS first_member ON first_member.room_id = rooms.id AND first_member.user_id = $1
         JOIN room_members AS second_member ON second_member.room_id = rooms.id AND second_member.user_id = $2
         WHERE rooms.legacy_direct AND rooms.is_encrypted = $3
           AND (SELECT count(*) FROM room_members WHERE room_id = rooms.id) = 2
         ORDER BY rooms.created_at, rooms.id LIMIT 1 FOR UPDATE OF rooms",
    ).bind(first_member_id).bind(second_member_id).bind(encrypted)
        .fetch_optional(&mut **transaction).await?)
}

pub(crate) async fn create_legacy_room(
    transaction: &mut Transaction<'_, Postgres>,
    creator_id: Uuid,
    other_member_id: Uuid,
    other_username: &str,
    encrypted: bool,
) -> Result<(Uuid, bool), ErrorResponse> {
    let mut members = [creator_id, other_member_id];
    members.sort_unstable();
    // Both directions of an old-style private request must reuse the same room.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1 || $2, 0))")
        .bind(members[0].to_string())
        .bind(members[1].to_string())
        .execute(&mut **transaction)
        .await?;
    if let Some(room_id) =
        find_legacy_room(transaction, creator_id, other_member_id, encrypted).await?
    {
        return Ok((room_id, false));
    }
    let room_id = Uuid::now_v7();
    let created_at = Utc::now();
    let name = format!("Chat with {other_username}");
    sqlx::query(
        "INSERT INTO rooms (id, name, created_by, created_at, legacy_direct, is_encrypted)
         VALUES ($1, $2, $3, $4, true, $5)",
    )
    .bind(room_id)
    .bind(name)
    .bind(creator_id)
    .bind(created_at)
    .bind(encrypted)
    .execute(&mut **transaction)
    .await?;
    sqlx::query(
        "INSERT INTO room_members (room_id, user_id, joined_at, role) VALUES ($1, $2, $4, $5), ($1, $3, $4, $6)",
    ).bind(room_id).bind(creator_id).bind(other_member_id).bind(created_at).bind(ROLE_ADMIN).bind(ROLE_MEMBER)
        .execute(&mut **transaction).await?;
    Ok((room_id, true))
}

pub(crate) async fn legacy_room_data(
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    first_member_id: Uuid,
    second_member_id: Uuid,
) -> Result<serde_json::Value, ErrorResponse> {
    let room = sqlx::query(
        "SELECT rooms.name, rooms.created_at, rooms.is_encrypted, rooms.history_visibility,
                creator.username AS creator_username, first_user.username AS first_username,
                second_user.username AS second_username
         FROM rooms
         LEFT JOIN users AS creator ON creator.id = rooms.created_by
         JOIN room_members AS first_member ON first_member.room_id = rooms.id AND first_member.user_id = $2
         JOIN room_members AS second_member ON second_member.room_id = rooms.id AND second_member.user_id = $3
         JOIN users AS first_user ON first_user.id = first_member.user_id
         JOIN users AS second_user ON second_user.id = second_member.user_id
         WHERE rooms.id = $1",
    ).bind(room_id).bind(first_member_id).bind(second_member_id)
        .fetch_optional(&mut **transaction).await?
        .ok_or_else(|| ErrorResponse::Conflict("The room no longer has both original members.".to_string()))?;
    Ok(json!({
        "id": room_id,
        "name": room.get::<String, _>("name"),
        "created_by": room.get::<Option<String>, _>("creator_username"),
        "created_at": room.get::<DateTime<Utc>, _>("created_at").to_rfc3339(),
        "history_visibility": room.get::<String, _>("history_visibility"),
        "is_group": false,
        "is_encrypted": room.get::<bool, _>("is_encrypted"),
        "members": [room.get::<String, _>("first_username"), room.get::<String, _>("second_username")],
    }))
}

pub async fn get_room_detail(
    State(state): State<Arc<ServerState>>,
    Extension(auth_user): Extension<AuthenticatedUser>,
    Path(room_id): Path<Uuid>,
) -> Result<StandardResponse, ErrorResponse> {
    crate::chat::find_room_by_id(&state.pool, room_id).await?;

    if !crate::chat::is_room_member(&state.pool, room_id, auth_user.user_id).await? {
        return Err(ErrorResponse::Forbidden(
            "You are not a member of this room.".to_string(),
        ));
    }

    let room_row = sqlx::query(
        "SELECT id, name, created_by, created_at, is_encrypted, history_visibility FROM rooms WHERE id = $1",
    )
    .bind(room_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(ErrorResponse::NotFound("Room not found.".to_string()))?;

    // Get members with user info.
    let member_rows = sqlx::query(
        "SELECT rm.user_id, rm.role, rm.joined_at, u.username, u.nickname \
         FROM room_members rm \
         INNER JOIN users u ON rm.user_id = u.id \
         WHERE rm.room_id = $1 \
         ORDER BY rm.joined_at ASC",
    )
    .bind(room_id)
    .fetch_all(&state.pool)
    .await?;

    let members: Vec<serde_json::Value> = member_rows
        .iter()
        .map(|row| {
            json!({
                "username": row.get::<String, _>("username"),
                "nickname": row.get::<Option<String>, _>("nickname"),
                "role": row.get::<String, _>("role"),
                "joined_at": row.get::<DateTime<Utc>, _>("joined_at").to_rfc3339(),
            })
        })
        .collect();

    let member_count = members.len() as i64;

    Ok(StandardResponse::success(
        StatusCode::OK,
        "Room detail retrieved successfully.".to_string(),
        json!({
            "id": room_row.get::<Uuid, _>("id"),
            "name": room_row.get::<String, _>("name"),
            "created_by": crate::user::optional_username_for_identifier(&state.pool, room_row.get("created_by")).await?,
            "created_at": room_row.get::<DateTime<Utc>, _>("created_at").to_rfc3339(),
            "history_visibility": room_row.get::<String, _>("history_visibility"),
            "is_encrypted": room_row.get::<bool, _>("is_encrypted"),
            "member_count": member_count,
            "members": members,
        }),
    ))
}

#[derive(Debug, Deserialize)]
pub struct ListRoomsQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

// Keep the expensive room details within the requested page.
pub async fn list_rooms(
    State(state): State<Arc<ServerState>>,
    Extension(auth_user): Extension<AuthenticatedUser>,
    Query(params): Query<ListRoomsQuery>,
) -> Result<StandardResponse, ErrorResponse> {
    let limit = params.limit.unwrap_or(50);
    let offset = params.offset.unwrap_or(0);
    if !(1..=100).contains(&limit) {
        return Err(ErrorResponse::Validation(
            "Room page limit must be between 1 and 100.".to_string(),
        ));
    }
    if offset < 0 {
        return Err(ErrorResponse::Validation(
            "Room page offset cannot be negative.".to_string(),
        ));
    }

    let mut room_rows = sqlx::query(
        "SELECT r.id, r.name, creator.username AS creator_username, r.created_at, r.history_visibility, r.is_encrypted, r.role, \
                mc.cnt AS member_count, \
                lm.msg_id AS last_msg_id, lm.content AS last_msg_content, \
                lm.created_at AS last_msg_created_at, lm.sender_username AS last_msg_sender_username \
         FROM ( \
             SELECT rooms.id, rooms.name, rooms.created_by, rooms.created_at, \
                    rooms.history_visibility, rooms.is_encrypted, room_members.role, room_members.joined_at \
             FROM rooms \
             INNER JOIN room_members ON rooms.id = room_members.room_id \
             WHERE room_members.user_id = $1 \
             ORDER BY rooms.created_at DESC, rooms.id DESC \
             LIMIT $2 OFFSET $3 \
         ) r \
         LEFT JOIN users creator ON creator.id = r.created_by \
         LEFT JOIN LATERAL ( \
             SELECT COUNT(*) AS cnt FROM room_members WHERE room_id = r.id \
         ) mc ON true \
         LEFT JOIN LATERAL ( \
             SELECT m.id AS msg_id, COALESCE(m.content, m.sticker_emoji, 'File: ' || f.original_name) AS content, m.created_at, u.username AS sender_username \
             FROM messages m \
             LEFT JOIN users u ON m.sender_id = u.id \
             LEFT JOIN file_attachments f ON f.message_id = m.id \
             WHERE m.room_id = r.id AND m.sticker_target_id IS NULL \
               AND (r.history_visibility = 'all' OR m.created_at >= r.joined_at) \
             ORDER BY m.created_at DESC, m.id DESC \
             LIMIT 1 \
         ) lm ON true \
         ORDER BY r.created_at DESC, r.id DESC",
    )
    .bind(auth_user.user_id)
    .bind(limit + 1)
    .bind(offset)
    .fetch_all(&state.pool)
    .await?;

    let has_more = room_rows.len() > limit as usize;
    room_rows.truncate(limit as usize);

    let room_ids: Vec<Uuid> = room_rows.iter().map(|r| r.get("id")).collect();

    let member_rows = if room_ids.is_empty() {
        vec![]
    } else {
        sqlx::query("SELECT room_id, users.username FROM room_members JOIN users ON users.id = room_members.user_id WHERE room_id = ANY($1)")
            .bind(&room_ids)
            .fetch_all(&state.pool)
            .await?
    };

    let mut members_map: HashMap<Uuid, Vec<String>> = HashMap::new();
    for row in &member_rows {
        let rid: Uuid = row.get("room_id");
        let username: String = row.get("username");
        members_map.entry(rid).or_default().push(username);
    }

    // Build response.
    let mut rooms = Vec::new();
    for row in &room_rows {
        let room_id: Uuid = row.get("id");
        let is_encrypted: bool = row.get("is_encrypted");

        let last_message = if is_encrypted {
            None
        } else {
            row.get::<Option<String>, _>("last_msg_content")
                .map(|content| {
                    json!({
                        "id": row.get::<Uuid, _>("last_msg_id"),
                        "content": content,
                        "sender_username": row.get::<Option<String>, _>("last_msg_sender_username"),
                        "created_at": row.get::<DateTime<Utc>, _>("last_msg_created_at").to_rfc3339(),
                    })
                })
        };

        let members = members_map.get(&room_id).cloned().unwrap_or_default();

        rooms.push(json!({
            "id": room_id,
            "name": row.get::<String, _>("name"),
            "created_by": row.get::<Option<String>, _>("creator_username"),
            "created_at": row.get::<DateTime<Utc>, _>("created_at").to_rfc3339(),
            "history_visibility": row.get::<String, _>("history_visibility"),
            "is_encrypted": is_encrypted,
            "member_count": row.get::<i64, _>("member_count"),
            "role": row.get::<String, _>("role"),
            "members": members,
            "last_message": last_message,
        }));
    }

    Ok(StandardResponse::success(
        StatusCode::OK,
        "Rooms listed successfully.".to_string(),
        json!({
            "rooms": rooms,
            "has_more": has_more,
            "limit": limit,
            "offset": offset,
        }),
    ))
}
