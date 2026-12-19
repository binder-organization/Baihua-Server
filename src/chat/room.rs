use super::{managed, message};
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
    #[serde(default)]
    pub is_encrypted: bool,
    pub(crate) encryption_mode: Option<EncryptionMode>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EncryptionMode {
    Ordinary,
    ServerManaged,
    EndToEnd,
}

impl EncryptionMode {
    pub(crate) fn from_request(
        mode: Option<Self>,
        legacy_encrypted: bool,
    ) -> Result<Self, ErrorResponse> {
        if legacy_encrypted && mode.is_some_and(|mode| mode != Self::EndToEnd) {
            return Err(ErrorResponse::Validation(
                "Room encryption fields conflict.".to_string(),
            ));
        }
        Ok(mode.unwrap_or(if legacy_encrypted {
            Self::EndToEnd
        } else {
            Self::Ordinary
        }))
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Ordinary => "ordinary",
            Self::ServerManaged => "server_managed",
            Self::EndToEnd => "end_to_end",
        }
    }
}

pub async fn create_or_get_room(
    State(state): State<Arc<ServerState>>,
    Extension(auth_user): Extension<AuthenticatedUser>,
    JsonBody(request): JsonBody<CreateRoomRequest>,
) -> Result<StandardResponse, ErrorResponse> {
    let mode = EncryptionMode::from_request(request.encryption_mode, request.is_encrypted)?;
    if mode == EncryptionMode::EndToEnd && request.username.is_none() {
        return Err(ErrorResponse::Conflict(
            "New end-to-end sessions use the independent anonymous relay.".to_string(),
        ));
    }
    if request.name.is_some() && request.username.is_none() {
        create_room(&state, &auth_user, request, mode).await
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
        let room_id = find_legacy_room(&mut transaction, auth_user.user_id, target.id, mode)
            .await?
            .ok_or_else(|| {
                ErrorResponse::Forbidden(
                    "A private room requires an accepted room request.".to_string(),
                )
            })?;
        let data = legacy_room_data(
            &state,
            &mut transaction,
            room_id,
            auth_user.user_id,
            target.id,
        )
        .await?;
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
    mode: EncryptionMode,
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
    authenticated_user
        .require_active_session(&mut *transaction)
        .await?;

    let (plain_name, protected_name, index_key) =
        protected_name(state, room_id, name, mode).await?;
    sqlx::query("INSERT INTO rooms (id, name, created_by, created_at, history_visibility,
                                   encryption_mode, managed_writes, managed_name, managed_reaction_key)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)")
        .bind(room_id).bind(plain_name).bind(authenticated_user.user_id).bind(created_at)
        .bind(history_visibility).bind(mode.as_str()).bind(protected_name.is_some())
        .bind(protected_name).bind(index_key).execute(&mut *transaction).await?;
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
            "is_encrypted": mode == EncryptionMode::EndToEnd,
            "encryption_mode": mode.as_str(),
            "encryption_upgrade_status": null,
            "encryption_transition_status": null,
            "encryption_transition_target": null,
            "encryption_write_mode": mode.as_str(),
            "archived": false,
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
    authenticated_user
        .require_active_session(&mut *transaction)
        .await?;
    let end_to_end = super::lock_room(&mut transaction, room_id).await?;
    super::require_room_administrator(&mut transaction, room_id, authenticated_user.user_id)
        .await?;
    if end_to_end && history_visibility.is_some() {
        return Err(ErrorResponse::Conflict(
            "End-to-end history is device scoped.".to_string(),
        ));
    }
    let vault = managed::room_vault(&state, &mut transaction, room_id).await?;
    let managed_name = match (vault, name) {
        (Some(vault), Some(name)) => Some(
            vault
                .seal(managed::room_name_context(room_id), &name)
                .await?,
        ),
        _ => None,
    };
    let room = sqlx::query(
        "UPDATE rooms SET name = CASE WHEN $4::BYTEA IS NOT NULL THEN NULL ELSE COALESCE($2, name) END,
                          managed_name = COALESCE($4, managed_name),
                          history_visibility = COALESCE($3, history_visibility)
         WHERE id = $1 RETURNING name, managed_name, history_visibility",
    ).bind(room_id).bind(if vault.is_some() { None } else { name }).bind(history_visibility).bind(managed_name)
        .fetch_one(&mut *transaction).await?;
    let data = json!({
        "id": room_id,
        "name": displayed_name(&state, room_id, &room).await?,
        "history_visibility": room.get::<String, _>("history_visibility"),
    });
    let event = if end_to_end {
        None
    } else {
        Some(
            super::record_room_event(
                &state,
                &mut transaction,
                room_id,
                authenticated_user.user_id,
                "Room settings changed.",
                json!({"type": "room_settings_changed", "settings": data}),
            )
            .await?,
        )
    };
    transaction.commit().await?;
    if let Some(event) = event {
        state.connection_manager.broadcast(room_id, &event);
    }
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
    mode: EncryptionMode,
) -> Result<Option<Uuid>, ErrorResponse> {
    Ok(sqlx::query_scalar(
        "SELECT rooms.id FROM rooms
         JOIN room_members AS first_member ON first_member.room_id = rooms.id AND first_member.user_id = $1
         JOIN room_members AS second_member ON second_member.room_id = rooms.id AND second_member.user_id = $2
         WHERE rooms.legacy_direct AND NOT rooms.archived
           AND (rooms.encryption_mode = 'end_to_end') = $3
           AND (SELECT count(*) FROM room_members WHERE room_id = rooms.id) = 2
         ORDER BY rooms.created_at, rooms.id LIMIT 1 FOR UPDATE OF rooms",
    ).bind(first_member_id).bind(second_member_id).bind(mode == EncryptionMode::EndToEnd)
        .fetch_optional(&mut **transaction).await?)
}

pub(crate) async fn create_legacy_room(
    state: &ServerState,
    transaction: &mut Transaction<'_, Postgres>,
    creator_id: Uuid,
    other_member_id: Uuid,
    other_username: &str,
    mode: EncryptionMode,
) -> Result<(Uuid, bool), ErrorResponse> {
    let mut members = [creator_id, other_member_id];
    members.sort_unstable();
    // Both directions of an old-style private request must reuse the same room.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1 || $2, 0))")
        .bind(members[0].to_string())
        .bind(members[1].to_string())
        .execute(&mut **transaction)
        .await?;
    if let Some(room_id) = find_legacy_room(transaction, creator_id, other_member_id, mode).await? {
        if mode == EncryptionMode::ServerManaged
            && managed::room_vault(state, transaction, room_id)
                .await?
                .is_none()
        {
            return Err(ErrorResponse::Conflict(
                "The existing private room requires an administrator to start an upgrade."
                    .to_string(),
            ));
        }
        return Ok((room_id, false));
    }
    if mode == EncryptionMode::EndToEnd {
        return Err(ErrorResponse::Conflict(
            "New end-to-end sessions use the independent anonymous relay.".to_string(),
        ));
    }
    let room_id = Uuid::now_v7();
    let created_at = Utc::now();
    let name = format!("Chat with {other_username}");
    let (plain_name, protected_name, index_key) =
        protected_name(state, room_id, &name, mode).await?;
    sqlx::query(
        "INSERT INTO rooms (id, name, created_by, created_at, legacy_direct, encryption_mode,
                            fixed_first_account, fixed_second_account, managed_writes, managed_name, managed_reaction_key)
         VALUES ($1, $2, $3, $4, true, $5, $6, $7, $8, $9, $10)",
    )
    .bind(room_id)
    .bind(plain_name)
    .bind(creator_id)
    .bind(created_at)
    .bind(mode.as_str())
    .bind((mode == EncryptionMode::EndToEnd).then_some(members[0]))
    .bind((mode == EncryptionMode::EndToEnd).then_some(members[1]))
    .bind(protected_name.is_some())
    .bind(protected_name)
    .bind(index_key)
    .execute(&mut **transaction)
    .await?;
    sqlx::query(
        "INSERT INTO room_members (room_id, user_id, joined_at, role) VALUES ($1, $2, $4, $5), ($1, $3, $4, $6)",
    ).bind(room_id).bind(creator_id).bind(other_member_id).bind(created_at).bind(ROLE_ADMIN).bind(ROLE_MEMBER)
        .execute(&mut **transaction).await?;
    Ok((room_id, true))
}

pub(crate) async fn legacy_room_data(
    state: &ServerState,
    transaction: &mut Transaction<'_, Postgres>,
    room_id: Uuid,
    first_member_id: Uuid,
    second_member_id: Uuid,
) -> Result<serde_json::Value, ErrorResponse> {
    let room = sqlx::query(
        "SELECT rooms.name, rooms.managed_name, rooms.managed_writes, upgrade.status AS upgrade_status, upgrade.direction AS transition_direction, rooms.created_at, rooms.encryption_mode, rooms.archived, rooms.history_visibility,
                creator.username AS creator_username, first_user.username AS first_username,
                second_user.username AS second_username
         FROM rooms
         LEFT JOIN users AS creator ON creator.id = rooms.created_by
         LEFT JOIN room_encryption_upgrades AS upgrade ON upgrade.room_id = rooms.id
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
        "name": displayed_name(state, room_id, &room).await?,
        "created_by": room.get::<Option<String>, _>("creator_username"),
        "created_at": room.get::<DateTime<Utc>, _>("created_at").to_rfc3339(),
        "history_visibility": room.get::<String, _>("history_visibility"),
        "is_group": false,
        "is_encrypted": room.get::<&str, _>("encryption_mode") == "end_to_end",
        "encryption_mode": room.get::<&str, _>("encryption_mode"),
        "encryption_upgrade_status": room.get::<Option<String>, _>("upgrade_status"),
            "encryption_transition_status": room.get::<Option<String>, _>("upgrade_status"),
            "encryption_transition_target": room.get::<Option<String>, _>("transition_direction").map(|direction| if direction == "upgrade" { "server_managed" } else { "ordinary" }),
            "encryption_write_mode": if room.get::<bool, _>("managed_writes") { "server_managed" } else if room.get::<&str, _>("encryption_mode") == "end_to_end" { "end_to_end" } else { "ordinary" },
        "archived": room.get::<bool, _>("archived"),
        "members": if first_member_id == second_member_id {
            vec![room.get::<String, _>("first_username")]
        } else {
            vec![room.get::<String, _>("first_username"), room.get::<String, _>("second_username")]
        },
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
        "SELECT rooms.id, name, managed_name, managed_writes, created_by, created_at, encryption_mode, archived, history_visibility,
                upgrade.status AS upgrade_status, upgrade.direction AS transition_direction
         FROM rooms JOIN room_members ON room_members.room_id = rooms.id AND room_members.user_id = $2
         LEFT JOIN room_encryption_upgrades AS upgrade ON upgrade.room_id = rooms.id WHERE rooms.id = $1",
    )
    .bind(room_id)
    .bind(auth_user.user_id)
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
            "name": displayed_name(&state, room_id, &room_row).await?,
            "created_by": crate::user::optional_username_for_identifier(&state.pool, room_row.get("created_by")).await?,
            "created_at": room_row.get::<DateTime<Utc>, _>("created_at").to_rfc3339(),
            "history_visibility": room_row.get::<String, _>("history_visibility"),
            "is_encrypted": room_row.get::<&str, _>("encryption_mode") == "end_to_end",
            "encryption_mode": room_row.get::<&str, _>("encryption_mode"),
            "encryption_upgrade_status": room_row.get::<Option<String>, _>("upgrade_status"),
            "encryption_transition_status": room_row.get::<Option<String>, _>("upgrade_status"),
            "encryption_transition_target": room_row.get::<Option<String>, _>("transition_direction").map(|direction| if direction == "upgrade" { "server_managed" } else { "ordinary" }),
            "encryption_write_mode": if room_row.get::<bool, _>("managed_writes") { "server_managed" } else if room_row.get::<&str, _>("encryption_mode") == "end_to_end" { "end_to_end" } else { "ordinary" },
            "archived": room_row.get::<bool, _>("archived"),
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
        "SELECT r.id, r.name, r.managed_name, r.managed_writes, upgrade.status AS upgrade_status, upgrade.direction AS transition_direction, creator.username AS creator_username, r.created_at, r.history_visibility, r.encryption_mode, r.archived, r.role, \
                mc.cnt AS member_count, \
                lm.msg_id AS last_msg_id, lm.content AS last_msg_content, lm.managed_payload, lm.managed_metadata, \
                lm.created_at AS last_msg_created_at, lm.sender_username AS last_msg_sender_username \
         FROM ( \
             SELECT rooms.id, rooms.name, rooms.managed_name, rooms.managed_writes, rooms.created_by, rooms.created_at, \
                    rooms.history_visibility, rooms.encryption_mode, rooms.archived, room_members.role, room_members.joined_at \
             FROM rooms \
             INNER JOIN room_members ON rooms.id = room_members.room_id \
             WHERE room_members.user_id = $1 \
             ORDER BY rooms.created_at DESC, rooms.id DESC \
             LIMIT $2 OFFSET $3 \
         ) r \
         LEFT JOIN users creator ON creator.id = r.created_by \
         LEFT JOIN room_encryption_upgrades AS upgrade ON upgrade.room_id = r.id \
         LEFT JOIN LATERAL ( \
             SELECT COUNT(*) AS cnt FROM room_members WHERE room_id = r.id \
         ) mc ON true \
         LEFT JOIN LATERAL ( \
             SELECT m.id AS msg_id, COALESCE(m.content, m.sticker_emoji, 'File: ' || f.original_name) AS content, m.created_at, m.managed_payload, f.managed_metadata, u.username AS sender_username \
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
        let encryption_mode: &str = row.get("encryption_mode");
        let is_encrypted = encryption_mode == "end_to_end";

        let last_message = if is_encrypted {
            None
        } else if let Some(message_id) = row.get::<Option<Uuid>, _>("last_msg_id") {
            let payload = managed::reveal::<message::ProtectedMessage>(
                &state,
                message::message_context(room_id, message_id),
                row.get("managed_payload"),
                None,
            )
            .await?;
            let metadata =
                super::file::attachment_metadata(&state, room_id, message_id, row).await?;
            let content = payload
                .and_then(|payload| payload.content.or(payload.sticker_emoji))
                .or_else(|| metadata.map(|metadata| format!("File: {}", metadata.original_name)))
                .or_else(|| row.get::<Option<String>, _>("last_msg_content"));
            content.map(|content| {
                json!({
                    "id": message_id,
                    "content": content,
                    "sender_username": row.get::<Option<String>, _>("last_msg_sender_username"),
                    "created_at": row.get::<DateTime<Utc>, _>("last_msg_created_at").to_rfc3339(),
                })
            })
        } else {
            None
        };

        let members = members_map.get(&room_id).cloned().unwrap_or_default();

        rooms.push(json!({
            "id": room_id,
            "name": displayed_name(&state, room_id, row).await?,
            "created_by": row.get::<Option<String>, _>("creator_username"),
            "created_at": row.get::<DateTime<Utc>, _>("created_at").to_rfc3339(),
            "history_visibility": row.get::<String, _>("history_visibility"),
            "is_encrypted": is_encrypted,
            "encryption_mode": encryption_mode,
            "encryption_upgrade_status": row.get::<Option<String>, _>("upgrade_status"),
            "encryption_transition_status": row.get::<Option<String>, _>("upgrade_status"),
            "encryption_transition_target": row.get::<Option<String>, _>("transition_direction").map(|direction| if direction == "upgrade" { "server_managed" } else { "ordinary" }),
            "encryption_write_mode": if row.get::<bool, _>("managed_writes") { "server_managed" } else if row.get::<&str, _>("encryption_mode") == "end_to_end" { "end_to_end" } else { "ordinary" },
            "archived": row.get::<bool, _>("archived"),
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

async fn displayed_name(
    state: &ServerState,
    room_id: Uuid,
    row: &sqlx::postgres::PgRow,
) -> Result<String, ErrorResponse> {
    managed::reveal(
        state,
        managed::room_name_context(room_id),
        row.get("managed_name"),
        row.get("name"),
    )
    .await?
    .ok_or_else(managed::integrity_failure)
}

async fn protected_name<'name>(
    state: &ServerState,
    room_id: Uuid,
    name: &'name str,
    mode: EncryptionMode,
) -> Result<
    (
        Option<&'name str>,
        Option<Vec<u8>>,
        Option<serde_json::Value>,
    ),
    ErrorResponse,
> {
    if mode == EncryptionMode::ServerManaged {
        let (name, key) = managed::provision_room(state, room_id, name).await?;
        Ok((None, Some(name), Some(key)))
    } else {
        Ok((Some(name), None, None))
    }
}
