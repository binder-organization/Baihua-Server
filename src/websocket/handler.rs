use crate::ServerState;
use crate::authenticate::jsonwebtoken::{Claims, extract_token_from_header, validate_token};
use crate::chat::is_room_member;
use crate::common::error::ErrorResponse;
use crate::user::find_user_by_id;
use crate::user::session::require_active_session;
use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{Notify, mpsc, watch};
use tokio::time::{Duration, interval, timeout};
use tracing::{error, warn};
use uuid::Uuid;

const OUTGOING_QUEUE_CAPACITY: usize = 128;
const SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

enum OutgoingMessage {
    Direct(String),
    Room(String, watch::Receiver<bool>),
}

struct OutgoingMessages {
    sender: mpsc::Sender<OutgoingMessage>,
    overflow: Arc<Notify>,
}

// Client -> Server
const WS_TYPING: &str = "typing";
const WS_PONG: &str = "pong";

// Server -> Client
const WS_USER_ONLINE: &str = "user_online";
const WS_USER_OFFLINE: &str = "user_offline";
const WS_TYPING_INDICATOR: &str = "typing";
const WS_NEW_MESSAGE: &str = "new_message";
const WS_MESSAGE_SENT: &str = "message_sent";
const WS_ERROR: &str = "error";

// Client -> Server
const WS_SEND_MESSAGE: &str = "send_message";

// Encrypted chat (Client -> Server)
const WS_ENCRYPT_REQUEST: &str = "encrypt_request";
const WS_ENCRYPT_ACCEPT: &str = "encrypt_accept";
const WS_ENCRYPT_READY: &str = "encrypt_ready";
const WS_ENCRYPT_MESSAGE: &str = "encrypt_message";
const WS_ENCRYPT_LEAVE: &str = "encrypt_leave";

fn extract_ws_token(headers: &HeaderMap) -> Result<String, ErrorResponse> {
    let auth_value = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| {
            ErrorResponse::Authentication("Missing Authorization header.".to_string())
        })?;
    let token = extract_token_from_header(auth_value)?;
    Ok(token.to_string())
}

// HTTP handler that upgrades to WebSocket after JWT validation.
pub async fn ws_handler(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    State(state): State<Arc<ServerState>>,
) -> Result<impl IntoResponse, ErrorResponse> {
    // Reject browser-originated upgrades whose Origin is not allowlisted.
    // Non-browser clients (CLI, native apps) send no Origin header and are
    // always allowed.
    if let Some(origin) = headers.get("origin").and_then(|value| value.to_str().ok()) {
        let allowed = &state.configuration.websocket.allowed_origins;
        if !allowed.is_empty()
            && !allowed
                .iter()
                .any(|allowed_origin| allowed_origin == origin)
        {
            return Err(ErrorResponse::Forbidden(
                "Origin is not allowed.".to_string(),
            ));
        }
    }

    let token = extract_ws_token(&headers)?;
    let claims = validate_token(&token, &state.jwt_secret)?;

    let user_id = Uuid::parse_str(&claims.sub).map_err(|_| {
        error!("JWT sub claim is not a valid UUID: {}", claims.sub);
        ErrorResponse::Authentication("Invalid token.".to_string())
    })?;

    let user = find_user_by_id(user_id, &state.pool)
        .await?
        .ok_or_else(|| ErrorResponse::Authentication("User not found or disabled.".to_string()))?;

    if !user.is_enabled || user.email_verified_at.is_none() {
        return Err(ErrorResponse::Authentication(
            "User account is disabled.".to_string(),
        ));
    }

    if claims.token_version != user.token_version {
        return Err(ErrorResponse::Authentication(
            "Session expired. Please reconnect.".to_string(),
        ));
    }

    require_active_session(
        &state.pool,
        user.id,
        claims.session_id,
        claims.token_version,
    )
    .await?;

    Ok(ws.on_upgrade(move |socket| handle_socket(socket, state, user, token, claims)))
}

// Main WebSocket lifecycle handler.
async fn handle_socket(
    socket: WebSocket,
    state: Arc<ServerState>,
    user: crate::user::User,
    token: String,
    claims: Claims,
) {
    let manager = &state.connection_manager;

    // Per-connection channels (created first so we can send error messages).
    let (message_sender, mut message_receiver) = mpsc::channel(OUTGOING_QUEUE_CAPACITY);
    let outgoing = OutgoingMessages {
        sender: message_sender,
        overflow: Arc::new(Notify::new()),
    };
    let mut membership_changes = manager.room_membership_notification();

    let mut shutdown_rx = manager.shutdown_notification();
    let mut user_revocation_rx = manager.user_revocation_notification();
    let mut session_revocations = manager.session_revocation_notification();

    // Close the gap between upgrade authentication and revocation subscription.
    if require_active_session(
        &state.pool,
        user.id,
        claims.session_id,
        claims.token_version,
    )
    .await
    .is_err()
    {
        return;
    }

    // Split the WebSocket into sender + receiver halves.
    let (mut ws_sender, mut ws_receiver) = socket.split();

    // Query all rooms the user belongs to.
    let user_room_ids = match get_user_room_ids(&state.pool, user.id).await {
        Ok(ids) => ids,
        Err(error) => {
            let err_msg = json!({
                "type": WS_ERROR,
                "data": { "message": error.to_string() }
            })
            .to_string();
            let _ = timeout(
                SOCKET_WRITE_TIMEOUT,
                ws_sender.send(Message::Text(err_msg.into())),
            )
            .await;
            return;
        }
    };

    // Presence: mark user online (only after rooms are loaded).
    let just_came_online = manager.user_connected(user.id);

    if just_came_online {
        let online_msg = json!({
            "type": WS_USER_ONLINE,
            "data": {
                "username": user.username,
            }
        })
        .to_string();
        for &room_id in &user_room_ids {
            manager.broadcast(room_id, &online_msg);
        }
    }

    // Track which rooms this connection is subscribed to (room_id -> subscription_id).
    let mut subscribed_rooms: HashMap<Uuid, Uuid> = HashMap::new();

    // Auto-subscribe: connect → immediately subscribe to all rooms.
    for &room_id in &user_room_ids {
        subscribe_to_room(
            user.id,
            &user.username,
            room_id,
            &state,
            &outgoing,
            &mut subscribed_rooms,
        );
    }

    // Send a "connected" confirmation.
    let connected_msg = json!({
        "type": "connected",
        "data": {
            "username": user.username,
            "rooms": user_room_ids,
        }
    })
    .to_string();
    let _ = outgoing
        .sender
        .try_send(OutgoingMessage::Direct(connected_msg));

    let ws_config = &state.configuration.websocket;

    // Heartbeat: send WebSocket protocol-level PING frames.
    // The client library auto-responds with PONG at the frame level.
    // If the send fails, the connection is dead and we break.
    let mut heartbeat = interval(Duration::from_secs(ws_config.heartbeat_interval_secs));
    heartbeat.tick().await; // skip the immediate first tick

    let mut msg_timestamps: VecDeque<Instant> = VecDeque::new();

    let mut re_validate = interval(Duration::from_secs(
        ws_config.token_revalidate_interval_secs,
    ));
    re_validate.tick().await; // skip the immediate first tick

    // The token deadline also applies when a connection receives messages without sending any.
    let remaining_seconds =
        u64::try_from(claims.exp.saturating_sub(Utc::now().timestamp())).unwrap_or_default();
    let expiration = tokio::time::sleep(Duration::from_secs(remaining_seconds));
    tokio::pin!(expiration);

    // Main event loop
    loop {
        tokio::select! {
            _ = outgoing.overflow.notified() => break,
            _ = &mut expiration => {
                let _ = timeout(SOCKET_WRITE_TIMEOUT, ws_sender.send(Message::Close(None))).await;
                break;
            }

            queued = message_receiver.recv() => {
                let Some(queued) = queued else { break; };
                match queued {
                    OutgoingMessage::Direct(text) => {
                        if !matches!(timeout(SOCKET_WRITE_TIMEOUT, ws_sender.send(Message::Text(text.into()))).await, Ok(Ok(()))) {
                            break;
                        }
                    }
                    OutgoingMessage::Room(text, mut membership) => {
                        if *membership.borrow() {
                            continue;
                        }
                        tokio::select! {
                            biased;
                            _ = membership.changed() => break,
                            result = timeout(SOCKET_WRITE_TIMEOUT, ws_sender.send(Message::Text(text.into()))) => {
                                if !matches!(result, Ok(Ok(()))) {
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            change = membership_changes.recv() => {
                let Ok((changed_user_id, room_id)) = change else { break; };
                if changed_user_id != user.id {
                    continue;
                }
                let joined = match is_room_member(&state.pool, room_id, user.id).await {
                    Ok(joined) => joined,
                    Err(_) => break,
                };
                if let Some(subscription_id) = subscribed_rooms.remove(&room_id) {
                    manager.cancel_stale_subscription(user.id, room_id, subscription_id);
                }
                if joined {
                    subscribe_to_room(user.id, &user.username, room_id, &state, &outgoing, &mut subscribed_rooms);
                }
                let notification = json!({
                    "type": "room_membership_changed",
                    "data": {"room_id": room_id, "joined": joined},
                }).to_string();
                if outgoing.sender.try_send(OutgoingMessage::Direct(notification)).is_err() {
                    break;
                }
            }

            // Incoming: messages from WebSocket client.
            msg = ws_receiver.next() => {
                match msg {
                    Some(Ok(Message::Text(text))) => {
                        let now = Instant::now();
                        let rate_window = Duration::from_secs(ws_config.message_rate_window_secs);
                        while msg_timestamps.front().is_some_and(|t| now - *t > rate_window) {
                            msg_timestamps.pop_front();
                        }
                        if msg_timestamps.len() >= ws_config.message_rate_limit as usize {
                            let err_msg = json!({
                                "type": WS_ERROR,
                                "data": { "message": "Rate limit exceeded. Please slow down." }
                            }).to_string();
                            if outgoing.sender.try_send(OutgoingMessage::Direct(err_msg)).is_err() { break; }
                        } else {
                            msg_timestamps.push_back(now);
                            match handle_incoming(&state, &user, &token, &text).await {
                                Ok(Some(response)) => {
                                    if outgoing.sender.try_send(OutgoingMessage::Direct(response)).is_err() { break; }
                                }
                                Ok(None) => {}
                                Err(error) => {
                                    let err_msg = json!({
                                        "type": WS_ERROR,
                                        "data": { "message": error.to_string() }
                                    }).to_string();
                                    if matches!(error, ErrorResponse::Authentication(_)) {
                                        let _ = timeout(SOCKET_WRITE_TIMEOUT, ws_sender.send(Message::Text(err_msg.into()))).await;
                                        let _ = timeout(SOCKET_WRITE_TIMEOUT, ws_sender.send(Message::Close(None))).await;
                                        break;
                                    }
                                    if outgoing.sender.try_send(OutgoingMessage::Direct(err_msg)).is_err() { break; }
                                }
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }

            _ = heartbeat.tick() => {
                if !matches!(timeout(SOCKET_WRITE_TIMEOUT, ws_sender.send(Message::Ping(vec![].into()))).await, Ok(Ok(()))) {
                    break;
                }
            }

            _ = re_validate.tick() => {
                let claims = match validate_token(&token, &state.jwt_secret) {
                    Ok(claims) => claims,
                    Err(_) => {
                        let err_msg = json!({
                            "type": WS_ERROR,
                            "data": { "message": "Token expired. Please reconnect." }
                        }).to_string();
                        let _ = timeout(SOCKET_WRITE_TIMEOUT, ws_sender.send(Message::Text(err_msg.into()))).await;
                        let _ = timeout(SOCKET_WRITE_TIMEOUT, ws_sender.send(Message::Close(None))).await;
                        break;
                    }
                };
                match require_active_session(&state.pool, user.id, claims.session_id, claims.token_version).await {
                    Ok(()) => {}
                    Err(ErrorResponse::Authentication(_)) => {
                        let err_msg = json!({
                            "type": WS_ERROR,
                            "data": { "message": "Session expired. Please reconnect." }
                        }).to_string();
                        let _ = timeout(SOCKET_WRITE_TIMEOUT, ws_sender.send(Message::Text(err_msg.into()))).await;
                        let _ = timeout(SOCKET_WRITE_TIMEOUT, ws_sender.send(Message::Close(None))).await;
                        break;
                    }
                    Err(error) => {
                        error!("Re-validation DB error for user {}: {}", user.id, error);
                        let err_msg = json!({
                            "type": WS_ERROR,
                            "data": { "message": "Internal server error. Will retry." }
                        }).to_string();
                        if outgoing.sender.try_send(OutgoingMessage::Direct(err_msg)).is_err() { break; }
                    }
                }
            }

            _ = shutdown_rx.recv() => {
                let _ = timeout(SOCKET_WRITE_TIMEOUT, ws_sender.send(Message::Close(None))).await;
                break;
            }
            revoked = user_revocation_rx.recv() => {
                if !matches!(revoked, Ok(revoked_user_id) if revoked_user_id != user.id)
                    && require_active_session(&state.pool, user.id, claims.session_id, claims.token_version).await.is_err() {
                    let _ = timeout(SOCKET_WRITE_TIMEOUT, ws_sender.send(Message::Close(None))).await;
                    break;
                }
            }
            revoked = session_revocations.recv() => {
                let close = match revoked {
                    Ok(session_identifier) => session_identifier == claims.session_id,
                    Err(_) => require_active_session(&state.pool, user.id, claims.session_id, claims.token_version).await.is_err(),
                };
                if close {
                    let _ = timeout(SOCKET_WRITE_TIMEOUT, ws_sender.send(Message::Close(None))).await;
                    break;
                }
            }
        }
    }

    // Cleanup: cancel all room subscriptions to clean up ConnectionManager.subs.
    // Use cancel_stale_subscription so only this connection's forward tasks exit.
    for (&room_id, &subscription_id) in &subscribed_rooms {
        manager.cancel_stale_subscription(user.id, room_id, subscription_id);
    }

    let fully_offline = manager.user_disconnected(user.id);
    if fully_offline {
        let offline_msg = json!({
            "type": WS_USER_OFFLINE,
            "data": {
                "username": user.username,
            }
        })
        .to_string();
        for room_id in get_user_room_ids(&state.pool, user.id)
            .await
            .unwrap_or_default()
        {
            manager.broadcast(room_id, &offline_msg);
        }
    }
}

// Subscribe a connection to a room's broadcast channel.
// Spawns a background task that forwards messages from the room's
// broadcast channel to the connection's internal message channel.
// The task exits when the cancel signal fires (user left/kicked) or the
// connection closes.
fn subscribe_to_room(
    user_id: Uuid,
    username: &str,
    room_id: Uuid,
    state: &Arc<ServerState>,
    outgoing: &OutgoingMessages,
    subscribed_rooms: &mut HashMap<Uuid, Uuid>,
) {
    if subscribed_rooms.contains_key(&room_id) {
        return;
    }

    let mut rx = state.connection_manager.subscribe(room_id);
    let (mut cancel_rx, subscription_id) = state
        .connection_manager
        .register_subscription(user_id, room_id);
    let forwarding = outgoing.sender.clone();
    let overflow = outgoing.overflow.clone();
    let username = username.to_string();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = cancel_rx.changed() => {
                    // User left this room; stop forwarding.
                    break;
                }
                msg = rx.recv() => {
                    match msg {
                        Ok(text) => {
                            if is_own_typing_indicator(&text, &username) {
                                continue;
                            }
                            if forwarding.try_send(OutgoingMessage::Room(text, cancel_rx.clone())).is_err() {
                                overflow.notify_one();
                                break;
                            }
                        }
                        Err(RecvError::Lagged(n)) => {
                            warn!(
                                "Room forwarding fell behind by {n} messages for user {user_id} in room {room_id}."
                            );
                            overflow.notify_one();
                            break;
                        }
                        Err(RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    subscribed_rooms.insert(room_id, subscription_id);
}

// Check whether a broadcast message is a typing indicator from the given user.
// Used in forward tasks to avoid echoing a user's own typing events back to them.
fn is_own_typing_indicator(message: &str, username: &str) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(message) else {
        return false;
    };
    value.get("type").and_then(serde_json::Value::as_str) == Some(WS_TYPING_INDICATOR)
        && value
            .get("data")
            .and_then(|data| data.get("username"))
            .and_then(serde_json::Value::as_str)
            == Some(username)
}

// Process a JSON message received from the client.
// Returns Ok(None) for messages that need no response,
// Ok(Some(response)) for ack messages to send back,
// or Err(error) for errors to send back.
async fn handle_incoming(
    state: &Arc<ServerState>,
    user: &crate::user::User,
    token: &str,
    text: &str,
) -> Result<Option<String>, ErrorResponse> {
    let claims = validate_socket_session(state, user, token).await?;

    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|error| ErrorResponse::Json(format!("Invalid WS message JSON: {}", error)))?;

    let msg_type = value.get("type").and_then(|v| v.as_str()).ok_or_else(|| {
        ErrorResponse::Validation("Missing 'type' field in WS message.".to_string())
    })?;

    match msg_type {
        WS_TYPING => {
            let room_id_str = value
                .get("room_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    ErrorResponse::Validation("Missing 'room_id' in typing.".to_string())
                })?;
            let room_id = Uuid::parse_str(room_id_str)
                .map_err(|_| ErrorResponse::Validation("Invalid room_id UUID.".to_string()))?;

            if !is_room_member(&state.pool, room_id, user.id).await? {
                return Err(ErrorResponse::Forbidden(
                    "You are not a member of this room.".to_string(),
                ));
            }

            let typing_msg = json!({
                "type": WS_TYPING_INDICATOR,
                "data": {
                    "room_id": room_id,
                    "username": user.username,
                    "typing": true,
                }
            })
            .to_string();
            state.connection_manager.broadcast(room_id, &typing_msg);

            Ok(None)
        }

        WS_PONG => Ok(None),

        WS_SEND_MESSAGE => {
            let data = value.get("data").ok_or_else(|| {
                ErrorResponse::Validation("Missing 'data' field in send_message.".to_string())
            })?;

            let room_id_str = data
                .get("room_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    ErrorResponse::Validation("Missing 'room_id' in send_message data.".to_string())
                })?;
            let room_id = Uuid::parse_str(room_id_str)
                .map_err(|_| ErrorResponse::Validation("Invalid room_id UUID.".to_string()))?;

            let content = data
                .get("content")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    ErrorResponse::Validation("Missing 'content' in send_message data.".to_string())
                })?;

            let content = crate::chat::validate_message_content(content.to_string(), 5000)?;
            let quote = crate::chat::message::read_message_quote(data)?;

            // Order message writes with room membership changes and account deletion.
            let mut transaction = state.pool.begin().await?;
            crate::chat::lock_active_user(&mut transaction, user.id).await?;
            require_active_session(
                &mut *transaction,
                user.id,
                claims.session_id,
                claims.token_version,
            )
            .await?;
            let room_is_encrypted = crate::chat::lock_room(&mut transaction, room_id).await?;
            if room_is_encrypted {
                return Err(ErrorResponse::Conflict(
                    "Plaintext messages cannot be sent to an encrypted room.".to_string(),
                ));
            }
            if !is_room_member(&mut *transaction, room_id, user.id).await? {
                return Err(ErrorResponse::Forbidden(
                    "You are not a member of this room.".to_string(),
                ));
            }
            crate::chat::message::validate_message_quote(
                state,
                &mut transaction,
                room_id,
                user.id,
                quote.as_ref(),
            )
            .await?;

            let message_id = Uuid::now_v7();
            let now = Utc::now();
            crate::chat::message::NewMessage::text(
                message_id,
                room_id,
                user.id,
                now,
                content.clone(),
                quote.as_ref(),
            )
            .insert(state, &mut transaction)
            .await?;
            transaction.commit().await?;

            let message = json!({
                "id": message_id,
                "room_id": room_id,
                "sender_username": user.username,
                "content": content,
                "created_at": now.to_rfc3339(),
                "quote": quote,
            });
            state.connection_manager.broadcast(
                room_id,
                &json!({"type": WS_NEW_MESSAGE, "data": message}).to_string(),
            );
            Ok(Some(
                json!({"type": WS_MESSAGE_SENT, "data": message}).to_string(),
            ))
        }

        WS_ENCRYPT_REQUEST | WS_ENCRYPT_ACCEPT | WS_ENCRYPT_READY | WS_ENCRYPT_MESSAGE
        | WS_ENCRYPT_LEAVE => Err(ErrorResponse::Conflict(
            "Use the device-scoped end-to-end encryption endpoints.".to_string(),
        )),

        _ => Err(ErrorResponse::Validation(format!(
            "Unknown WS message type: '{}'.",
            msg_type
        ))),
    }
}

// Check the live account state before any application message can change server state.
async fn validate_socket_session(
    state: &Arc<ServerState>,
    user: &crate::user::User,
    token: &str,
) -> Result<Claims, ErrorResponse> {
    let claims = validate_token(token, &state.jwt_secret)?;
    if claims.sub != user.id.to_string() {
        return Err(ErrorResponse::Authentication("Invalid token.".to_string()));
    }
    require_active_session(
        &state.pool,
        user.id,
        claims.session_id,
        claims.token_version,
    )
    .await?;
    Ok(claims)
}

// Query all room IDs the user is a member of.
async fn get_user_room_ids(pool: &sqlx::PgPool, user_id: Uuid) -> Result<Vec<Uuid>, ErrorResponse> {
    Ok(
        sqlx::query_scalar::<_, Uuid>("SELECT room_id FROM room_members WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(pool)
            .await?,
    )
}
