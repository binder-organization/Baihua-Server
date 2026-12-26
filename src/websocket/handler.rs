use crate::ServerState;
use crate::authenticate::{AuthenticatedUser, authenticate_token, extract_token_from_header};
use crate::chat::is_room_member;
use crate::common::error::ErrorResponse;
use crate::user::find_user_by_id;
use crate::user::session::{WEBSOCKET_COOKIE, cookie};
use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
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
use tracing::warn;
use uuid::Uuid;

const OUTGOING_QUEUE_CAPACITY: usize = 128;
const SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

enum OutgoingMessage {
    Direct(String),
    Room(Uuid, serde_json::Value, watch::Receiver<bool>),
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

pub async fn ws_handler(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    State(state): State<Arc<ServerState>>,
) -> Result<impl IntoResponse, ErrorResponse> {
    let origin = headers.get("origin");
    let cookie_token = cookie(&headers, WEBSOCKET_COOKIE, "ACCESS_TOKEN_INVALID")?;
    if origin.is_some() || cookie_token.is_some() {
        let allowed = origin
            .and_then(|value| value.to_str().ok())
            .is_some_and(|origin| {
                !origin.is_empty()
                    && origin != "null"
                    && state
                        .configuration
                        .websocket
                        .allowed_origins
                        .iter()
                        .any(|allowed| allowed == origin)
            });
        if !allowed {
            return Err(ErrorResponse::Forbidden(
                "Origin is not allowed.".to_string(),
            ));
        }
    }
    if headers.get_all("authorization").iter().count() > 1 {
        return Err(ErrorResponse::Credential("ACCESS_TOKEN_INVALID"));
    }
    let (token, transport) = match (headers.get("authorization"), cookie_token) {
        (Some(header), None) => (
            extract_token_from_header(
                header
                    .to_str()
                    .map_err(|_| ErrorResponse::Credential("ACCESS_TOKEN_INVALID"))?,
            )?
            .to_string(),
            "native",
        ),
        (None, Some(cookie)) => (cookie, "browser"),
        _ => return Err(ErrorResponse::Credential("ACCESS_TOKEN_INVALID")),
    };
    let claims = authenticate_token(&state.pool, &token, Some(transport)).await?;
    let user = find_user_by_id(claims.user_id, &state.pool)
        .await?
        .ok_or(ErrorResponse::Credential("ACCESS_TOKEN_INVALID"))?;
    Ok(ws.on_upgrade(move |socket| handle_socket(socket, state, user, claims)))
}

fn error_event(error: &ErrorResponse) -> String {
    if error.status_code().is_server_error() {
        warn!(code = error.error_code(), %error, "WebSocket operation failed");
    }
    json!({
        "type": WS_ERROR,
        "data": { "code": error.error_code(), "message": error.client_message() }
    })
    .to_string()
}

// Main WebSocket lifecycle handler.
async fn handle_socket(
    socket: WebSocket,
    state: Arc<ServerState>,
    user: crate::user::User,
    mut claims: AuthenticatedUser,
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
    if claims.require_active_session(&state.pool).await.is_err() {
        return;
    }

    // Split the WebSocket into sender + receiver halves.
    let (mut ws_sender, mut ws_receiver) = socket.split();

    // Query all rooms the user belongs to.
    let user_room_ids = match get_user_room_ids(&state.pool, user.id).await {
        Ok(ids) => ids,
        Err(error) => {
            let error_message = error_event(&error);
            let _ = timeout(
                SOCKET_WRITE_TIMEOUT,
                ws_sender.send(Message::Text(error_message.into())),
            )
            .await;
            return;
        }
    };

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

    let watermarks = match sqlx::query_as::<_, (Uuid, i64)>("SELECT id, next_event_sequence - 1 FROM rooms WHERE id = ANY($1)").bind(&user_room_ids).fetch_all(&state.pool).await {
        Ok(rows) => rows.into_iter().map(|(room_id, through_sequence)| json!({"room_id": room_id, "through_sequence": through_sequence})).collect::<Vec<_>>(),
        Err(error) => {
            for (room_id, subscription_id) in subscribed_rooms {
                manager.cancel_stale_subscription(user.id, room_id, subscription_id);
            }
            let error_message = error_event(&error.into());
            let _ = timeout(
                SOCKET_WRITE_TIMEOUT,
                ws_sender.send(Message::Text(error_message.into())),
            ).await;
            return;
        }
    };
    // Publish presence only after the connection can report its initial history cursor.
    let just_came_online = manager.user_connected(user.id);
    // Send a "connected" confirmation.
    let connected_msg = json!({
        "type": "connected",
        "data": {
            "username": user.username,
            "rooms": user_room_ids,
            "room_watermarks": watermarks,
        }
    })
    .to_string();
    let _ = outgoing
        .sender
        .try_send(OutgoingMessage::Direct(connected_msg));

    if just_came_online {
        let online_message = json!({
            "type": WS_USER_ONLINE,
            "data": { "username": user.username }
        })
        .to_string();
        for &room_id in &user_room_ids {
            manager.broadcast(room_id, &online_message);
        }
    }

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
    let expiration = tokio::time::sleep(
        (claims.expires_at - Utc::now())
            .to_std()
            .unwrap_or_default(),
    );
    tokio::pin!(expiration);

    // Main event loop
    loop {
        tokio::select! {
            _ = outgoing.overflow.notified() => break,
            _ = &mut expiration => {
                let failure = claims.require_active_session(&state.pool).await.err().unwrap_or(ErrorResponse::Credential("ACCESS_TOKEN_EXPIRED"));
                close_for_authentication(&mut ws_sender, failure).await;
                break;
            }

            queued = message_receiver.recv() => {
                if let Err(failure) = claims.require_active_session(&state.pool).await { close_for_authentication(&mut ws_sender, failure).await; break; }
                let Some(queued) = queued else { break; };
                match queued {
                    OutgoingMessage::Direct(text) => {
                        if !matches!(timeout(SOCKET_WRITE_TIMEOUT, ws_sender.send(Message::Text(text.into()))).await, Ok(Ok(()))) {
                            break;
                        }
                    }
                    OutgoingMessage::Room(room_id, event, mut membership) => {
                        if *membership.borrow() {
                            continue;
                        }
                        let text = match event["type"].as_str() {
                            Some(WS_NEW_MESSAGE | "new_file" | "message_edited" | "message_deleted" | "room_stickers_changed" | "message_reactions_changed") => {
                                match crate::chat::message::visible_event(&state.pool, room_id, user.id, event).await {
                                    Ok(Some(text)) => text,
                                    Ok(None) => continue,
                                    Err(_) => break,
                                }
                            }
                            _ => event.to_string(),
                        };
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
                            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text)
                                && value.get("type").and_then(|value| value.as_str()) == Some("reauthenticate") {
                                if let Err(failure) = claims.require_active_session(&state.pool).await { close_for_authentication(&mut ws_sender, failure).await; break; }
                                let next = authenticate_token(&state.pool, value["data"]["access_token"].as_str().unwrap_or_default(), Some(&claims.credential_transport)).await;
                                match next {
                                    Ok(next) if next.session_id == claims.session_id && next.user_id == claims.user_id && next.device_id == claims.device_id && next.generation >= claims.generation => {
                                        claims = next;
                                        expiration.as_mut().reset(tokio::time::Instant::now() + (claims.expires_at - Utc::now()).to_std().unwrap_or_default());
                                        let acknowledgment = json!({"type":"reauthenticated","data":{"access_token_expires_at":claims.expires_at,"refresh_generation":claims.generation}}).to_string();
                                        if outgoing.sender.try_send(OutgoingMessage::Direct(acknowledgment)).is_err() { break; }
                                    }
                                    Ok(next) if next.session_id == claims.session_id => {
                                        let event = json!({"type":"error","data":{"code":"CONFLICT_ERROR","reason":"STALE_ACCESS_TOKEN","message":"Stale access token."}}).to_string();
                                        if outgoing.sender.try_send(OutgoingMessage::Direct(event)).is_err() { break; }
                                    }
                                    Ok(_) => { close_for_authentication(&mut ws_sender, ErrorResponse::Credential("ACCESS_TOKEN_INVALID")).await; break; }
                                    Err(failure) => { close_for_authentication(&mut ws_sender, failure).await; break; }
                                }
                                continue;
                            }
                            match handle_incoming(&state, &user, &claims, &text).await {
                                Ok(Some(response)) => {
                                    if outgoing.sender.try_send(OutgoingMessage::Direct(response)).is_err() { break; }
                                }
                                Ok(None) => {}
                                Err(error) => {
                                    if matches!(error, ErrorResponse::Authentication(_) | ErrorResponse::Credential(_)) {
                                        close_for_authentication(&mut ws_sender, error).await;
                                        break;
                                    }
                                    if outgoing.sender.try_send(OutgoingMessage::Direct(error_event(&error))).is_err() { break; }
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
                if let Err(failure) = claims.require_active_session(&state.pool).await { close_for_authentication(&mut ws_sender, failure).await; break; }
            }

            _ = shutdown_rx.recv() => {
                let _ = timeout(SOCKET_WRITE_TIMEOUT, ws_sender.send(Message::Close(None))).await;
                break;
            }
            revoked = user_revocation_rx.recv() => {
                if !matches!(revoked, Ok(revoked_user_id) if revoked_user_id != user.id)
                    && let Err(failure) = claims.require_active_session(&state.pool).await {
                    close_for_authentication(&mut ws_sender, failure).await;
                    break;
                }
            }
            revoked = session_revocations.recv() => {
                if !matches!(revoked, Ok(session_identifier) if session_identifier != claims.session_id)
                    && let Err(failure) = claims.require_active_session(&state.pool).await {
                    close_for_authentication(&mut ws_sender, failure).await;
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
                            let Ok(event) = serde_json::from_str::<serde_json::Value>(&text) else {
                                overflow.notify_one();
                                break;
                            };
                            if matches!(event["type"].as_str(), Some(WS_TYPING_INDICATOR | WS_USER_ONLINE)) && event["data"]["username"] == username {
                                continue;
                            }
                            if forwarding.try_send(OutgoingMessage::Room(room_id, event, cancel_rx.clone())).is_err() {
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

// Process a JSON message received from the client.
// Returns Ok(None) for messages that need no response,
// Ok(Some(response)) for ack messages to send back,
// or Err(error) for errors to send back.
async fn handle_incoming(
    state: &Arc<ServerState>,
    user: &crate::user::User,
    claims: &AuthenticatedUser,
    text: &str,
) -> Result<Option<String>, ErrorResponse> {
    claims.require_active_session(&state.pool).await?;

    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|error| ErrorResponse::Json(format!("Invalid WS message JSON: {error}")))?;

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
            claims.require_active_session(&mut *transaction).await?;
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
            let (room_sequence, created_at) = crate::chat::message::NewMessage::text(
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
                "room_sequence": room_sequence,
                "sender_username": user.username,
                "content": content,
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
            "Unknown WS message type: '{msg_type}'."
        ))),
    }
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

async fn close_for_authentication(
    sender: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    failure: ErrorResponse,
) {
    let reason = failure.reason().unwrap_or("AUTHENTICATION_UNAVAILABLE");
    let code = match reason {
        "ACCESS_TOKEN_EXPIRED" => 4401,
        "ACCESS_TOKEN_INVALID" => 4402,
        "SESSION_REVOKED" => 4403,
        "SESSION_EXPIRED" => 4404,
        "ACCOUNT_UNAVAILABLE" => 4405,
        _ => 1011,
    };
    let event = json!({"type":"error","data":{"code":failure.error_code(),"reason":reason,"message":if code == 1011 {"Authentication temporarily unavailable."} else {"Authentication failed."}}}).to_string();
    let _ = timeout(
        SOCKET_WRITE_TIMEOUT,
        sender.send(Message::Text(event.into())),
    )
    .await;
    let _ = timeout(
        SOCKET_WRITE_TIMEOUT,
        sender.send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        }))),
    )
    .await;
}
