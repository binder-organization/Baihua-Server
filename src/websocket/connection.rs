use std::collections::HashMap;
use std::sync::RwLock;
use tokio::sync::{broadcast, watch};
use tracing::{debug, trace};
use uuid::Uuid;

type RoomSubKey = (Uuid, Uuid);

// Manages all active WebSocket connections:
// - Per-room broadcast channels for real-time message delivery.
// - Per-user connection counters for online/offline presence.
// - Per-connection cancel signals so each connection can be independently
//   unsubscribed without affecting other connections for the same user+room.
pub struct ConnectionManager {
    rooms: RwLock<HashMap<Uuid, broadcast::Sender<String>>>,
    user_connections: RwLock<HashMap<Uuid, usize>>,
    // (user_id, room_id) -> { subscription_id -> watch::Sender }
    // Each connection gets its own watch channel; leave/kick cancels all.
    subs: RwLock<HashMap<RoomSubKey, HashMap<Uuid, watch::Sender<bool>>>>,

    shutdown: broadcast::Sender<()>,
    revoked_users: broadcast::Sender<Uuid>,
    revoked_sessions: broadcast::Sender<Uuid>,
    changed_memberships: broadcast::Sender<(Uuid, Uuid)>,
    encryption_devices: broadcast::Sender<Uuid>,
}

impl ConnectionManager {
    pub fn new() -> Self {
        let (shutdown, _) = broadcast::channel(1);
        let (revoked_users, _) = broadcast::channel(1024);
        let (revoked_sessions, _) = broadcast::channel(1024);
        let (changed_memberships, _) = broadcast::channel(1024);
        let (encryption_devices, _) = broadcast::channel(1024);
        Self {
            rooms: RwLock::new(HashMap::new()),
            user_connections: RwLock::new(HashMap::new()),
            subs: RwLock::new(HashMap::new()),
            shutdown,
            revoked_users,
            revoked_sessions,
            changed_memberships,
            encryption_devices,
        }
    }

    // Subscribe to a room's broadcast channel.
    // Creates the channel on first subscription.
    pub fn subscribe(&self, room_id: Uuid) -> broadcast::Receiver<String> {
        let mut rooms = self
            .rooms
            .write()
            .expect("ConnectionManager rooms lock poisoned");
        let tx = rooms.entry(room_id).or_insert_with(|| {
            let (tx, _) = broadcast::channel(1024);
            tx
        });
        tx.subscribe()
    }

    // Broadcast a message to all subscribers of a room.
    // Logs the number of receivers that got the message (trace level).
    pub fn broadcast(&self, room_id: Uuid, message: &str) {
        let rooms = self
            .rooms
            .read()
            .expect("ConnectionManager rooms lock poisoned");
        if let Some(tx) = rooms.get(&room_id) {
            match tx.send(message.to_string()) {
                Ok(0) => {
                    debug!("broadcast to 0 receiver(s) in room {room_id}");
                }
                Ok(n) => {
                    trace!("broadcast to {n} receiver(s) in room {room_id}");
                }
                // No active receivers is normal while clients disconnect or reconnect.
                Err(_) => {}
            }
        }
    }

    // Register a new subscription for a user in a room.
    // Returns (Receiver, subscription_id). Each call creates an independent
    // watch channel so disconnect cleanup only affects its own forward task.
    pub fn register_subscription(
        &self,
        user_id: Uuid,
        room_id: Uuid,
    ) -> (watch::Receiver<bool>, Uuid) {
        let subscription_id = Uuid::now_v7();
        let (tx, rx) = watch::channel(false);
        let mut subs = self
            .subs
            .write()
            .expect("ConnectionManager subs lock poisoned");
        subs.entry((user_id, room_id))
            .or_default()
            .insert(subscription_id, tx);
        (rx, subscription_id)
    }

    // Unconditionally cancel ALL subscriptions for a user in a room.
    // Used for explicit leave/kick where every connection must be unsubscribed.
    pub fn cancel_subscription(&self, user_id: Uuid, room_id: Uuid) {
        if let Some(senders) = self
            .subs
            .write()
            .expect("ConnectionManager subs lock poisoned")
            .remove(&(user_id, room_id))
        {
            for (_, sender) in senders {
                let _ = sender.send(true);
            }
        }
    }

    // Cancel a single subscription by its ID.
    // Used during disconnect cleanup so only this connection's forward task
    // exits; other connections for the same user+room are unaffected.
    // Also removes the inner entry; cleans up the outer map when empty.
    pub fn cancel_stale_subscription(&self, user_id: Uuid, room_id: Uuid, subscription_id: Uuid) {
        let mut subs = self
            .subs
            .write()
            .expect("ConnectionManager subs lock poisoned");
        if let Some(senders) = subs.get_mut(&(user_id, room_id)) {
            if let Some(sender) = senders.remove(&subscription_id) {
                let _ = sender.send(true);
            }
            if senders.is_empty() {
                subs.remove(&(user_id, room_id));
            }
        }
    }

    // Register a user connection. Returns `true` if this is the user's first connection
    // (i.e. the user just came online).
    pub fn user_connected(&self, user_id: Uuid) -> bool {
        let mut map = self
            .user_connections
            .write()
            .expect("ConnectionManager user_connections lock poisoned");
        let count = map.entry(user_id).or_insert(0);
        *count += 1;
        *count == 1
    }

    // Unregister a user connection. Returns `true` if the user is now fully offline
    // (no remaining connections).
    pub fn user_disconnected(&self, user_id: Uuid) -> bool {
        let mut map = self
            .user_connections
            .write()
            .expect("ConnectionManager user_connections lock poisoned");
        if let Some(count) = map.get_mut(&user_id) {
            *count -= 1;
            if *count == 0 {
                map.remove(&user_id);
                return true;
            }
        }
        false
    }

    // Check if a user has any active WebSocket connection.
    pub fn is_user_online(&self, user_id: Uuid) -> bool {
        self.user_connections
            .read()
            .expect("ConnectionManager user_connections lock poisoned")
            .contains_key(&user_id)
    }

    // Number of users with at least one active connection.
    pub fn online_user_count(&self) -> usize {
        self.user_connections
            .read()
            .expect("ConnectionManager user_connections lock poisoned")
            .len()
    }

    // Total number of active connections across every online user.
    pub fn total_connection_count(&self) -> usize {
        self.user_connections
            .read()
            .expect("ConnectionManager user_connections lock poisoned")
            .values()
            .sum()
    }

    // Number of subscriber connections per room, for rooms with at least one
    // subscriber. A user with several connections in one room counts once per
    // connection because each connection receives its own copy.
    pub fn room_subscription_counts(&self) -> Vec<(Uuid, usize)> {
        let subs = self
            .subs
            .read()
            .expect("ConnectionManager subs lock poisoned");
        let mut counts: HashMap<Uuid, usize> = HashMap::new();
        for ((_, room_id), senders) in subs.iter() {
            *counts.entry(*room_id).or_default() += senders.len();
        }
        counts.into_iter().collect()
    }

    pub(crate) fn notify_encryption_device(&self, device_id: Uuid) {
        let _ = self.encryption_devices.send(device_id);
    }

    pub(crate) fn encryption_device_notifications(&self) -> broadcast::Receiver<Uuid> {
        self.encryption_devices.subscribe()
    }

    // Signal every live connection to close so graceful shutdown does not
    // stall waiting for clients to disconnect on their own.
    pub fn initiate_shutdown(&self) {
        let _ = self.shutdown.send(());
    }

    // Subscribe to the global shutdown signal.
    pub fn shutdown_notification(&self) -> broadcast::Receiver<()> {
        self.shutdown.subscribe()
    }

    // Notify existing connections when account access is disabled.
    pub fn revoke_user_connections(&self, user_id: Uuid) {
        let _ = self.revoked_users.send(user_id);
    }

    pub(crate) fn revoke_session_connections(&self, session_identifier: Uuid) {
        let _ = self.revoked_sessions.send(session_identifier);
    }

    pub(crate) fn session_revocation_notification(&self) -> broadcast::Receiver<Uuid> {
        self.revoked_sessions.subscribe()
    }

    pub(crate) fn room_membership_changed(&self, user_id: Uuid, room_id: Uuid) {
        let _ = self.changed_memberships.send((user_id, room_id));
    }

    pub(crate) fn room_membership_notification(&self) -> broadcast::Receiver<(Uuid, Uuid)> {
        self.changed_memberships.subscribe()
    }

    pub fn user_revocation_notification(&self) -> broadcast::Receiver<Uuid> {
        self.revoked_users.subscribe()
    }
}

impl Default for ConnectionManager {
    fn default() -> Self {
        Self::new()
    }
}
