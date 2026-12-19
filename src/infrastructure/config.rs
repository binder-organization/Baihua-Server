use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfiguration {
    pub web: WebConfiguration,
    #[serde(default)]
    pub greet: GreetConfiguration,
    pub logs: LogsConfiguration,
    pub database: DatabaseConfiguration,
    pub user: UserConfiguration,
    #[serde(default)]
    pub email_verification: EmailVerificationConfiguration,
    #[serde(default)]
    pub rate_limit: RateLimitConfiguration,
    #[serde(default)]
    pub websocket: WebSocketConfiguration,
    #[serde(default)]
    pub room_request: RoomRequestConfiguration,
    #[serde(default)]
    pub avatar: AvatarConfiguration,
    #[serde(default)]
    pub file: FileConfiguration,
}

// Web server configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebConfiguration {
    pub host: String,
    pub port: u16,
    #[serde(default = "default_require_encrypted_transport")]
    pub require_encrypted_transport: bool,
    #[serde(default = "default_max_body_size")]
    pub max_body_size: u32,
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GreetConfiguration {
    #[serde(default = "default_greet_message")]
    pub message: String,
}

impl Default for GreetConfiguration {
    fn default() -> Self {
        Self {
            message: default_greet_message(),
        }
    }
}

fn default_greet_message() -> String {
    "Hello Baihua.".to_string()
}

fn default_require_encrypted_transport() -> bool {
    true
}

// Log configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogsConfiguration {
    #[serde(default = "default_log_level")]
    pub level: String,
}

// Database connection pool configuration
// Connection credentials are provided via environment variables to avoid
// hardcoding credentials in config files. See .env.example for the
// required POSTGRES_* variables.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseConfiguration {
    #[serde(default = "default_database_transport_security")]
    pub transport_security: String,
    #[serde(default)]
    pub trusted_root_certificate_path: String,
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
    #[serde(default = "default_min_connections")]
    pub min_connections: u32,
    #[serde(default = "default_pool_idle_timeout_secs")]
    pub pool_idle_timeout_secs: u64,
    #[serde(default = "default_pool_max_lifetime_secs")]
    pub pool_max_lifetime_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserConfiguration {
    #[serde(default = "default_username_length")]
    pub minimum_username_length: u32,
    #[serde(default = "default_maximum_username_length")]
    pub maximum_username_length: u32,
    #[serde(default = "default_access_token_lifetime_seconds")]
    pub access_token_lifetime_seconds: u32,
    #[serde(default = "default_session_idle_lifetime_seconds")]
    pub session_idle_lifetime_seconds: u32,
    #[serde(default = "default_session_absolute_lifetime_seconds")]
    pub session_absolute_lifetime_seconds: u32,
    #[serde(default = "default_refresh_retry_window_seconds")]
    pub refresh_retry_window_seconds: u32,
    #[serde(default = "default_access_token_retention_seconds")]
    pub access_token_retention_seconds: u32,
    #[serde(default = "default_expired_session_retention_seconds")]
    pub expired_session_retention_seconds: u32,
    #[serde(default = "default_maximum_login_devices")]
    pub maximum_login_devices: u32,
    #[serde(default = "default_refresh_minimum_interval_seconds")]
    pub refresh_minimum_interval_seconds: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailVerificationConfiguration {
    #[serde(default = "default_email_send_limit")]
    pub sends_per_email_per_minute: u32,
    #[serde(default = "default_email_token_lifetime")]
    pub token_lifetime_minutes: u32,
    #[serde(default)]
    pub sender_address: String,
    #[serde(default = "default_sender_name")]
    pub sender_name: String,
    #[serde(default)]
    pub server_address: String,
    #[serde(default = "default_mail_server_port")]
    pub server_port: u16,
    #[serde(default = "default_mail_security")]
    pub security: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub verification_url: String,
    #[serde(default = "default_email_subject")]
    pub subject: String,
    #[serde(default)]
    pub template_path: String,
    #[serde(default)]
    pub trusted_root_certificate_path: String,
}

impl Default for EmailVerificationConfiguration {
    fn default() -> Self {
        Self {
            sends_per_email_per_minute: default_email_send_limit(),
            token_lifetime_minutes: default_email_token_lifetime(),
            sender_address: String::new(),
            sender_name: default_sender_name(),
            server_address: String::new(),
            server_port: default_mail_server_port(),
            security: default_mail_security(),
            username: String::new(),
            verification_url: String::new(),
            subject: default_email_subject(),
            template_path: String::new(),
            trusted_root_certificate_path: String::new(),
        }
    }
}

fn default_email_send_limit() -> u32 {
    2
}
fn default_sender_name() -> String {
    "Baihua".to_string()
}
fn default_email_subject() -> String {
    "Verify your Baihua email address".to_string()
}
fn default_email_token_lifetime() -> u32 {
    15
}
fn default_mail_server_port() -> u16 {
    587
}
fn default_mail_security() -> String {
    "starttls".to_string()
}

// Rate limiting configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfiguration {
    #[serde(default = "default_login_max_requests")]
    pub login_max_requests: u32,
    #[serde(default = "default_login_window_secs")]
    pub login_window_secs: u64,
    #[serde(default = "default_register_max_requests")]
    pub register_max_requests: u32,
    #[serde(default = "default_register_window_secs")]
    pub register_window_secs: u64,
}

impl Default for RateLimitConfiguration {
    fn default() -> Self {
        Self {
            login_max_requests: default_login_max_requests(),
            login_window_secs: default_login_window_secs(),
            register_max_requests: default_register_max_requests(),
            register_window_secs: default_register_window_secs(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ServerConfiguration;

    #[test]
    fn default_file_configuration_uses_five_gib_without_rate_limit() {
        let configuration = ServerConfiguration::default();

        assert_eq!(configuration.file.max_bytes, 5 * 1024 * 1024 * 1024);
        assert_eq!(
            configuration.file.per_user_quota_bytes,
            50 * 1024 * 1024 * 1024
        );
        assert_eq!(configuration.file.maximum_concurrent_uploads_per_user, 2);
        assert_eq!(configuration.file.maximum_concurrent_uploads, 8);
        assert_eq!(
            configuration.file.maximum_temporary_upload_bytes,
            10 * 1024 * 1024 * 1024
        );
        assert_eq!(
            configuration.file.maximum_stored_file_bytes,
            100 * 1024 * 1024 * 1024
        );
        assert_eq!(configuration.file.upload_idle_timeout_secs, 30);
        assert!(!configuration.file.transfer_rate_limit_enabled);
        assert_eq!(configuration.file.upload_mibps, 0);
        assert_eq!(configuration.file.download_mibps, 0);
        assert_eq!(configuration.file.maximum_concurrent_downloads, 128);
        assert_eq!(configuration.file.maximum_total_download_mibps, 512);
    }

    #[test]
    fn enabled_file_rate_limit_requires_upload_and_download_rates() {
        let mut configuration = ServerConfiguration::default();
        configuration.file.transfer_rate_limit_enabled = true;
        configuration.file.upload_mibps = 1;
        configuration.file.download_mibps = 0;

        assert!(configuration.validate().is_err());

        configuration.file.download_mibps = 1;
        assert!(configuration.validate().is_ok());
    }

    #[test]
    fn email_delivery_rejects_unbounded_or_disabled_limits() {
        let mut configuration = ServerConfiguration::default();
        configuration.email_verification.sends_per_email_per_minute = 0;
        assert!(configuration.validate().is_err());

        configuration.email_verification.sends_per_email_per_minute = 2;
        configuration.email_verification.token_lifetime_minutes = 31;
        assert!(configuration.validate().is_err());

        configuration.email_verification.token_lifetime_minutes = 15;
        assert!(configuration.validate().is_ok());
    }

    #[test]
    fn greeting_message_can_be_customized_but_cannot_be_empty_or_too_long() {
        let mut configuration = ServerConfiguration::default();
        assert_eq!(configuration.greet.message, "Hello Baihua.");

        configuration.greet.message = "Welcome to this server.".to_string();
        assert!(configuration.validate().is_ok());

        configuration.greet.message = " ".to_string();
        assert!(configuration.validate().is_err());

        configuration.greet.message = "x".repeat(501);
        assert!(configuration.validate().is_err());
    }
}

// WebSocket configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebSocketConfiguration {
    #[serde(default = "default_heartbeat_interval_secs")]
    pub heartbeat_interval_secs: u64,
    #[serde(default = "default_message_rate_limit")]
    pub message_rate_limit: u32,
    #[serde(default = "default_message_rate_window_secs")]
    pub message_rate_window_secs: u64,
    #[serde(default = "default_token_revalidate_interval_secs")]
    pub token_revalidate_interval_secs: u64,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
}

impl Default for WebSocketConfiguration {
    fn default() -> Self {
        Self {
            heartbeat_interval_secs: default_heartbeat_interval_secs(),
            message_rate_limit: default_message_rate_limit(),
            message_rate_window_secs: default_message_rate_window_secs(),
            token_revalidate_interval_secs: default_token_revalidate_interval_secs(),
            allowed_origins: Vec::new(),
        }
    }
}

// Room request configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomRequestConfiguration {
    #[serde(default = "default_room_request_message_max_bytes")]
    pub message_max_bytes: u32,
    #[serde(default = "default_room_request_expiry_hours")]
    pub expiry_hours: u64,
    #[serde(default = "default_room_request_pending_max")]
    pub pending_max: u32,
    #[serde(default = "default_room_request_send_daily_limit")]
    pub send_daily_limit: u32,
}

impl Default for RoomRequestConfiguration {
    fn default() -> Self {
        Self {
            message_max_bytes: default_room_request_message_max_bytes(),
            expiry_hours: default_room_request_expiry_hours(),
            pending_max: default_room_request_pending_max(),
            send_daily_limit: default_room_request_send_daily_limit(),
        }
    }
}

// Avatar configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AvatarConfiguration {
    #[serde(default = "default_avatar_max_bytes")]
    pub max_bytes: u32,
    #[serde(default = "default_avatar_maximum_source_pixels")]
    pub maximum_source_pixels: u64,
    #[serde(default = "default_avatar_maximum_dimension")]
    pub maximum_dimension: u32,
}

impl Default for AvatarConfiguration {
    fn default() -> Self {
        Self {
            max_bytes: default_avatar_max_bytes(),
            maximum_source_pixels: default_avatar_maximum_source_pixels(),
            maximum_dimension: default_avatar_maximum_dimension(),
        }
    }
}

// File message configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileConfiguration {
    #[serde(default = "default_file_max_bytes")]
    pub max_bytes: u64,
    #[serde(default = "default_file_per_user_quota_bytes")]
    pub per_user_quota_bytes: u64,
    #[serde(default = "default_maximum_concurrent_uploads_per_user")]
    pub maximum_concurrent_uploads_per_user: u32,
    #[serde(default = "default_maximum_concurrent_uploads")]
    pub maximum_concurrent_uploads: u32,
    #[serde(default = "default_maximum_temporary_upload_bytes")]
    pub maximum_temporary_upload_bytes: u64,
    #[serde(default = "default_maximum_stored_file_bytes")]
    pub maximum_stored_file_bytes: u64,
    #[serde(default = "default_upload_idle_timeout_secs")]
    pub upload_idle_timeout_secs: u64,
    #[serde(default = "default_upload_maximum_duration_secs")]
    pub upload_maximum_duration_secs: u64,
    #[serde(default)]
    pub transfer_rate_limit_enabled: bool,
    #[serde(default)]
    pub upload_mibps: u32,
    #[serde(default)]
    pub download_mibps: u32,
    #[serde(default = "default_maximum_concurrent_downloads")]
    pub maximum_concurrent_downloads: u32,
    #[serde(default = "default_maximum_total_download_mibps")]
    pub maximum_total_download_mibps: u32,
}

impl Default for FileConfiguration {
    fn default() -> Self {
        Self {
            max_bytes: default_file_max_bytes(),
            per_user_quota_bytes: default_file_per_user_quota_bytes(),
            maximum_concurrent_uploads_per_user: default_maximum_concurrent_uploads_per_user(),
            maximum_concurrent_uploads: default_maximum_concurrent_uploads(),
            maximum_temporary_upload_bytes: default_maximum_temporary_upload_bytes(),
            maximum_stored_file_bytes: default_maximum_stored_file_bytes(),
            upload_idle_timeout_secs: default_upload_idle_timeout_secs(),
            upload_maximum_duration_secs: default_upload_maximum_duration_secs(),
            transfer_rate_limit_enabled: false,
            upload_mibps: 0,
            download_mibps: 0,
            maximum_concurrent_downloads: default_maximum_concurrent_downloads(),
            maximum_total_download_mibps: default_maximum_total_download_mibps(),
        }
    }
}

// Default value functions
fn default_max_body_size() -> u32 {
    10 * 1024 * 1024 // 10 MB
}
fn default_request_timeout_secs() -> u64 {
    30
}
fn default_log_level() -> String {
    "info".to_string()
}
fn default_max_connections() -> u32 {
    20
}
fn default_min_connections() -> u32 {
    5
}
fn default_pool_idle_timeout_secs() -> u64 {
    600
}
fn default_pool_max_lifetime_secs() -> u64 {
    3600
}
fn default_username_length() -> u32 {
    3
}
fn default_maximum_username_length() -> u32 {
    40
}
fn default_access_token_lifetime_seconds() -> u32 {
    900
}
fn default_session_idle_lifetime_seconds() -> u32 {
    2592000
}
fn default_session_absolute_lifetime_seconds() -> u32 {
    7776000
}
fn default_refresh_retry_window_seconds() -> u32 {
    60
}
fn default_access_token_retention_seconds() -> u32 {
    86400
}
fn default_expired_session_retention_seconds() -> u32 {
    86400
}
fn default_maximum_login_devices() -> u32 {
    20
}
fn default_refresh_minimum_interval_seconds() -> u32 {
    10
}
fn default_database_transport_security() -> String {
    "verify-full".to_string()
}
fn default_login_max_requests() -> u32 {
    60
}
fn default_login_window_secs() -> u64 {
    60
}
fn default_register_max_requests() -> u32 {
    30
}
fn default_register_window_secs() -> u64 {
    60
}
fn default_heartbeat_interval_secs() -> u64 {
    30
}
fn default_message_rate_limit() -> u32 {
    30
}
fn default_message_rate_window_secs() -> u64 {
    10
}
fn default_token_revalidate_interval_secs() -> u64 {
    60
}
fn default_room_request_message_max_bytes() -> u32 {
    500
}
fn default_room_request_expiry_hours() -> u64 {
    120 // 5 days
}
fn default_room_request_pending_max() -> u32 {
    50 // per receiver inbox cap
}
fn default_room_request_send_daily_limit() -> u32 {
    20 // per sender, 24h window
}
fn default_avatar_max_bytes() -> u32 {
    2 * 1024 * 1024 // 2 MB
}
fn default_avatar_maximum_source_pixels() -> u64 {
    16_000_000
}
fn default_avatar_maximum_dimension() -> u32 {
    512
}
fn default_file_max_bytes() -> u64 {
    5 * 1024 * 1024 * 1024 // 5 GB
}
fn default_file_per_user_quota_bytes() -> u64 {
    50 * 1024 * 1024 * 1024 // 50 gibibytes
}
fn default_maximum_concurrent_uploads_per_user() -> u32 {
    2
}
fn default_maximum_concurrent_uploads() -> u32 {
    8
}
fn default_maximum_temporary_upload_bytes() -> u64 {
    10 * 1024 * 1024 * 1024
}
fn default_maximum_stored_file_bytes() -> u64 {
    100 * 1024 * 1024 * 1024
}
fn default_upload_idle_timeout_secs() -> u64 {
    30
}
fn default_upload_maximum_duration_secs() -> u64 {
    2 * 60 * 60
}
fn default_maximum_concurrent_downloads() -> u32 {
    128
}
fn default_maximum_total_download_mibps() -> u32 {
    512
}

impl Default for ServerConfiguration {
    fn default() -> Self {
        Self {
            web: WebConfiguration {
                host: "127.0.0.1".to_string(),
                port: 2424,
                require_encrypted_transport: default_require_encrypted_transport(),
                max_body_size: default_max_body_size(),
                request_timeout_secs: default_request_timeout_secs(),
            },
            greet: GreetConfiguration::default(),
            logs: LogsConfiguration {
                level: default_log_level(),
            },
            database: DatabaseConfiguration {
                transport_security: default_database_transport_security(),
                trusted_root_certificate_path: String::new(),
                max_connections: default_max_connections(),
                min_connections: default_min_connections(),
                pool_idle_timeout_secs: default_pool_idle_timeout_secs(),
                pool_max_lifetime_secs: default_pool_max_lifetime_secs(),
            },
            user: UserConfiguration {
                minimum_username_length: default_username_length(),
                maximum_username_length: default_maximum_username_length(),
                access_token_lifetime_seconds: default_access_token_lifetime_seconds(),
                session_idle_lifetime_seconds: default_session_idle_lifetime_seconds(),
                session_absolute_lifetime_seconds: default_session_absolute_lifetime_seconds(),
                refresh_retry_window_seconds: default_refresh_retry_window_seconds(),
                access_token_retention_seconds: default_access_token_retention_seconds(),
                expired_session_retention_seconds: default_expired_session_retention_seconds(),
                maximum_login_devices: default_maximum_login_devices(),
                refresh_minimum_interval_seconds: default_refresh_minimum_interval_seconds(),
            },
            email_verification: EmailVerificationConfiguration::default(),
            rate_limit: RateLimitConfiguration::default(),
            websocket: WebSocketConfiguration::default(),
            room_request: RoomRequestConfiguration::default(),
            avatar: AvatarConfiguration::default(),
            file: FileConfiguration::default(),
        }
    }
}

impl ServerConfiguration {
    // Returns the default configuration as a TOML string with detailed
    // comments describing each field and its possible values.
    pub fn default_config_content() -> String {
        r#"# ---- Web Server ----

[web]
# The IP address or hostname to bind the server to.
# When omitted or left empty, the server binds to the loopback address,
# equivalent to "127.0.0.1". Set to "0.0.0.0" to accept connections from
# all network interfaces. Can also be overridden by the BIND_HOST
# environment variable.
host = "127.0.0.1"

# The TCP port the server listens on for incoming HTTP and WebSocket
# connections. Must be between 1 and 65535.
port = 2424

require_encrypted_transport = true

# The maximum size of a request body in bytes.
# When omitted, defaults to 10485760 (10 MB).
#
# Requests exceeding this size are rejected with a 400 Bad Request.
# Set a lower value in production to reduce exposure to large payloads.
max_body_size = 10485760

# The maximum time (in seconds) an HTTP request may take before it is
# aborted with a 408 Request Timeout. When omitted, defaults to 30.
# Applies to /api/v1 requests only; WebSocket connections are exempt.
request_timeout_secs = 30

# ---- Greeting ----

[greet]
# Public message returned by GET /greet. The response always includes the
# fixed server_identity field so clients can recognize Baihua servers.
# Must contain visible text and be no longer than 500 characters.
message = "Hello Baihua."

# ---- Logging ----

[logs]
# The minimum log level to output. Messages at this level or higher are
# recorded. When this field is absent from the configuration file, the
# default value "info" is used.
#
# Available options (in ascending order of severity):
#   - "trace"   — most verbose, includes all diagnostic details
#   - "debug"   — detailed information for debugging
#   - "info"    — general operational messages (default)
#   - "warn"    — potentially harmful situations
#   - "error"   — error events that might still allow the application
#                 to continue running
level = "info"

# ---- Database Connection Pool ----
# Note: Connection credentials (user, password, host, port, database
# name) are configured through environment variables, not in this file.
# Refer to .env.example for the required POSTGRES_* variables.

[database]
# Remote connections must authenticate the DB server. Explicitly choose
# disable only for a protected local network; automatic fallback is forbidden.
transport_security = "verify-full"
# Leave empty to use the system trust store.
trusted_root_certificate_path = ""

# The maximum number of concurrent connections the connection pool can
# hold. When omitted, defaults to 20.
#
# A higher value allows more concurrent database operations but consumes
# more database server resources. Tune this based on your database
# server's capacity and expected workload.
max_connections = 20

# The minimum number of idle connections the pool maintains ready for
# immediate use. When omitted, defaults to 5.
#
# A higher value reduces latency for sudden traffic spikes but keeps
# more connections open when idle.
min_connections = 5

# The maximum idle duration (in seconds) for a pooled connection.
# Connections idle longer than this are closed. When omitted, defaults
# to 600 (10 minutes).
pool_idle_timeout_secs = 600

# The maximum lifetime (in seconds) for a pooled connection regardless
# of activity. Connections older than this are replaced. When omitted,
# defaults to 3600 (1 hour).
pool_max_lifetime_secs = 3600

# ---- User & Authentication ----

[user]
# The minimum length (in characters) required for usernames during
# registration. When omitted, defaults to 3.
#
# Must be at least 1 and must not exceed maximum_username_length.
minimum_username_length = 3

# The maximum length (in characters) allowed for usernames.
# When omitted, defaults to 40.
#
# Must be at least 1 and must not be less than minimum_username_length.
maximum_username_length = 40

# Session lifetimes and retention periods in seconds.
access_token_lifetime_seconds = 900
session_idle_lifetime_seconds = 2592000
session_absolute_lifetime_seconds = 7776000
refresh_retry_window_seconds = 60
access_token_retention_seconds = 86400
expired_session_retention_seconds = 86400
maximum_login_devices = 20
refresh_minimum_interval_seconds = 10

# Passwords use Argon2id with bounded memory and computation.
# New passwords require at least 15 characters and at most 1024 bytes.
# Legacy bcrypt hashes are upgraded after successful login.

# ---- Email Verification ----

[email_verification]
# Each address may receive this many messages in a rolling minute.
sends_per_email_per_minute = 2
# Verification links expire after 15 minutes. Maximum allowed is 30.
token_lifetime_minutes = 15
# Set these values before accepting registrations.
sender_address = ""
sender_name = "Baihua"
server_address = ""
server_port = 587
# "starttls" for port 587 or "implicit" for port 465.
security = "starttls"
username = ""
# The password is read from BAIHUA_MAIL_PASSWORD, never from this file.
verification_url = ""
subject = "Verify your Baihua email address"
# Optional UTF-8 text file. Supports {{username}}, {{verification_url}}, {{expires_minutes}}.
template_path = ""
# Optional trusted certificate for a private mail server. Public mail servers
# normally need no custom certificate. Certificate verification stays enabled.
trusted_root_certificate_path = ""

# ---- Rate Limiting ----

[rate_limit]
# Maximum number of login requests allowed from a single IP within the
# window. When omitted, defaults to 60.
login_max_requests = 60

# Duration of the rate limit window in seconds for login requests.
# When omitted, defaults to 60.
login_window_secs = 60

# Maximum number of registration requests allowed from a single IP
# within the window. When omitted, defaults to 30.
register_max_requests = 30

# Duration of the rate limit window in seconds for registration
# requests. When omitted, defaults to 60.
register_window_secs = 60

# ---- WebSocket ----

[websocket]
# Interval (in seconds) between WebSocket protocol-level PING frames
# sent to the client. When omitted, defaults to 30.
#
# If the connection is behind a proxy or load balancer with a shorter
# idle timeout, set this to a value lower than that timeout.
heartbeat_interval_secs = 30

# Maximum number of WebSocket text messages a client can send within
# the rate limit window. When omitted, defaults to 30.
message_rate_limit = 30

# Duration of the rate limit window in seconds for WebSocket messages.
# When omitted, defaults to 10.
message_rate_window_secs = 10

# Interval in seconds between access token checks for an active
# WebSocket connection. When omitted, defaults to 60.
token_revalidate_interval_secs = 60

# Time allowed for an encrypted chat partner to reconnect after disconnecting.
# When omitted, defaults to 30 seconds. Must be greater than 0.

# List of browser origins allowed to open a WebSocket connection. When a
# browser sends an Origin header that is not in this list, the upgrade is
# rejected with a 403. Non-browser clients (which send no Origin header)
# can authenticate using an authorization header. An empty list disallows
# browser origins. Configure exact origins to enable browser authentication.
allowed_origins = []

# ---- Room Requests ----

[room_request]
# Maximum length (in bytes) of the request message a user can send when
# requesting a private room. When omitted, defaults to 500.
message_max_bytes = 500

# How long (in hours) a pending room request stays valid before it is
# automatically marked as expired (5 days by default).
expiry_hours = 120

# Maximum number of pending room requests a single user can have in their
# inbox at once. When omitted, defaults to 50.
pending_max = 50

# Maximum number of room requests a single user can send per day (24h
# sliding window). When omitted, defaults to 20.
send_daily_limit = 20

# ---- Avatar ----

[avatar]
# The maximum size of an uploaded avatar image in bytes.
# When omitted, defaults to 2097152 (2 MB).
#
# Uploads exceeding this size are rejected with a 413 Payload Too Large.
max_bytes = 2097152

# Reject source images above this pixel count before decoding.
# This limits decompression bombs even when the uploaded file is small.
maximum_source_pixels = 16000000

# Resize the processed avatar to fit within this width and height.
maximum_dimension = 512

# ---- Files ----

[file]
# The maximum size of a file message in bytes.
# When omitted, defaults to 5368709120 (5 GB).
max_bytes = 5368709120

# The maximum total logical size of file messages sent by one user.
# Identical files sent more than once count once for each file message.
# When omitted, defaults to 53687091200 (50 GB).
per_user_quota_bytes = 53687091200

# The maximum number of uploads one user may have in progress.
# When omitted, defaults to 2.
maximum_concurrent_uploads_per_user = 2

# The maximum number of file uploads in progress across all users.
# When omitted, defaults to 8.
maximum_concurrent_uploads = 8

# Maximum combined size of temporary upload files in bytes.
# When omitted, defaults to 10737418240 (10 gibibytes).
maximum_temporary_upload_bytes = 10737418240

# Maximum combined size of stored file bytes in bytes.
# Identical file content is counted once.
# When omitted, defaults to 107374182400 (100 gibibytes).
maximum_stored_file_bytes = 107374182400

# The maximum time to wait for the next multipart upload chunk in seconds.
# Each received chunk starts a new wait; total upload duration is unrestricted.
# When omitted, defaults to 30.
upload_idle_timeout_secs = 30

# The maximum duration of a file upload in seconds, even when data keeps arriving.
# When omitted, defaults to 7200 (2 hours).
upload_maximum_duration_secs = 7200

# Whether file upload and download speed limits are enabled.
# When omitted, defaults to false.
transfer_rate_limit_enabled = false

# Upload speed limit in mebibits per second.
# Ignored when transfer_rate_limit_enabled is false.
upload_mibps = 0

# Download speed limit in mebibits per second.
# Ignored when transfer_rate_limit_enabled is false.
download_mibps = 0

# Maximum number of file downloads in progress in this server process.
maximum_concurrent_downloads = 128

# Combined download bandwidth in mebibits per second in this server process.
# This limit applies even when per-transfer rate limiting is disabled.
maximum_total_download_mibps = 512
"#
        .to_string()
    }

    pub fn validate(&self) -> Result<()> {
        if self.greet.message.trim().is_empty() || self.greet.message.chars().count() > 500 {
            bail!("The greeting message must contain 1 to 500 characters of visible text.");
        }
        if self.email_verification.sends_per_email_per_minute == 0 {
            bail!("The email send limit must be greater than zero.");
        }
        if !(1..=30).contains(&self.email_verification.token_lifetime_minutes) {
            bail!("The email verification token lifetime must be between 1 and 30 minutes.");
        }
        if !["starttls", "implicit"].contains(&self.email_verification.security.as_str()) {
            bail!("The mail security mode must be starttls or implicit.");
        }
        if self.email_verification.server_port == 0 {
            bail!("The mail server port must be greater than zero.");
        }
        if self.email_verification.subject.trim().is_empty() {
            bail!("The email verification subject cannot be empty.");
        }
        if self.web.port == 0 {
            bail!("The server port cannot be 0.");
        }
        if self.web.max_body_size == 0 {
            bail!("The maximum request body size cannot be 0.");
        }
        if self.web.request_timeout_secs == 0 {
            bail!("The request timeout cannot be 0.");
        }

        if self.database.max_connections < self.database.min_connections {
            bail!(
                "The maximum number of connections in the database cannot be less than the minimum number of connections."
            );
        }
        if !matches!(
            self.database.transport_security.as_str(),
            "disable" | "require" | "verify-ca" | "verify-full"
        ) {
            bail!("DB transport security must be disable, require, verify-ca, or verify-full.");
        }
        if self.database.pool_idle_timeout_secs == 0 {
            bail!("The pool idle timeout cannot be 0.");
        }
        if self.database.pool_max_lifetime_secs == 0 {
            bail!("The pool max lifetime cannot be 0.");
        }

        let valid_log_levels = ["trace", "debug", "info", "warn", "error"];
        if !valid_log_levels.contains(&self.logs.level.as_str()) {
            bail!("Invalid log level: {}", self.logs.level);
        }

        if self.user.minimum_username_length > self.user.maximum_username_length {
            bail!(
                "The minimum username length cannot be greater than the maximum username length."
            );
        }
        if self.user.minimum_username_length == 0 || self.user.maximum_username_length == 0 {
            bail!("The minimum or maximum value of the username length cannot be 0.");
        }
        if self.user.access_token_lifetime_seconds == 0
            || self.user.session_idle_lifetime_seconds == 0
            || self.user.session_absolute_lifetime_seconds == 0
            || self.user.refresh_retry_window_seconds == 0
            || self.user.access_token_retention_seconds == 0
            || self.user.expired_session_retention_seconds == 0
            || self.user.maximum_login_devices == 0
            || self.user.refresh_minimum_interval_seconds == 0
            || self.user.access_token_lifetime_seconds > self.user.session_idle_lifetime_seconds
            || self.user.session_idle_lifetime_seconds > self.user.session_absolute_lifetime_seconds
            || self.user.refresh_minimum_interval_seconds >= self.user.access_token_lifetime_seconds
        {
            bail!("Invalid session lifecycle configuration.");
        }

        if self.rate_limit.login_max_requests == 0 {
            bail!("The login rate limit max requests cannot be 0.");
        }
        if self.rate_limit.login_window_secs == 0 {
            bail!("The login rate limit window cannot be 0.");
        }
        if self.rate_limit.register_max_requests == 0 {
            bail!("The register rate limit max requests cannot be 0.");
        }
        if self.rate_limit.register_window_secs == 0 {
            bail!("The register rate limit window cannot be 0.");
        }

        if self.websocket.heartbeat_interval_secs == 0 {
            bail!("The WebSocket heartbeat interval cannot be 0.");
        }
        if self.websocket.message_rate_limit == 0 {
            bail!("The WebSocket message rate limit cannot be 0.");
        }
        if self.websocket.message_rate_window_secs == 0 {
            bail!("The WebSocket message rate window cannot be 0.");
        }
        for origin in &self.websocket.allowed_origins {
            let uri: axum::http::Uri = origin.parse().context("Invalid browser origin.")?;
            let scheme = uri.scheme_str().unwrap_or_default();
            let authority = uri
                .authority()
                .map(|value| value.as_str())
                .unwrap_or_default();
            if !matches!(scheme, "http" | "https")
                || authority.is_empty()
                || authority.contains('@')
                || origin != &format!("{scheme}://{authority}")
            {
                bail!("Browser origins must contain an exact scheme, host and optional port.");
            }
        }
        if self.websocket.token_revalidate_interval_secs == 0 {
            bail!("The WebSocket token revalidate interval cannot be 0.");
        }

        if self.room_request.message_max_bytes == 0 {
            bail!("The room request message max bytes cannot be 0.");
        }
        if self.room_request.expiry_hours == 0 {
            bail!("The room request expiry hours cannot be 0.");
        }
        if self.room_request.pending_max == 0 {
            bail!("The room request pending max cannot be 0.");
        }
        if self.room_request.send_daily_limit == 0 {
            bail!("The room request send daily limit cannot be 0.");
        }

        if self.avatar.max_bytes == 0 {
            bail!("The avatar max bytes cannot be 0.");
        }
        if self.avatar.maximum_source_pixels == 0 || self.avatar.maximum_dimension == 0 {
            bail!("The avatar image dimensions cannot be 0.");
        }
        if self.file.max_bytes == 0 {
            bail!("The file max bytes cannot be 0.");
        }
        if self.file.per_user_quota_bytes == 0 {
            bail!("The file per-user quota cannot be 0.");
        }
        if self.file.max_bytes > self.file.per_user_quota_bytes {
            bail!("The file max bytes cannot exceed the per-user quota.");
        }
        if self.file.per_user_quota_bytes > i64::MAX as u64 {
            bail!("The file per-user quota cannot exceed the database integer range.");
        }
        if self.file.maximum_concurrent_uploads_per_user == 0 {
            bail!("The maximum concurrent uploads per user cannot be 0.");
        }
        if self.file.maximum_concurrent_uploads == 0 {
            bail!("The maximum concurrent uploads cannot be 0.");
        }
        if self.file.maximum_concurrent_uploads < self.file.maximum_concurrent_uploads_per_user {
            bail!("The maximum concurrent uploads cannot be less than the per-user limit.");
        }
        if self.file.maximum_temporary_upload_bytes == 0 {
            bail!("The maximum temporary upload bytes cannot be 0.");
        }
        if self.file.maximum_stored_file_bytes == 0
            || self.file.maximum_stored_file_bytes > i64::MAX as u64
        {
            bail!("The maximum stored file bytes must fit the database integer range.");
        }
        if self.file.upload_idle_timeout_secs == 0 {
            bail!("The file upload idle timeout cannot be 0.");
        }
        if self.file.upload_maximum_duration_secs == 0 {
            bail!("The file upload maximum duration cannot be 0.");
        }
        if self.file.maximum_concurrent_downloads == 0
            || self.file.maximum_total_download_mibps == 0
        {
            bail!("The file download limits cannot be 0.");
        }
        if self.file.transfer_rate_limit_enabled
            && (self.file.upload_mibps == 0 || self.file.download_mibps == 0)
        {
            bail!(
                "The file upload and download limits cannot be 0 when file transfer rate limiting is enabled."
            );
        }

        Ok(())
    }
}
