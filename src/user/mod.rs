pub(crate) mod avatar;
mod delete;
pub(crate) mod email_verification;
mod login;
mod logout;
mod password;
mod password_attempts;
pub(crate) use password_attempts::PasswordAttempts;
mod profile;
mod register;
mod search;
pub(crate) mod session;
mod username;

use crate::common::error::ErrorResponse;
use crate::{ServerState, middleware};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use chrono::{DateTime, Utc};
use lazy_static::lazy_static;
use rand::TryRngCore;
use rand::rngs::OsRng;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{self, Row};
use std::collections::HashSet;
use std::ops::Deref;
use std::sync::{Arc, LazyLock};
use tokio::sync::Semaphore;
use tracing::{error, info};
use uuid::Uuid;
use zeroize::Zeroizing;

static PASSWORD_COMPUTATION_LIMIT: LazyLock<Arc<Semaphore>> = LazyLock::new(|| {
    let parallelism = std::thread::available_parallelism()
        .map(|parallelism| parallelism.get())
        .unwrap_or(4)
        .min(8);
    Arc::new(Semaphore::new(parallelism))
});

static PASSWORD_ADMISSION_LIMIT: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(64)));

const MINIMUM_PASSWORD_CHARACTERS: usize = 15;
const MAXIMUM_PASSWORD_BYTES: usize = 1024;
const PASSWORD_MEMORY_COST: u32 = 19456;
const PASSWORD_ITERATIONS: u32 = 2;
const PASSWORD_PARALLELISM: u32 = 1;
const PASSWORD_OUTPUT_LENGTH: usize = 32;
const PASSWORD_SALT_LENGTH: usize = 16;

pub(crate) fn validate_password_length(password: &str) -> Result<(), ErrorResponse> {
    if password.len() > MAXIMUM_PASSWORD_BYTES {
        return Err(ErrorResponse::Validation(
            "Password must be at most 1024 bytes.".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_new_password(password: &str) -> Result<(), ErrorResponse> {
    validate_password_length(password)?;
    if password.chars().count() < MINIMUM_PASSWORD_CHARACTERS {
        return Err(ErrorResponse::Validation(
            "Password must contain at least 15 characters.".to_string(),
        ));
    }
    Ok(())
}

async fn run_password_computation<ResultType, Operation>(
    operation: Operation,
) -> Result<ResultType, ErrorResponse>
where
    ResultType: Send + 'static,
    Operation: FnOnce() -> Result<ResultType, ErrorResponse> + Send + 'static,
{
    let admission = PASSWORD_ADMISSION_LIMIT
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            ErrorResponse::TooManyRequests(
                "Too many password attempts. Please try again later.".to_string(),
            )
        })?;
    // Bound memory and computation before entering the blocking thread pool.
    let permit = PASSWORD_COMPUTATION_LIMIT
        .clone()
        .acquire_owned()
        .await
        .map_err(|error| ErrorResponse::InternalError(error.to_string()))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _admission = admission;
        operation()
    })
    .await
    .map_err(|error| ErrorResponse::InternalError(format!("Password task failed: {error}.")))?
}

fn password_parameters() -> Params {
    Params::new(
        PASSWORD_MEMORY_COST,
        PASSWORD_ITERATIONS,
        PASSWORD_PARALLELISM,
        Some(PASSWORD_OUTPUT_LENGTH),
    )
    .expect("The password hashing parameters are fixed valid values.")
}

fn password_hasher(parameters: Params) -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, parameters)
}

pub(crate) async fn hash_password(password: Password) -> Result<String, ErrorResponse> {
    hash_password_with_parameters(password, password_parameters()).await
}

pub(crate) async fn hash_password_with_parameters(
    password: Password,
    parameters: Params,
) -> Result<String, ErrorResponse> {
    validate_password_length(&password)?;
    run_password_computation(move || {
        let mut random_salt = [0_u8; PASSWORD_SALT_LENGTH];
        OsRng.try_fill_bytes(&mut random_salt).map_err(|error| {
            ErrorResponse::InternalError(format!("Password salt generation failed: {error}."))
        })?;
        let salt = SaltString::encode_b64(&random_salt).map_err(|error| {
            ErrorResponse::InternalError(format!("Password salt encoding failed: {error}."))
        })?;
        password_hasher(parameters)
            .hash_password(password.as_bytes(), &salt)
            .map(|hash| hash.to_string())
            .map_err(|error| {
                ErrorResponse::InternalError(format!("Password hashing failed: {error}."))
            })
    })
    .await
}

pub(crate) async fn verify_password(
    password: Password,
    stored_hash: String,
) -> Result<bool, ErrorResponse> {
    if password.len() > MAXIMUM_PASSWORD_BYTES {
        return Ok(false);
    }
    run_password_computation(move || {
        if !stored_hash.starts_with("$argon2id$") {
            // Legacy hashes must retain their original byte limit during migration.
            if password.len() > 72 {
                let mut dummy_output = Zeroizing::new([0_u8; PASSWORD_OUTPUT_LENGTH]);
                password_hasher(password_parameters())
                    .hash_password_into(
                        password.as_bytes(),
                        b"invalid-legacy-password",
                        dummy_output.as_mut(),
                    )
                    .map_err(|error| ErrorResponse::InternalError(error.to_string()))?;
                return Ok(false);
            }
            return bcrypt::verify(password.as_bytes(), &stored_hash).map_err(|error| {
                ErrorResponse::InternalError(format!(
                    "Legacy password verification failed: {error}."
                ))
            });
        }
        let parsed_hash = PasswordHash::new(&stored_hash).map_err(|error| {
            ErrorResponse::InternalError(format!("Stored password hash is invalid: {error}."))
        })?;
        match password_hasher(password_parameters())
            .verify_password(password.as_bytes(), &parsed_hash)
        {
            Ok(()) => Ok(true),
            Err(argon2::password_hash::Error::Password) => Ok(false),
            Err(error) => Err(ErrorResponse::InternalError(format!(
                "Password verification failed: {error}."
            ))),
        }
    })
    .await
}

pub(crate) fn normalize_username(username: &str) -> Result<String, ErrorResponse> {
    let normalized = username.to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > 39
        || !normalized.bytes().all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == b'-'
        })
        || normalized.starts_with('-')
        || normalized.ends_with('-')
        || normalized.contains("--")
    {
        return Err(ErrorResponse::Validation("Username must contain 1 to 39 English letters, digits, or single hyphens, and cannot begin or end with a hyphen.".to_string()));
    }
    if matches!(
        normalized.as_str(),
        "admin"
            | "administrator"
            | "system"
            | "support"
            | "root"
            | "baihua"
            | "me"
            | "search"
            | "register"
            | "login"
            | "logout"
            | "verify-email"
            | "resend-verification"
            | "confirm-password-change"
    ) {
        return Err(ErrorResponse::Validation(
            "This username is reserved.".to_string(),
        ));
    }
    Ok(normalized)
}

pub(crate) fn username_write_error(error: sqlx::Error) -> ErrorResponse {
    if let Some(database_error) = error.as_database_error()
        && database_error.is_unique_violation()
        && matches!(
            database_error.constraint(),
            Some("users_username_key" | "usernames_pkey")
        )
    {
        return ErrorResponse::Validation("Username is unavailable.".to_string());
    }
    error.into()
}

pub(crate) async fn username_for_identifier(
    pool: &sqlx::PgPool,
    user_identifier: Uuid,
) -> Result<String, ErrorResponse> {
    sqlx::query_scalar("SELECT username FROM users WHERE id = $1")
        .bind(user_identifier)
        .fetch_one(pool)
        .await
        .map_err(Into::into)
}

pub(crate) async fn optional_username_for_identifier(
    pool: &sqlx::PgPool,
    user_identifier: Option<Uuid>,
) -> Result<Option<String>, ErrorResponse> {
    match user_identifier {
        Some(user_identifier) => sqlx::query_scalar("SELECT username FROM users WHERE id = $1")
            .bind(user_identifier)
            .fetch_optional(pool)
            .await
            .map_err(Into::into),
        None => Ok(None),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct User {
    // Primary key.
    #[serde(skip_serializing)]
    pub id: Uuid,
    pub username: String,
    pub email: String,
    // Optional and repeatable user nickname.
    pub nickname: Option<String>,
    pub phone_number: Option<String>,
    pub bio: Option<String>,
    pub avatar: Option<String>,
    // UTC datetime (serialized as RFC 3339).
    pub created_at: DateTime<Utc>,
    pub is_enabled: bool,
    pub email_verified_at: Option<DateTime<Utc>>,
    // Account-wide authentication generation; changes revoke every login session.
    // Individual session revocation preserves this generation.
    #[serde(skip_serializing)]
    pub token_version: i64,
}

#[derive(Clone, Default)]
pub struct Password(Arc<Zeroizing<String>>);

impl From<String> for Password {
    fn from(value: String) -> Self {
        Self(Arc::new(Zeroizing::new(value)))
    }
}

impl Deref for Password {
    type Target = str;

    fn deref(&self) -> &str {
        self.0.as_str()
    }
}

impl<'de> Deserialize<'de> for Password {
    fn deserialize<DeserializerType: serde::Deserializer<'de>>(
        deserializer: DeserializerType,
    ) -> Result<Self, DeserializerType::Error> {
        String::deserialize(deserializer).map(Self::from)
    }
}

pub(crate) fn load_password_blocklist() -> anyhow::Result<HashSet<String>> {
    let mut passwords: HashSet<String> = include_str!("common_password_digests.txt")
        .lines()
        .filter(|line| !line.starts_with("// "))
        .map(str::to_string)
        .collect();
    if let Some(path) =
        std::env::var_os("BAIHUA_PASSWORD_BLOCKLIST_PATH").filter(|path| !path.is_empty())
    {
        use std::io::{BufRead, BufReader};
        for line in BufReader::new(std::fs::File::open(path)?).lines() {
            let line = Zeroizing::new(line?);
            if line.chars().count() >= MINIMUM_PASSWORD_CHARACTERS
                && line.len() <= MAXIMUM_PASSWORD_BYTES
            {
                passwords.insert(format!("{:x}", Sha256::digest(line.as_bytes())));
            }
        }
    }
    Ok(passwords)
}

pub(crate) fn reject_blocklisted_password(
    password: &str,
    blocklist: &HashSet<String>,
) -> Result<(), ErrorResponse> {
    if blocklist.contains(&format!("{:x}", Sha256::digest(password.as_bytes()))) {
        return Err(ErrorResponse::Validation(
            "Choose a password that is not commonly used or compromised.".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn password_upgrade_parameters(
    stored_hash: &str,
) -> Result<Option<Params>, ErrorResponse> {
    if !stored_hash.starts_with("$argon2id$") {
        return Ok(Some(password_parameters()));
    }
    let hash = PasswordHash::new(stored_hash)
        .map_err(|error| ErrorResponse::InternalError(error.to_string()))?;
    let parameters =
        Params::try_from(&hash).map_err(|error| ErrorResponse::InternalError(error.to_string()))?;
    let output_length = hash.hash.map_or(0, |output| output.len());
    let mut salt_buffer = [0_u8; 64];
    let salt_length = hash
        .salt
        .and_then(|salt| salt.decode_b64(&mut salt_buffer).ok())
        .map_or(0, |salt| salt.len());
    if hash.version == Some(19)
        && parameters.m_cost() >= PASSWORD_MEMORY_COST
        && parameters.t_cost() >= PASSWORD_ITERATIONS
        && parameters.p_cost() >= PASSWORD_PARALLELISM
        && output_length >= PASSWORD_OUTPUT_LENGTH
        && salt_length >= PASSWORD_SALT_LENGTH
    {
        return Ok(None);
    }
    let upgraded = Params::new(
        parameters.m_cost().max(PASSWORD_MEMORY_COST),
        parameters.t_cost().max(PASSWORD_ITERATIONS),
        parameters.p_cost().max(PASSWORD_PARALLELISM),
        Some(output_length.max(PASSWORD_OUTPUT_LENGTH)),
    )
    .map_err(|error| ErrorResponse::InternalError(error.to_string()))?;
    Ok(Some(upgraded))
}

#[derive(Clone, Deserialize)]
pub struct UserRegister {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub password: Password,
}

#[derive(Clone, Deserialize)]
pub struct UserLogin {
    pub username: Option<String>,
    pub email: Option<String>,
    #[serde(default)]
    pub password: Password,
    pub device_name: Option<String>,
    pub device_id: Option<Uuid>,
    pub credential_transport: Option<String>,
    #[serde(default)]
    pub replace_oldest_device: bool,
}

#[derive(Clone, Copy)]
pub(crate) enum LoginIdentifier<'a> {
    Username(&'a str),
    Email(&'a str),
}

impl UserRegister {
    pub async fn validate(&self) -> Result<(), ErrorResponse> {
        // Validate the regular expression of the mailbox.
        lazy_static! {
            static ref EMAIL_REGEX: Result<Regex, String> = Regex::new(
                r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])*(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])*)*$"
            ).map_err(|error| error.to_string());
        }

        for (field, value) in [
            ("username", self.username.as_str()),
            ("email", self.email.as_str()),
            ("password", &*self.password),
        ] {
            if value.is_empty() {
                return Err(ErrorResponse::Validation(format!("{field} is required.")));
            }
        }
        validate_new_password(&self.password)?;

        // Email regex.
        match EMAIL_REGEX.as_ref() {
            Ok(regex) => {
                if !regex.is_match(&self.email) {
                    return Err(ErrorResponse::Validation(
                        "Invalid email format. Please provide a valid email address.".to_string(),
                    ));
                }
            }
            Err(error_msg) => {
                error!("Regex compilation failed: {}", error_msg);
                return Err(ErrorResponse::InternalError(
                    "Failed to compile email regex.".to_string(),
                ));
            }
        }

        // Check the mailbox length.
        if self.email.len() > 254 {
            return Err(ErrorResponse::Validation(
                "Email address is too long (maximum 254 characters).".to_string(),
            ));
        }

        normalize_username(&self.username)?;

        Ok(())
    }
}

pub async fn new_user(
    mut new_user: UserRegister,
    pool: &sqlx::Pool<sqlx::Postgres>,
    password_blocklist: &HashSet<String>,
) -> Result<User, ErrorResponse> {
    // Validate the user.
    new_user.validate().await?;
    reject_blocklisted_password(&new_user.password, password_blocklist)?;
    new_user.email = new_user.email.to_lowercase();
    new_user.username = normalize_username(&new_user.username)?;

    // Keep account identity separate from the mailbox used for verification.
    let existing_user = sqlx::query("SELECT id FROM users WHERE username = $1")
        .bind(&new_user.username)
        .fetch_optional(pool)
        .await?;

    if existing_user.is_some() {
        return Err(ErrorResponse::Validation(
            "Username already exists.".to_string(),
        ));
    }

    // Generate UUID and current time.
    let uuid = Uuid::now_v7();
    let created_at = Utc::now();

    // Hash password.
    let password_hashed = hash_password(new_user.password).await?;

    // Insert user into database.
    sqlx::query(
        "INSERT INTO users (id, username, email, password, created_at, is_enabled) VALUES ($1, $2, $3, $4, $5, $6)"
    )
    .bind(uuid)
    .bind(&new_user.username)
    .bind(&new_user.email)
    .bind(&password_hashed)
    .bind(created_at)
    .bind(true)
    .execute(pool)
    .await
    .map_err(username_write_error)?;

    info!(
        "New user: {} is created, UUID is: {}.",
        new_user.username, &uuid
    );

    Ok(User {
        id: uuid,
        username: new_user.username,
        email: new_user.email,
        nickname: None,
        phone_number: None,
        bio: None,
        avatar: None,
        created_at,
        is_enabled: true,
        email_verified_at: None,
        token_version: 0,
    })
}

// Find user by UUID.
pub async fn find_user_by_id(
    id: Uuid,
    pool: &sqlx::Pool<sqlx::Postgres>,
) -> Result<Option<User>, ErrorResponse> {
    let row = sqlx::query(
        r#"SELECT id, username, email, nickname, phone_number, bio, avatar, created_at, is_enabled, email_verified_at, token_version
           FROM users WHERE id = $1"#,
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;

    match row {
        Some(row) => Ok(Some(User {
            id: row.get("id"),
            username: row.get("username"),
            email: row.get("email"),
            nickname: row.get("nickname"),
            phone_number: row.get("phone_number"),
            bio: row.get("bio"),
            avatar: row.get("avatar"),
            created_at: row.get("created_at"),
            is_enabled: row.get("is_enabled"),
            email_verified_at: row.get("email_verified_at"),
            token_version: row.get("token_version"),
        })),
        None => Ok(None),
    }
}

// Find user by username.
pub async fn find_user_by_username(
    username: &str,
    pool: &sqlx::Pool<sqlx::Postgres>,
) -> Result<Option<User>, ErrorResponse> {
    let row = sqlx::query(
        r#"SELECT id, username, email, nickname, phone_number, bio, avatar, created_at, is_enabled, email_verified_at, token_version
           FROM users WHERE username = $1"#,
    )
    .bind(username.to_ascii_lowercase())
    .fetch_optional(pool)
    .await?;

    match row {
        Some(row) => Ok(Some(User {
            id: row.get("id"),
            username: row.get("username"),
            email: row.get("email"),
            nickname: row.get("nickname"),
            phone_number: row.get("phone_number"),
            bio: row.get("bio"),
            avatar: row.get("avatar"),
            created_at: row.get("created_at"),
            is_enabled: row.get("is_enabled"),
            email_verified_at: row.get("email_verified_at"),
            token_version: row.get("token_version"),
        })),
        None => Ok(None),
    }
}

pub async fn find_user_with_password(
    identifier: LoginIdentifier<'_>,
    pool: &sqlx::Pool<sqlx::Postgres>,
) -> Result<Option<(User, String)>, ErrorResponse> {
    let (username, email) = match identifier {
        LoginIdentifier::Username(username) => (Some(username.to_ascii_lowercase()), None),
        LoginIdentifier::Email(email) => (None, Some(email)),
    };
    let row = sqlx::query(
        r#"SELECT id, username, email, password, nickname, phone_number, bio, avatar, created_at, is_enabled, email_verified_at, token_version
           FROM users WHERE ($1::text IS NOT NULL AND username = $1)
              OR ($2::text IS NOT NULL AND lower(email) = lower($2) AND email_verified_at IS NOT NULL
                  AND (
                      SELECT count(*) FROM users AS matching_users
                      WHERE lower(matching_users.email) = lower($2) AND matching_users.email_verified_at IS NOT NULL
                  ) = 1)
              OR ($2::text IS NOT NULL AND lower(email) = lower($2) AND email_verified_at IS NULL
                  AND (SELECT count(*) FROM users AS matching_users WHERE lower(matching_users.email) = lower($2)) = 1)"#,
    )
    .bind(username)
    .bind(email)
    .fetch_optional(pool)
    .await?;

    match row {
        Some(row) => {
            let password: String = row.get("password");
            let user = User {
                id: row.get("id"),
                username: row.get("username"),
                email: row.get("email"),
                nickname: row.get("nickname"),
                phone_number: row.get("phone_number"),
                bio: row.get("bio"),
                avatar: row.get("avatar"),
                created_at: row.get("created_at"),
                is_enabled: row.get("is_enabled"),
                email_verified_at: row.get("email_verified_at"),
                token_version: row.get("token_version"),
            };
            Ok(Some((user, password)))
        }
        None => Ok(None),
    }
}

pub fn router(state: Arc<ServerState>) -> axum::Router<Arc<ServerState>> {
    let public = axum::Router::new()
        .route(
            "/confirm-password-change",
            axum::routing::get(password::inspect_password_change)
                .post(password::confirm_password_change)
                .route_layer(axum::middleware::from_fn_with_state(
                    state.clone(),
                    middleware::rate_limit::rate_limit_login,
                )),
        )
        .route(
            "/verify-email",
            axum::routing::get(email_verification::verify_email),
        )
        .route(
            "/resend-verification",
            axum::routing::post(email_verification::resend_verification).route_layer(
                axum::middleware::from_fn_with_state(
                    state.clone(),
                    middleware::rate_limit::rate_limit_register,
                ),
            ),
        )
        .route(
            "/register",
            axum::routing::post(register::register).route_layer(
                axum::middleware::from_fn_with_state(
                    state.clone(),
                    middleware::rate_limit::rate_limit_register,
                ),
            ),
        )
        .route(
            "/login",
            axum::routing::post(login::login).route_layer(axum::middleware::from_fn_with_state(
                state.clone(),
                middleware::rate_limit::rate_limit_login,
            )),
        );

    let public = public
        .route(
            "/session/refresh",
            axum::routing::post(session::refresh).route_layer(
                axum::middleware::from_fn_with_state(
                    state.clone(),
                    middleware::rate_limit::rate_limit_refresh,
                ),
            ),
        )
        .route(
            "/session/clear-cookies",
            axum::routing::post(session::clear_cookies),
        );
    let authenticated = axum::Router::new()
        .route("/search", axum::routing::get(search::search_users))
        .route("/{user}", axum::routing::get(profile::get_public_profile))
        .route(
            "/me",
            axum::routing::patch(profile::update_profile).delete(delete::delete_account),
        )
        .route("/me/logout", axum::routing::post(logout::logout))
        .route(
            "/me/logout-current",
            axum::routing::post(session::logout_current),
        )
        .route("/me/devices", axum::routing::get(session::list_devices))
        .route(
            "/me/devices/{device}",
            axum::routing::delete(session::revoke_device),
        )
        .route("/me/sessions", axum::routing::get(session::list_sessions))
        .route(
            "/me/sessions/{session}",
            axum::routing::delete(session::revoke_session),
        )
        .route(
            "/me/password",
            axum::routing::patch(password::change_password),
        )
        .route(
            "/me/username",
            axum::routing::patch(username::change_username),
        )
        .route("/me/avatar", axum::routing::post(avatar::upload_avatar))
        .route_layer(axum::middleware::from_fn_with_state(
            state,
            crate::middleware::authenticate::authenticate,
        ));

    axum::Router::new().merge(public).merge(authenticated)
}

pub(crate) async fn cleanup_expired_authentication_records(state: ServerState) {
    let pool = &state.pool;
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
    loop {
        interval.tick().await;
        if state.deployment_lock_health.is_lost() {
            tracing::warn!("Authentication cleanup stopped after deployment ownership loss.");
            break;
        }
        if let Err(error) = session::cleanup(&state).await {
            tracing::warn!("Authentication cleanup failed: {error}.");
        }
        if let Err(error) = sqlx::query(
            "DELETE FROM email_verification_sends WHERE sent_at <= now() - interval '2 minutes'",
        )
        .execute(pool)
        .await
        {
            tracing::warn!("Expired email delivery attempt cleanup failed: {error}.");
        }
    }
}
