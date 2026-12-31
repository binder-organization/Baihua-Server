use crate::Directory;
use crate::ServerState;
use crate::infrastructure::config::ServerConfiguration;
use crate::infrastructure::database::get_pool;
use crate::infrastructure::deployment_lock::DeploymentLock;
use crate::infrastructure::environment::Environment;
use crate::infrastructure::log::{self, LogSystem};
use crate::middleware::rate_limit::SlidingWindowRateLimiter;
use crate::websocket::connection::ConnectionManager;
use anyhow::{Context, Result, anyhow};
use dirs::home_dir;
use lettre::message::Mailbox;
use sha2::{Digest, Sha256};
use sqlx::{Connection, PgConnection};
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::fs;
use tracing::info;

fn read_switch(name: &str) -> Result<bool> {
    match std::env::var(name) {
        Ok(value) => value
            .parse()
            .with_context(|| format!("Invalid {name} value.")),
        Err(std::env::VarError::NotPresent) => Ok(false),
        Err(error) => Err(error).with_context(|| format!("Invalid {name} value.")),
    }
}

fn is_hexadecimal_secret(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn decode_session_key(secret: &str) -> Result<[u8; 32]> {
    anyhow::ensure!(
        is_hexadecimal_secret(secret),
        "Session recovery keys must contain 32 hexadecimal bytes."
    );
    let mut key = [0; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&secret[index * 2..index * 2 + 2], 16)?;
    }
    anyhow::ensure!(
        key.iter().any(|byte| *byte != key[0]),
        "Invalid session recovery key."
    );
    Ok(key)
}

fn transport_environment_value(primary: &str, fallback: &str) -> Result<Option<String>> {
    for name in [primary, fallback] {
        match std::env::var(name) {
            Ok(value) => return Ok(Some(value)),
            Err(std::env::VarError::NotPresent) => {}
            Err(error) => return Err(error).with_context(|| format!("Invalid {name} value.")),
        }
    }
    Ok(None)
}

fn validate_database_credentials(environment: Environment) -> Result<()> {
    if !environment.is_production() {
        return Ok(());
    }
    let role = std::env::var("POSTGRES_USER").unwrap_or_default();
    let password = std::env::var("POSTGRES_PASSWORD").unwrap_or_default();
    anyhow::ensure!(
        !role.trim().is_empty(),
        "The application database role cannot be empty."
    );
    anyhow::ensure!(
        !password.is_empty(),
        "The application database password cannot be empty."
    );
    anyhow::ensure!(
        role != "postgres",
        "The application database role cannot be the bootstrap administrator."
    );
    Ok(())
}

async fn verify_application_database_role(pool: &sqlx::PgPool) -> Result<()> {
    let role = sqlx::query_as::<_, (bool, bool, bool, bool, bool, bool, bool)>(
        "SELECT roles.rolsuper, roles.rolcreatedb, roles.rolcreaterole,
                roles.rolreplication, roles.rolbypassrls, roles.rolinherit,
                EXISTS (SELECT 1 FROM pg_auth_members WHERE member = roles.oid)
         FROM pg_roles AS roles
         WHERE roles.rolname = current_user",
    )
    .fetch_one(pool)
    .await
    .context("Failed to read the application database role.")?;
    anyhow::ensure!(
        !role.0 && !role.1 && !role.2 && !role.3 && !role.4,
        "The application database role must not have superuser, createdb, createrole, replication or bypass row security privileges."
    );
    anyhow::ensure!(
        !role.5 && !role.6,
        "The application database role must not inherit or receive privileges through other roles."
    );
    Ok(())
}

pub async fn initialize(
    environment: Environment,
) -> Result<(ServerState, LogSystem, DeploymentLock)> {
    println!("Initialize: Start initializing the server.");

    // Determine the application directory.
    let home = home_dir().context("The user home directory cannot be obtained.")?;
    let app_directory = std::env::var("BAIHUA_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| home.join(".baihua"));

    ensure_app_directories(&app_directory).await?;

    // Load configuration.
    let mut configuration = load_or_create_profile(&app_directory).await?;
    if let Some(security) = transport_environment_value("POSTGRES_TRANSPORT_SECURITY", "PGSSLMODE")?
    {
        configuration.database.transport_security = security;
    }
    if let Some(certificate_path) =
        transport_environment_value("POSTGRES_TRUSTED_ROOT_CERTIFICATE_PATH", "PGSSLROOTCERT")?
    {
        configuration.database.trusted_root_certificate_path = certificate_path;
    }
    if let Ok(greet_message) = std::env::var("BAIHUA_GREET_MESSAGE")
        && !greet_message.is_empty()
    {
        configuration.greet.message = greet_message;
    }
    if let Ok(sender_address) = std::env::var("BAIHUA_MAIL_SENDER_ADDRESS")
        && !sender_address.is_empty()
    {
        configuration.email_verification.sender_address = sender_address;
    }
    if let Ok(sender_name) = std::env::var("BAIHUA_MAIL_SENDER_NAME")
        && !sender_name.is_empty()
    {
        configuration.email_verification.sender_name = sender_name;
    }
    if let Ok(server_address) = std::env::var("BAIHUA_MAIL_SERVER_ADDRESS")
        && !server_address.is_empty()
    {
        configuration.email_verification.server_address = server_address;
    }
    if let Ok(server_port) = std::env::var("BAIHUA_MAIL_SERVER_PORT")
        && !server_port.is_empty()
    {
        configuration.email_verification.server_port =
            server_port.parse().context("Invalid mail server port.")?;
    }
    if let Ok(security) = std::env::var("BAIHUA_MAIL_SECURITY")
        && !security.is_empty()
    {
        configuration.email_verification.security = security;
    }
    if let Ok(username) = std::env::var("BAIHUA_MAIL_USERNAME")
        && !username.is_empty()
    {
        configuration.email_verification.username = username;
    }
    if let Ok(subject) = std::env::var("BAIHUA_MAIL_SUBJECT")
        && !subject.is_empty()
    {
        configuration.email_verification.subject = subject;
    }
    if let Ok(template_path) = std::env::var("BAIHUA_MAIL_TEMPLATE_PATH")
        && !template_path.is_empty()
    {
        configuration.email_verification.template_path = template_path;
    }
    if let Ok(certificate_path) = std::env::var("BAIHUA_MAIL_TRUSTED_ROOT_CERTIFICATE_PATH")
        && !certificate_path.is_empty()
    {
        configuration
            .email_verification
            .trusted_root_certificate_path = certificate_path;
    }
    if let Ok(send_limit) = std::env::var("BAIHUA_MAIL_SENDS_PER_EMAIL_PER_MINUTE")
        && !send_limit.is_empty()
    {
        configuration.email_verification.sends_per_email_per_minute = send_limit
            .parse()
            .context("Invalid per-email send limit.")?;
    }
    if let Ok(token_lifetime) = std::env::var("BAIHUA_EMAIL_TOKEN_LIFETIME_MINUTES")
        && !token_lifetime.is_empty()
    {
        configuration.email_verification.token_lifetime_minutes = token_lifetime
            .parse()
            .context("Invalid email token lifetime.")?;
    }
    if let Ok(verification_url) = std::env::var("BAIHUA_VERIFICATION_BASE_URL")
        && !verification_url.is_empty()
    {
        configuration.email_verification.verification_url = verification_url;
    } else if let Ok(domain) = std::env::var("BAIHUA_DOMAIN")
        && !domain.is_empty()
    {
        configuration.email_verification.verification_url = format!("https://{domain}:2424");
    }
    if let Ok(request_timeout) = std::env::var("BAIHUA_REQUEST_TIMEOUT_SECS") {
        configuration.web.request_timeout_secs = request_timeout
            .parse()
            .context("Invalid request timeout.")?;
    }
    if let Ok(require_encrypted_transport) = std::env::var("BAIHUA_REQUIRE_ENCRYPTED_TRANSPORT") {
        configuration.web.require_encrypted_transport = require_encrypted_transport
            .parse()
            .context("Invalid encrypted transport requirement.")?;
    }
    if let Ok(maximum_uploads) = std::env::var("BAIHUA_MAXIMUM_CONCURRENT_UPLOADS_PER_USER") {
        configuration.file.maximum_concurrent_uploads_per_user = maximum_uploads
            .parse()
            .context("Invalid maximum concurrent uploads per user.")?;
    }
    if let Ok(upload_idle_timeout) = std::env::var("BAIHUA_FILE_UPLOAD_IDLE_TIMEOUT_SECS") {
        configuration.file.upload_idle_timeout_secs = upload_idle_timeout
            .parse()
            .context("Invalid file upload idle timeout.")?;
    }
    if let Ok(upload_maximum_duration) = std::env::var("BAIHUA_FILE_UPLOAD_MAXIMUM_DURATION_SECS") {
        configuration.file.upload_maximum_duration_secs = upload_maximum_duration
            .parse()
            .context("Invalid file upload maximum duration.")?;
    }
    if let Ok(origins) = std::env::var("BAIHUA_ALLOWED_ORIGINS") {
        configuration.websocket.allowed_origins = origins
            .split(',')
            .map(str::trim)
            .filter(|origin| !origin.is_empty())
            .map(str::to_owned)
            .collect();
    }
    configuration.validate()?;
    if environment.is_production() {
        for origin in &configuration.websocket.allowed_origins {
            anyhow::ensure!(
                origin.starts_with("https://"),
                "Production browser origins must use the https scheme."
            );
        }
    }
    validate_database_credentials(environment)?;
    let require_post_quantum_transport = read_switch("BAIHUA_REQUIRE_POST_QUANTUM_TRANSPORT")?;
    let require_database_role_separation = read_switch("BAIHUA_REQUIRE_DATABASE_ROLE_SEPARATION")?;
    let allow_traditional_mail = read_switch("BAIHUA_MAIL_ALLOW_TRADITIONAL_TRANSPORT")?;
    let require_post_quantum_mail = require_post_quantum_transport && !allow_traditional_mail;
    if require_post_quantum_transport
        && (!environment.is_production() || !configuration.web.require_encrypted_transport)
    {
        anyhow::bail!("Post-quantum deployment requires production encrypted transport.");
    }
    if require_post_quantum_mail {
        crate::user::email_verification::install_post_quantum_mail_provider()?;
    }

    if configuration.email_verification.sender_address.is_empty()
        || configuration.email_verification.server_address.is_empty()
        || configuration.email_verification.verification_url.is_empty()
    {
        anyhow::bail!(
            "Email verification requires a sender address, mail server address, and public verification URL."
        );
    }
    format!(
        "{} <{}>",
        configuration.email_verification.sender_name,
        configuration.email_verification.sender_address
    )
    .parse::<Mailbox>()
    .context("Invalid email verification sender address.")?;
    if environment.is_production()
        && !configuration
            .email_verification
            .verification_url
            .starts_with("https://")
    {
        anyhow::bail!("The production verification URL must use encrypted transport.");
    }
    if !configuration.email_verification.template_path.is_empty() {
        let template = fs::read_to_string(&configuration.email_verification.template_path)
            .await
            .context("Failed to read the email verification template.")?;
        if !template.contains("{{verification_url}}") {
            anyhow::bail!("The email template must contain {{verification_url}}.");
        }
    }
    crate::user::email_verification::mail_transport_parameters(
        &configuration.email_verification,
        require_post_quantum_mail,
    )?;
    let mail_access_token_path = std::env::var("BAIHUA_MAIL_ACCESS_TOKEN_PATH").unwrap_or_default();
    let mail_authentication_password = std::env::var("BAIHUA_MAIL_PASSWORD").unwrap_or_default();
    if !mail_access_token_path.is_empty()
        && (configuration.email_verification.username.is_empty()
            || !mail_authentication_password.is_empty())
    {
        anyhow::bail!("Mail access token authentication requires a username and no mail password.");
    }
    if !configuration.email_verification.username.is_empty()
        && mail_authentication_password.is_empty()
        && mail_access_token_path.is_empty()
    {
        anyhow::bail!(
            "Mail authentication requires BAIHUA_MAIL_PASSWORD or BAIHUA_MAIL_ACCESS_TOKEN_PATH."
        );
    }

    let directory = Directory {
        app: app_directory.clone(),
        log: app_directory.join("logs"),
    };

    let log_system = log::init_log(&directory, &configuration, environment)
        .map_err(|error| anyhow!("Failed to initialize logging system: {error}."))?;

    let session_retry_secret = std::env::var("BAIHUA_SESSION_RETRY_ENCRYPTION_KEY")
        .ok()
        .filter(|value| !value.is_empty());
    let session_retry_key = match session_retry_secret.as_deref() {
        Some(secret) => decode_session_key(secret)?,
        None if !environment.is_production() => rand::random(),
        _ => {
            anyhow::bail!("BAIHUA_SESSION_RETRY_ENCRYPTION_KEY must contain 32 hexadecimal bytes.")
        }
    };
    let previous_session_secret = std::env::var("BAIHUA_SESSION_RETRY_PREVIOUS_ENCRYPTION_KEY")
        .ok()
        .filter(|value| !value.is_empty());
    let previous_session_retry_key = previous_session_secret
        .as_deref()
        .map(decode_session_key)
        .transpose()?;
    if environment.is_production() && !configuration.web.require_encrypted_transport {
        tracing::warn!(
            "Production client transport protection is explicitly disabled. Unencrypted business requests are allowed."
        );
    }

    let proxy_socket = std::env::var_os("BAIHUA_PROXY_SOCKET").map(PathBuf::from);
    if let Some(socket) = &proxy_socket {
        anyhow::ensure!(
            socket.is_absolute(),
            "The proxy socket must be an absolute path."
        );
    }
    if require_post_quantum_transport && proxy_socket.is_none() {
        anyhow::bail!("Post-quantum deployment requires a local proxy socket.");
    }
    let trusted_proxy_hosts = std::env::var("BAIHUA_TRUSTED_PROXY_HOSTS").unwrap_or_default();
    let trusted_proxy_secret = std::env::var("BAIHUA_TRUSTED_PROXY_SECRET").unwrap_or_default();
    anyhow::ensure!(
        ![
            session_retry_secret.as_ref(),
            previous_session_secret.as_ref()
        ]
        .into_iter()
        .flatten()
        .any(|secret| secret.eq_ignore_ascii_case(&trusted_proxy_secret)),
        "Session recovery and proxy secrets must be independently generated."
    );
    if require_post_quantum_transport && !is_hexadecimal_secret(&trusted_proxy_secret) {
        anyhow::bail!("Post-quantum deployment requires a 32-byte hexadecimal proxy secret.");
    }
    let trusted_proxy_secret_digest = match trusted_proxy_secret.as_str() {
        secret if !secret.is_empty() => {
            if secret.len() < 32 || secret.starts_with("replace-") {
                anyhow::bail!(
                    "The trusted proxy secret must be a random value of at least 32 bytes."
                );
            }
            Some(Sha256::digest(secret.as_bytes()).into())
        }
        _ => None,
    };
    if (trusted_proxy_hosts.is_empty() && proxy_socket.is_none())
        != trusted_proxy_secret_digest.is_none()
    {
        anyhow::bail!("Trusted proxy hosts and the trusted proxy secret must both be configured.");
    }
    let mut trusted_proxy_addresses = HashSet::<IpAddr>::new();
    for trusted_proxy_host in trusted_proxy_hosts
        .split(',')
        .filter(|host| !host.is_empty())
    {
        let trusted_proxy_host = trusted_proxy_host.trim();
        if trusted_proxy_host.is_empty() {
            anyhow::bail!("Trusted proxy hosts cannot contain an empty entry.");
        }
        let resolved_addresses = tokio::net::lookup_host((trusted_proxy_host, 0))
            .await
            .with_context(|| {
                format!("Failed to resolve trusted proxy host {trusted_proxy_host}.")
            })?;
        let addresses: Vec<IpAddr> = resolved_addresses.map(|address| address.ip()).collect();
        if addresses.is_empty() {
            anyhow::bail!("Trusted proxy host {trusted_proxy_host} has no addresses.");
        }
        trusted_proxy_addresses.extend(addresses);
    }

    let deployment_owner_token = uuid::Uuid::now_v7();
    let pool = get_pool(
        environment,
        &configuration.database,
        require_post_quantum_transport,
        Some(deployment_owner_token),
    )
    .await?;
    if require_database_role_separation {
        verify_application_database_role(&pool).await?;
    }

    // File cleanup and offline key maintenance require exclusive access to this account DB.
    let lock_options = (*pool.connect_options())
        .clone()
        .application_name("baihua-deployment-lock");
    let mut lock_connection = PgConnection::connect_with(&lock_options)
        .await
        .context("Failed to connect for the deployment lock.")?;
    let acquired: bool = sqlx::query_scalar(
        "SELECT pg_try_advisory_lock(hashtextextended('baihua-account-deployment', 0))",
    )
    .fetch_one(&mut lock_connection)
    .await?;
    anyhow::ensure!(
        acquired,
        "Another account server or maintenance operation is using this DB."
    );
    let deployment_lock = DeploymentLock::start(lock_connection);
    let deployment_lock_health = deployment_lock.health();

    let migrations_path = if environment.is_production() {
        let exe = std::env::current_exe()
            .context("Failed to determine binary location for migrations.")?;
        let exe_dir = exe
            .parent()
            .context("Binary path has no parent directory.")?
            .to_path_buf();
        exe_dir.join("migrations")
    } else if environment.is_development() {
        // In the development environment, it directly calls existing SQL.
        std::path::PathBuf::from("migrations")
    } else {
        unreachable!()
    };

    let migrator = sqlx_core::migrate::Migrator::new(migrations_path)
        .await
        .context("Failed to load migrations.")?;

    let migration_result = {
        let migration = migrator.run(&pool);
        tokio::pin!(migration);
        tokio::select! {
            result = &mut migration => result,
            _ = deployment_lock_health.wait_lost() => anyhow::bail!(
                "The account database deployment lock was lost during migrations."
            ),
        }
    };
    migration_result.context("Failed to run migrations.")?;

    // The session advisory lock only excludes other owners. The ownership row
    // fences transactions that outlive a lost lock connection, and its row lock
    // makes a takeover wait for every transaction that already passed the check.
    let mut ownership = pool
        .begin()
        .await
        .context("Failed to begin the deployment ownership transaction.")?;
    sqlx::query("SET LOCAL lock_timeout = '15s'")
        .execute(&mut *ownership)
        .await?;
    let updated = sqlx::query(
        "UPDATE deployment_ownership
         SET owner_token = $1, acquired_at = clock_timestamp()
         WHERE singleton",
    )
    .bind(deployment_owner_token)
    .execute(&mut *ownership)
    .await
    .context("Failed to take deployment ownership while another transaction was still active.")?
    .rows_affected();
    anyhow::ensure!(updated == 1, "The deployment ownership row is missing.");
    ownership.commit().await?;

    info!("Database initialized.");
    if require_post_quantum_transport && allow_traditional_mail {
        tracing::warn!("The operator enabled the traditional encrypted mail transport exception.");
    }

    let invalid_account_password_hash =
        crate::user::hash_password("invalid-account-password".to_string().into())
            .await
            .context("Failed to prepare login password verification.")?;

    let login_rate_limiter = Arc::new(SlidingWindowRateLimiter::new(
        configuration.rate_limit.login_max_requests,
        configuration.rate_limit.login_window_secs,
    ));
    let session_refresh_rate_limiter = Arc::new(SlidingWindowRateLimiter::new(30, 60));
    let refresh_rate_limiter = Arc::new(SlidingWindowRateLimiter::new(
        configuration.rate_limit.login_max_requests,
        configuration.rate_limit.login_window_secs,
    ));
    let register_rate_limiter = Arc::new(SlidingWindowRateLimiter::new(
        configuration.rate_limit.register_max_requests,
        configuration.rate_limit.register_window_secs,
    ));

    let download_slots = Arc::new(tokio::sync::Semaphore::new(
        configuration.file.maximum_concurrent_downloads as usize,
    ));
    let state = ServerState {
        configuration,
        pool,
        session_retry_key,
        previous_session_retry_key,
        invalid_account_password_hash,
        password_attempts: Arc::new(crate::user::PasswordAttempts::default()),
        password_blocklist: Arc::new(crate::user::load_password_blocklist()?),
        trusted_proxy_secret_digest,
        trusted_proxy_addresses,
        proxy_socket,
        environment,
        require_post_quantum_transport,
        require_post_quantum_mail,
        mail_access_token_path,
        vault_transit: crate::chat::managed::VaultTransit::from_environment()?,
        connection_manager: Arc::new(ConnectionManager::new()),
        avatars_directory: app_directory.join("avatars"),
        files_directory: app_directory.join("files"),
        file_uploads_directory: app_directory.join("files").join("uploads"),
        active_file_uploads: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        upload_resource_budget: Arc::new(std::sync::Mutex::new(
            crate::chat::file::UploadResourceBudget::default(),
        )),
        download_slots,
        download_bandwidth_schedule: Arc::new(tokio::sync::Mutex::new(tokio::time::Instant::now())),
        login_rate_limiter,
        refresh_rate_limiter,
        session_refresh_rate_limiter,
        register_rate_limiter,
        shutting_down: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        restart_requested: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        started_at: std::time::Instant::now(),
        deployment_lock_health,
    };

    let health = state.deployment_lock_health.clone();
    tokio::select! {
        result = verify_file_storage(&state) => result?,
        _ = health.wait_lost() => anyhow::bail!(
            "The account database deployment lock was lost during file storage verification."
        ),
    }

    let cleanup_result = {
        let health = state.deployment_lock_health.clone();
        let cleanup = crate::chat::file::cleanup_pending_files(&state);
        tokio::pin!(cleanup);
        tokio::select! {
            result = &mut cleanup => result,
            // Cleanup holds the ownership row lock until its filesystem operations
            // finish, so let it settle before releasing the lock after a lost probe.
            _ = health.wait_lost() => cleanup.await,
        }
    };
    if state.deployment_lock_health.is_lost() {
        anyhow::bail!("The account database deployment lock was lost during file storage cleanup.");
    }
    cleanup_result.context("Failed to verify or clean file storage.")?;

    // Account-linked encrypted rooms are retained as archives while new sessions use the independent relay.
    let health = state.deployment_lock_health.clone();
    let archive = async {
        sqlx::query(
            "UPDATE rooms SET archived = true WHERE encryption_mode = 'end_to_end' AND NOT archived",
        )
        .execute(&state.pool)
        .await
        .context("Failed to archive legacy encrypted rooms.")?;
        Ok::<(), anyhow::Error>(())
    };
    tokio::select! {
        result = archive => result?,
        _ = health.wait_lost() => anyhow::bail!(
            "The account database deployment lock was lost during startup."
        ),
    }
    info!("Initialization completed.");

    Ok((state, log_system, deployment_lock))
}

// Refuse unrelated volumes before orphan cleanup can remove their contents.
async fn verify_file_storage(state: &ServerState) -> Result<()> {
    let identifier: String =
        sqlx::query_scalar("SELECT identifier::text FROM file_storage_identity")
            .fetch_one(&state.pool)
            .await?;
    let marker = state.files_directory.join(".baihua-storage");
    match fs::read_to_string(&marker).await {
        Ok(existing) => {
            anyhow::ensure!(
                existing == identifier,
                "File storage belongs to a different DB."
            );
            return Ok(());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let mut entries = fs::read_dir(&state.files_directory).await?;
    while let Some(entry) = entries.next_entry().await? {
        anyhow::ensure!(
            entry.path() == state.file_uploads_directory
                && entry.file_type().await?.is_dir()
                && fs::read_dir(entry.path())
                    .await?
                    .next_entry()
                    .await?
                    .is_none(),
            "Cannot initialize nonempty file storage without a matching DB marker."
        );
    }
    let has_files: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM stored_files)")
        .fetch_one(&state.pool)
        .await?;
    anyhow::ensure!(!has_files, "Missing file storage for existing DB records.");
    let mut file = fs::File::create_new(marker).await?;
    tokio::io::AsyncWriteExt::write_all(&mut file, identifier.as_bytes()).await?;
    file.sync_all().await?;
    Ok(())
}

async fn ensure_app_directories(app_directory: &Path) -> Result<()> {
    let directories = vec!["logs", "avatars", "files", "files/uploads"];

    for directory_name in directories {
        let directory_path = app_directory.join(directory_name);
        if !directory_path.exists() {
            fs::create_dir_all(&directory_path)
                .await
                .with_context(|| format!("Failed to create a directory:{directory_path:?}"))?;
            println!("Initialize: Create a directory: {directory_path:?}.");
        }
    }

    Ok(())
}

async fn load_or_create_profile(app_directory: &Path) -> Result<ServerConfiguration> {
    let profile_path = app_directory.join("config.toml");

    let mut configuration = if profile_path.exists() {
        let content = fs::read_to_string(&profile_path)
            .await
            .context("Failed to read the profile.")?;

        let configuration: ServerConfiguration =
            toml::from_str(&content).context("Failed to parse the profile.")?;

        println!("Initialize: Load the configuration from an existing profile.");

        configuration
    } else {
        let configuration = ServerConfiguration::default();
        let toml_content = ServerConfiguration::default_config_content();

        fs::write(&profile_path, toml_content)
            .await
            .context("Write to the profile failed.")?;

        println!("Initialize: Create a profile: {profile_path:?}.");

        configuration
    };

    // Allow the bind host to be overridden via environment variable so the
    // same binary works for local development (127.0.0.1) and containers
    // (0.0.0.0) without editing the config file.
    if let Ok(bind_host) = std::env::var("BIND_HOST") {
        configuration.web.host = bind_host;
    }

    Ok(configuration)
}
