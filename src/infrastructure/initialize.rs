use crate::Directory;
use crate::ServerState;
use crate::infrastructure::config::ServerConfiguration;
use crate::infrastructure::database::get_pool;
use crate::infrastructure::environment::Environment;
use crate::infrastructure::log::{self, LogSystem};
use crate::middleware::rate_limit::SlidingWindowRateLimiter;
use crate::websocket::connection::ConnectionManager;
use anyhow::{Context, Result, anyhow};
use dirs::home_dir;
use jsonwebtoken::crypto::{CryptoProvider, rust_crypto::DEFAULT_PROVIDER};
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

fn validate_token_secret(secret: &str, environment: Environment) -> Result<()> {
    if secret.is_empty() {
        anyhow::bail!("JWT_SECRET cannot be empty.");
    }
    if environment.is_production()
        && (secret.len() < 32
            || secret.trim() != secret
            || secret.starts_with("replace-")
            || secret.bytes().all(|byte| byte == secret.as_bytes()[0]))
    {
        anyhow::bail!(
            "JWT_SECRET must be an independently generated random value of at least 32 bytes in production."
        );
    }
    Ok(())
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

pub async fn initialize(
    environment: Environment,
) -> Result<(ServerState, LogSystem, PgConnection)> {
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
    configuration.validate()?;
    let require_post_quantum_transport = read_switch("BAIHUA_REQUIRE_POST_QUANTUM_TRANSPORT")?;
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
        .map_err(|error| anyhow!("Failed to initialize logging system: {}.", error))?;

    let jwt_secret = environment
        .require_variable("JWT_SECRET", "default-jwt-secret-key")
        .context("Failed to load JWT secret.")?;
    validate_token_secret(&jwt_secret, environment)?;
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
    if environment.is_production()
        && !trusted_proxy_secret.is_empty()
        && jwt_secret == trusted_proxy_secret
    {
        anyhow::bail!("Token and trusted proxy secrets must be independently generated.");
    }
    if require_post_quantum_transport
        && (!is_hexadecimal_secret(&jwt_secret)
            || !is_hexadecimal_secret(&trusted_proxy_secret)
            || jwt_secret.eq_ignore_ascii_case(&trusted_proxy_secret))
    {
        anyhow::bail!(
            "Post-quantum deployment requires independently generated 32-byte hexadecimal token and proxy secrets."
        );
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

    let pool = get_pool(
        environment,
        &configuration.database,
        require_post_quantum_transport,
    )
    .await?;

    // File cleanup and offline key maintenance require exclusive access to this account DB.
    let mut deployment_lock = PgConnection::connect_with(&pool.connect_options())
        .await
        .context("Failed to connect for the deployment lock.")?;
    let acquired: bool = sqlx::query_scalar(
        "SELECT pg_try_advisory_lock(hashtextextended('baihua-account-deployment', 0))",
    )
    .fetch_one(&mut deployment_lock)
    .await?;
    anyhow::ensure!(
        acquired,
        "Another account server or maintenance operation is using this DB."
    );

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

    let migrator = sqlx::migrate::Migrator::new(migrations_path)
        .await
        .context("Failed to load migrations.")?;

    migrator
        .run(&pool)
        .await
        .context("Failed to run migrations.")?;

    info!("Database initialized.");
    if require_post_quantum_transport && allow_traditional_mail {
        tracing::warn!("The operator enabled the traditional encrypted mail transport exception.");
    }

    CryptoProvider::install_default(&DEFAULT_PROVIDER)
        .expect("Failed to install the default crypto provider.");

    let invalid_account_password_hash =
        crate::user::hash_password("invalid-account-password".to_string().into())
            .await
            .context("Failed to prepare login password verification.")?;

    let login_rate_limiter = Arc::new(SlidingWindowRateLimiter::new(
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
        jwt_secret,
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
        register_rate_limiter,
        shutting_down: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        restart_requested: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        started_at: std::time::Instant::now(),
    };

    // Account-linked encrypted rooms are retained as archives while new sessions use the independent relay.
    sqlx::query(
        "UPDATE rooms SET archived = true WHERE encryption_mode = 'end_to_end' AND NOT archived",
    )
    .execute(&state.pool)
    .await
    .context("Failed to archive legacy encrypted rooms.")?;
    crate::chat::file::cleanup_pending_files(&state)
        .await
        .context("Failed to clean pending stored files.")?;

    info!("Initialization completed.");

    Ok((state, log_system, deployment_lock))
}

async fn ensure_app_directories(app_directory: &Path) -> Result<()> {
    let directories = vec!["logs", "avatars", "files", "files/uploads"];

    for directory_name in directories {
        let directory_path = app_directory.join(directory_name);
        if !directory_path.exists() {
            fs::create_dir_all(&directory_path)
                .await
                .with_context(|| format!("Failed to create a directory:{:?}", directory_path))?;
            println!("Initialize: Create a directory: {:?}.", directory_path);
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

        println!("Initialize: Create a profile: {:?}.", profile_path);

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

#[cfg(test)]
mod tests {
    use super::validate_token_secret;
    use crate::infrastructure::environment::Environment;

    #[test]
    fn production_token_secrets_reject_short_and_placeholder_values() {
        for secret in [
            "",
            "a",
            "default-jwt-secret-key",
            "replace-with-a-long-random-token-signing-secret",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            " 0123456789abcdef0123456789abcdef",
        ] {
            assert!(validate_token_secret(secret, Environment::Production).is_err());
        }
        let secret = "c8fb6240b1d9a7e3f06a529dc748e6b1";
        assert!(validate_token_secret(&secret[..31], Environment::Production).is_err());
        assert!(validate_token_secret(secret, Environment::Production).is_ok());
        assert!(validate_token_secret("development-only", Environment::Development).is_ok());
        assert!(validate_token_secret("", Environment::Development).is_err());
    }
}
