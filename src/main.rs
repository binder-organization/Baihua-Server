// Baihua Server, by Gavin Zheng on January 1, 2026.

mod authenticate;
mod chat;
mod common;
mod console;
mod greet;
mod infrastructure;
mod middleware;
mod relay;
mod server;
mod user;
mod websocket;

#[cfg(test)]
#[path = "../tests/unit/rules.rs"]
mod rule_tests;

use anyhow::Result;
use infrastructure::config::ServerConfiguration;
use infrastructure::environment::Environment;
use infrastructure::initialize;
use middleware::rate_limit::SlidingWindowRateLimiter;
use sqlx::PgPool;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::{error, info};
use websocket::connection::ConnectionManager;

#[derive(Debug, Clone)]
pub struct Directory {
    pub app: PathBuf,
    pub log: PathBuf,
}

#[derive(Clone)]
pub struct ServerState {
    pub configuration: ServerConfiguration,
    pub pool: PgPool,
    pub(crate) session_retry_key: [u8; 32],
    pub(crate) previous_session_retry_key: Option<[u8; 32]>,
    pub(crate) invalid_account_password_hash: String,
    pub(crate) password_attempts: Arc<user::PasswordAttempts>,
    pub(crate) password_blocklist: Arc<HashSet<String>>,
    pub(crate) trusted_proxy_secret_digest: Option<[u8; 32]>,
    pub(crate) trusted_proxy_addresses: HashSet<IpAddr>,
    pub(crate) proxy_socket: Option<PathBuf>,
    pub environment: Environment,
    pub(crate) require_post_quantum_transport: bool,
    pub(crate) require_post_quantum_mail: bool,
    pub(crate) vault_transit: Option<chat::managed::VaultTransit>,
    pub(crate) mail_access_token_path: String,
    pub connection_manager: Arc<ConnectionManager>,
    pub avatars_directory: PathBuf,
    pub files_directory: PathBuf,
    pub file_uploads_directory: PathBuf,
    pub active_file_uploads: Arc<std::sync::Mutex<HashMap<uuid::Uuid, u32>>>,
    pub(crate) upload_resource_budget: Arc<std::sync::Mutex<chat::file::UploadResourceBudget>>,
    pub(crate) download_slots: Arc<tokio::sync::Semaphore>,
    pub(crate) download_bandwidth_schedule: Arc<tokio::sync::Mutex<tokio::time::Instant>>,
    pub(crate) session_refresh_rate_limiter: Arc<SlidingWindowRateLimiter<uuid::Uuid>>,
    pub(crate) refresh_rate_limiter: Arc<SlidingWindowRateLimiter>,
    pub(crate) login_rate_limiter: Arc<SlidingWindowRateLimiter>,
    pub(crate) register_rate_limiter: Arc<SlidingWindowRateLimiter>,
    pub(crate) shutting_down: Arc<AtomicBool>,
    // Set when the console requests a restart; main re-executes the binary
    // once the graceful shutdown and the log flush have completed.
    pub(crate) restart_requested: Arc<AtomicBool>,
    // Captured during initialization so the console can report uptime.
    pub(crate) started_at: std::time::Instant,
    // Flipped by the dedicated deployment lock connection probe.
    pub(crate) deployment_lock_health: Arc<infrastructure::deployment_lock::DeploymentLockHealth>,
}

#[tokio::main]
async fn main() -> Result<()> {
    if std::env::args().any(|argument| argument == "--anonymous-relay") {
        return relay::run().await;
    }
    // Determine the production/development environment.
    let environment = Environment::from_environment();

    if environment.is_development() {
        let _ = dotenvy::dotenv();
    }

    println!(
        "Baihua Server - v{} ({}) by Gavin Zheng",
        env!("CARGO_PKG_VERSION"),
        if environment.is_production() {
            "production"
        } else {
            "development"
        }
    );

    println!(
        "Baihua is an open-source software distributed under the Apache License, Version 2.0."
    );
    println!("No more war, Peace is our dream.");

    // Initialize the server.
    let (state, log_system, deployment_lock) = match initialize::initialize(environment).await {
        Ok(initialized) => initialized,
        Err(error) => {
            eprintln!("\x1b[31mInitialize Error:\x1b[0m Server initialization failed: {error}");
            return Err(error);
        }
    };

    if let Some(argument) = std::env::args().nth(1)
        && argument == "--rewrap-managed-keys"
    {
        let version = std::env::args()
            .nth(2)
            .ok_or_else(|| anyhow::anyhow!("A Vault key version is required."))?
            .parse::<u32>()?;
        anyhow::ensure!(version > 0, "Vault key version must be positive.");
        let health = state.deployment_lock_health.clone();
        let rewrap = chat::key_rotation::rewrap(&state, version);
        tokio::pin!(rewrap);
        tokio::select! {
            result = &mut rewrap => result?,
            _ = health.wait_lost() => anyhow::bail!(
                "The account database deployment lock was lost during managed key rewrapping."
            ),
        }
        return Ok(());
    }

    let infrastructure::log::LogSystem {
        guard: log_guard,
        filter_handle,
    } = log_system;

    info!(
        "Server address: {}:{}.",
        state.configuration.web.host, state.configuration.web.port
    );

    // server.rs receives notification for graceful shutdown.
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    let mut server_handle = if state.environment.is_development() {
        let (command_tx, command_rx) = tokio::sync::mpsc::channel::<console::CommandType>(32);
        tokio::spawn(console::console(command_tx, state.clone(), filter_handle));
        tokio::spawn(server::server(Some(command_rx), shutdown_rx, state.clone()))
    } else {
        tokio::spawn(server::server(None, shutdown_rx, state.clone()))
    };

    let authentication_cleanup =
        tokio::spawn(user::cleanup_expired_authentication_records(state.clone()));

    let lock_health = state.deployment_lock_health.clone();
    let lock_lost = lock_health.wait_lost();
    tokio::pin!(lock_lost);
    let (shutdown_reason, exit_code) = tokio::select! {
        _ = &mut lock_lost => {
            error!("The account database deployment lock was lost. Stopping the server.");
            state.shutting_down.store(true, Ordering::SeqCst);
            state.connection_manager.initiate_shutdown();
            let _ = shutdown_tx.send(());
            ("Lost the account database deployment lock.", 1)
        }
        _ = shutdown_signal() => {
            state.shutting_down.store(true, Ordering::SeqCst);
            let _ = shutdown_tx.send(());
            ("Received shutdown signal.", 0)
        }
        result = &mut server_handle => {
            match result {
                Ok(Ok(())) => ("Server completed.", 0),
                // Server returned an error.
                Ok(Err(error)) => {
                    error!("Server task failed: {error}");
                    ("Server task failed.", 1)
                }
                // Server panicked.
                Err(error) => {
                    error!("Server task panicked: {error}");
                    ("Server task panicked.", 1)
                }
            }
        }
    };

    if exit_code != 0
        && state.deployment_lock_health.is_lost()
        && !server_handle.is_finished()
        && tokio::time::timeout(tokio::time::Duration::from_secs(5), &mut server_handle)
            .await
            .is_err()
    {
        error!("The server did not stop within the lock loss deadline. Exiting immediately.");
        drop(log_guard);
        std::process::exit(1);
    } else if !server_handle.is_finished() {
        let _ = server_handle.await;
    }

    authentication_cleanup.abort();
    info!("Shutting down: {shutdown_reason}");

    info!("Saving log.");
    drop(log_guard);
    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

    // The replacement process reads the configuration from disk again, so the
    // restart must wait for the graceful shutdown and the log flush.
    if exit_code == 0 && state.restart_requested.load(Ordering::SeqCst) {
        println!("Restarting Baihua Server.");
        deployment_lock.release().await;
        restart_process();
    }

    println!("Goodbye!");

    if exit_code != 0 {
        std::process::exit(exit_code);
    }

    Ok(())
}

// Replaces the current process with a fresh copy of the same executable,
// forwarding every command line argument.
fn restart_process() {
    let executable = match std::env::current_exe() {
        Ok(executable) => executable,
        Err(error) => {
            eprintln!("Restart failed: cannot determine the executable path: {error}.");
            std::process::exit(1);
        }
    };
    let arguments: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // exec only returns when it fails to replace the process image.
        let error = std::process::Command::new(executable)
            .args(arguments)
            .exec();
        eprintln!("Restart failed: {error}.");
        std::process::exit(1);
    }

    // Windows has no exec, so start a child process and leave. The listener
    // already closed during the graceful shutdown, and this process exits
    // immediately, so the child can bind the port.
    #[cfg(not(unix))]
    {
        match std::process::Command::new(executable)
            .args(arguments)
            .spawn()
        {
            Ok(_) => std::process::exit(0),
            Err(error) => {
                eprintln!("Restart failed: {error}.");
                std::process::exit(1);
            }
        }
    }
}

// Waits for either SIGINT or SIGTERM (UNIX) or Ctrl-C (Windows).
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigint = signal(SignalKind::interrupt()).expect("Failed to set up SIGINT handler.");
        let mut sigterm =
            signal(SignalKind::terminate()).expect("Failed to set up SIGTERM handler.");

        tokio::select! {
            _ = sigint.recv() => {}
            _ = sigterm.recv() => {}
        }
    }

    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c()
            .await
            .expect("Failed to listen for Ctrl-C.");
    }
}
