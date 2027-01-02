use crate::ServerState;
use crate::console::CommandType;
use crate::greet::greet;
use crate::middleware;
use crate::websocket;
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::extract::connect_info::Connected;
use axum::routing::get;
use axum::serve::IncomingStream;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tracing::info;

pub async fn server(
    command_rx: Option<tokio::sync::mpsc::Receiver<CommandType>>,
    mut shutdown_rx: tokio::sync::oneshot::Receiver<()>,
    state: ServerState,
) -> Result<(), anyhow::Error> {
    let address = format!(
        "{}:{}",
        state.configuration.web.host, state.configuration.web.port
    );

    let proxy_socket = state.proxy_socket.clone();
    if let Some(path) = &proxy_socket {
        info!("Server using proxy socket {}.", path.display());
    } else {
        info!("Server running at {}.", &address);
    }

    let state = Arc::new(state);

    let app = Router::new()
        .route("/greet", get(greet))
        .route("/websocket", get(websocket::handler::ws_handler))
        .route(
            "/static/avatars/{filename}",
            axum::routing::get(crate::user::avatar::serve_avatar_file).route_layer(
                axum::middleware::from_fn_with_state(
                    state.clone(),
                    middleware::authenticate::authenticate,
                ),
            ),
        )
        .nest("/api/v1", api_v1(state.clone()))
        .layer(axum::middleware::from_fn(middleware::tracing::tracing))
        .layer(axum::middleware::from_fn(middleware::error::panic))
        .layer(axum::middleware::from_fn(middleware::error::not_found))
        .layer(axum::middleware::from_fn(
            middleware::error::method_not_allowed,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::error::payload_too_large,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::error::service_unavailable,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::encrypted_transport::enforce_encrypted_transport,
        ))
        .layer(DefaultBodyLimit::max(
            state.configuration.web.max_body_size as usize,
        ))
        .layer(axum::middleware::from_fn(
            middleware::encrypted_transport::security_headers,
        ))
        .with_state(state.clone());

    let worker_state = state.clone();

    // Shutdown triggered by main.rs (OS signal) or console command.
    let shutdown_handler = async move {
        // If no command channel exists (production), this future never resolves.
        let command_future = async {
            let mut rx = match command_rx {
                Some(rx) => rx,
                None => std::future::pending().await,
            };
            rx.recv().await
        };

        tokio::select! {
            _ = &mut shutdown_rx => {
                info!("Received OS shutdown signal.");
            }
            reason = command_future => {
                match reason {
                    Some(CommandType::Shutdown) => {
                        info!("Received shutdown command from console.");
                    }
                    Some(CommandType::Restart) => {
                        state.restart_requested.store(true, Ordering::SeqCst);
                        info!("Received restart command from console.");
                    }
                    None => {
                        info!("Command channel closed.");
                    }
                }
            }
        }

        state.connection_manager.initiate_shutdown();
    };

    // Start the server with graceful shutdown and proper error handling.
    let result = if let Some(path) = proxy_socket {
        let listener = bind_proxy_socket(&path).await?;
        let upgrade_worker = tokio::spawn(crate::chat::upgrade::worker(worker_state));
        let result = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<LocalProxyConnection>(),
        )
        .with_graceful_shutdown(shutdown_handler)
        .await;
        upgrade_worker.abort();
        let _ = tokio::fs::remove_file(path).await;
        result
    } else {
        let listener = TcpListener::bind(&address).await?;
        let upgrade_worker = tokio::spawn(crate::chat::upgrade::worker(worker_state));
        let result = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_handler)
        .await;
        upgrade_worker.abort();
        result
    };
    result?;

    info!("Server shut down.");
    Ok(())
}

#[derive(Clone)]
pub(crate) struct LocalProxyConnection;

impl Connected<IncomingStream<'_, UnixListener>> for LocalProxyConnection {
    fn connect_info(_stream: IncomingStream<'_, UnixListener>) -> Self {
        Self
    }
}

pub(crate) async fn bind_proxy_socket(path: &Path) -> anyhow::Result<UnixListener> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(metadata) => {
            anyhow::ensure!(
                metadata.file_type().is_socket(),
                "The proxy socket path is occupied."
            );
            match UnixStream::connect(path).await {
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                    tokio::fs::remove_file(path).await?;
                }
                _ => anyhow::bail!("The proxy socket is in use."),
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let listener = UnixListener::bind(path)?;
    tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660)).await?;
    Ok(listener)
}

fn api_v1(state: Arc<ServerState>) -> Router<Arc<ServerState>> {
    Router::new()
        .nest("/user", crate::user::router(state.clone()))
        .nest("/chat", crate::chat::router(state.clone()))
        .layer(axum::middleware::from_fn_with_state(
            state,
            middleware::error::request_timeout,
        ))
}
