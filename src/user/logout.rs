use crate::ServerState;
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::middleware::authenticate::AuthenticatedUser;
use axum::Extension;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use std::sync::Arc;
use tracing::info;

// Account-wide revocation closes all sessions while retaining login devices.
pub async fn logout(
    State(state): State<Arc<ServerState>>,
    Extension(auth_user): Extension<AuthenticatedUser>,
) -> Result<Response, ErrorResponse> {
    let mut transaction = state.pool.begin().await?;
    super::session::lock_account_session(&mut transaction, &auth_user).await?;
    sqlx::query("UPDATE users SET token_version = token_version + 1 WHERE id = $1")
        .bind(auth_user.user_id)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;

    state
        .connection_manager
        .revoke_user_connections(auth_user.user_id);

    info!("User {} logged out of all devices.", auth_user.user_id);

    let response = StandardResponse::success(
        StatusCode::OK,
        "Logged out successfully.".to_string(),
        json!(null),
    )
    .into_response();
    Ok(if auth_user.credential_transport == "browser" {
        super::session::clear_session_cookies(response)
    } else {
        response
    })
}
