use crate::ServerState;
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::middleware::validate::SensitiveJson;
use crate::user::{UserRegister, new_user};
use axum::extract::State;
use axum::http::StatusCode;
use serde_json::json;
use std::sync::Arc;

pub async fn register(
    State(state): State<Arc<ServerState>>,
    SensitiveJson(user): SensitiveJson<UserRegister>,
) -> Result<StandardResponse, ErrorResponse> {
    let user_created = new_user(user, &state.pool, &state.password_blocklist).await?;
    super::email_verification::send_verification(&state, user_created.id).await?;

    Ok(StandardResponse::success(
        StatusCode::CREATED,
        "User created. Verify your email address before logging in.".to_string(),
        json!({
            "user": user_created
        }),
    ))
}
