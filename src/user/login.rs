use crate::ServerState;
use crate::authenticate::jsonwebtoken::generate_token;
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::common::extractor::JsonBody;
use crate::user::{
    LoginIdentifier, UserLogin, find_user_with_password, hash_password, validate_password_length,
    verify_password,
};
use axum::extract::State;
use axum::http::StatusCode;
use serde_json::json;
use std::sync::Arc;
use tracing::info;

pub async fn login(
    State(state): State<Arc<ServerState>>,
    JsonBody(user_login): JsonBody<UserLogin>,
) -> Result<StandardResponse, ErrorResponse> {
    let identifier = match (
        user_login
            .username
            .as_deref()
            .filter(|value| !value.is_empty()),
        user_login
            .email
            .as_deref()
            .filter(|value| !value.is_empty()),
    ) {
        (Some(username), None) => LoginIdentifier::Username(username),
        (None, Some(email)) => LoginIdentifier::Email(email),
        (None, None) => {
            return Err(ErrorResponse::Validation(
                "username or email is required.".to_string(),
            ));
        }
        (Some(_), Some(_)) => {
            return Err(ErrorResponse::Validation(
                "Provide either username or email.".to_string(),
            ));
        }
    };
    validate_password_length(&user_login.password)?;
    let Some((user, password_hash)) = find_user_with_password(identifier, &state.pool).await?
    else {
        verify_password(
            user_login.password,
            state.invalid_account_password_hash.clone(),
        )
        .await?;
        return Err(ErrorResponse::Authentication(
            "Invalid login credentials.".to_string(),
        ));
    };

    if !verify_password(user_login.password.clone(), password_hash.clone()).await? {
        return Err(ErrorResponse::Authentication(
            "Invalid login credentials.".to_string(),
        ));
    }

    if !user.is_enabled {
        return Err(ErrorResponse::Authentication(
            "User account is disabled.".to_string(),
        ));
    }

    if user.email_verified_at.is_none() {
        return Err(ErrorResponse::Authentication(
            "Email address is not verified.".to_string(),
        ));
    }

    if !password_hash.starts_with("$argon2id$") {
        let upgraded_hash = hash_password(user_login.password).await?;
        // A concurrent password change must never be overwritten by a hash upgrade.
        sqlx::query(
            "UPDATE users SET password = $1 WHERE id = $2 AND password = $3 AND token_version = $4",
        )
        .bind(upgraded_hash)
        .bind(user.id)
        .bind(password_hash)
        .bind(user.token_version)
        .execute(&state.pool)
        .await?;
    }

    let token = generate_token(
        &state.jwt_secret,
        state.configuration.user.jsonwebtoken_expiration_hours,
        &user.id.to_string(),
        user.token_version,
    )
    .await?;

    info!(
        "User logged in: {}, id: {}.",
        user.username,
        user.id.to_string()
    );

    Ok(StandardResponse::success(
        StatusCode::OK,
        "User logged in successfully.".to_string(),
        json!({
            "token": token,
            "user": user,
        }),
    ))
}
