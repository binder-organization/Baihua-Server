use crate::common::error::ErrorResponse;
use chrono::{DateTime, Utc};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use tracing::warn;
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub iat: i64,
    pub exp: i64,
    pub token_version: i64,
    pub session_id: Uuid,
}

pub(crate) fn generate_token(
    secret: &str,
    user_identifier: Uuid,
    token_version: i64,
    session_identifier: Uuid,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
) -> Result<String, ErrorResponse> {
    let claims = Claims {
        sub: user_identifier.to_string(),
        iat: created_at.timestamp(),
        exp: expires_at.timestamp(),
        token_version,
        session_id: session_identifier,
    };

    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_ref()),
    )
    .map_err(|error| {
        warn!("Error generating token: {:?}.", error);
        ErrorResponse::InternalError(format!("Failed to generate token: {}.", error))
    })
}

pub fn validate_token(token: &str, secret: &str) -> Result<Claims, ErrorResponse> {
    decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_ref()),
        &Validation::new(Algorithm::HS256),
    )
    .map(|token_data| token_data.claims)
    .map_err(|error| {
        warn!("Token validation failed: {}.", error);
        ErrorResponse::Authentication("Invalid or expired token.".to_string())
    })
}

pub fn extract_token_from_header(auth_header: &str) -> Result<&str, ErrorResponse> {
    if auth_header.is_empty() {
        return Err(ErrorResponse::Authentication(
            "Authorization header is missing.".to_string(),
        ));
    }

    if !auth_header.starts_with("Bearer ") {
        return Err(ErrorResponse::Authentication(
            "Authorization header must start with 'Bearer '.".to_string(),
        ));
    }

    let token = auth_header.trim_start_matches("Bearer ");
    if token.is_empty() {
        return Err(ErrorResponse::Authentication(
            "Token is missing in Authorization header.".to_string(),
        ));
    }

    Ok(token)
}
