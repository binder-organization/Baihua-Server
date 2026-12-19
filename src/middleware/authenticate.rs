use crate::ServerState;
use crate::authenticate::{authenticate_token, extract_token_from_header};
use crate::common::error::ErrorResponse;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::{extract::Request, middleware::Next, response::Response};
use std::sync::Arc;

pub use crate::authenticate::AuthenticatedUser;

pub async fn authenticate(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    mut request: Request,
    next: Next,
) -> Result<Response, ErrorResponse> {
    if headers.get_all("authorization").iter().count() != 1 {
        return Err(ErrorResponse::Credential("ACCESS_TOKEN_INVALID"));
    }
    let header = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .ok_or(ErrorResponse::Credential("ACCESS_TOKEN_INVALID"))?;
    let user = authenticate_token(&state.pool, extract_token_from_header(header)?, None).await?;
    request.extensions_mut().insert(user);
    Ok(next.run(request).await)
}
