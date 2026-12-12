use crate::ServerState;
use crate::common::error::ErrorResponse;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

pub(crate) async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        ),
    );
    response
}

pub(crate) fn is_trusted_proxy(
    request: &Request,
    peer_address: IpAddr,
    trusted_addresses: &HashSet<IpAddr>,
    expected_digest: Option<&[u8; 32]>,
) -> bool {
    if !trusted_addresses.contains(&peer_address) {
        return false;
    }
    let (Some(expected_digest), Some(secret)) = (
        expected_digest,
        request.headers().get("x-baihua-proxy-secret"),
    ) else {
        return false;
    };

    let received_digest: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
    received_digest
        .iter()
        .zip(expected_digest)
        .fold(0_u8, |difference, (received, expected)| {
            difference | (received ^ expected)
        })
        == 0
}

pub async fn enforce_encrypted_transport(
    State(state): State<Arc<ServerState>>,
    request: Request,
    next: Next,
) -> Response {
    if request.uri().path() == "/greet"
        || !state.environment.is_production()
        || !state.configuration.web.require_encrypted_transport
    {
        return next.run(request).await;
    }

    if let Some(ConnectInfo(peer_address)) = request.extensions().get::<ConnectInfo<SocketAddr>>() {
        let protocol_is_encrypted = request
            .headers()
            .get("x-forwarded-proto")
            .is_some_and(|protocol| protocol == "https");
        let proxy_is_trusted = is_trusted_proxy(
            &request,
            peer_address.ip(),
            &state.trusted_proxy_addresses,
            state.trusted_proxy_secret_digest.as_ref(),
        );
        if protocol_is_encrypted
            && proxy_is_trusted
            && (!state.require_post_quantum_transport
                || request
                    .headers()
                    .get("x-baihua-post-quantum")
                    .is_some_and(|policy| policy == "required"))
        {
            return next.run(request).await;
        }
    }

    ErrorResponse::BadRequest("An encrypted client connection is required.".to_string())
        .into_response()
}
