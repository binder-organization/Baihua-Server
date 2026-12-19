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
    authenticate_proxy_secret(request, expected_digest)
}

pub(super) fn authenticate_proxy_secret(
    request: &Request,
    expected_digest: Option<&[u8; 32]>,
) -> bool {
    let (Some(expected_digest), Some(secret)) = (
        expected_digest,
        request.headers().get("x-baihua-proxy-secret"),
    ) else {
        return false;
    };

    let received_digest: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
    aws_lc_rs::constant_time::verify_slices_are_equal(&received_digest, expected_digest).is_ok()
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

    let protocol_is_encrypted = request
        .headers()
        .get("x-forwarded-proto")
        .is_some_and(|protocol| protocol == "https");
    let unix_origin = request
        .extensions()
        .get::<ConnectInfo<crate::server::LocalProxyConnection>>()
        .is_some();
    let proxy_is_trusted = if unix_origin {
        authenticate_proxy_secret(&request, state.trusted_proxy_secret_digest.as_ref())
    } else {
        request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .is_some_and(|peer| {
                is_trusted_proxy(
                    &request,
                    peer.0.ip(),
                    &state.trusted_proxy_addresses,
                    state.trusted_proxy_secret_digest.as_ref(),
                )
            })
    };
    let strict_transport_verified = unix_origin
        && request
            .headers()
            .get("x-baihua-post-quantum")
            .is_some_and(|policy| policy == "required");
    if protocol_is_encrypted
        && proxy_is_trusted
        && (!state.require_post_quantum_transport || strict_transport_verified)
    {
        return next.run(request).await;
    }

    ErrorResponse::BadRequest("An encrypted client connection is required.".to_string())
        .into_response()
}
