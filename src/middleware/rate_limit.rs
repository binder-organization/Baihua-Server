use crate::ServerState;
use crate::common::error::ErrorResponse;
use axum::extract::ConnectInfo;
use axum::{
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::RwLock;

struct RateLimitState<Key> {
    entries: HashMap<Key, Vec<Instant>>,
    last_sweep: Instant,
}

pub(crate) struct SlidingWindowRateLimiter<Key = IpAddr> {
    max_requests: u32,
    window_secs: u64,
    inner: RwLock<RateLimitState<Key>>,
}

impl<Key: Eq + std::hash::Hash + Copy + Ord> SlidingWindowRateLimiter<Key> {
    pub fn new(max_requests: u32, window_secs: u64) -> Self {
        Self {
            max_requests,
            window_secs,
            inner: RwLock::new(RateLimitState {
                entries: HashMap::new(),
                last_sweep: Instant::now(),
            }),
        }
    }

    // Returns true if the request should be allowed, false if rate limited.
    pub(crate) async fn allow(&self, identifier: Key) -> bool {
        let mut state = self.inner.write().await;
        let now = Instant::now();
        let window = std::time::Duration::from_secs(self.window_secs);

        // Sweep the whole map once per window to evict IPs that have gone
        // quiet. Without this, each distinct client IP would leave a permanent
        // entry and the map would grow without bound over time.
        if now.duration_since(state.last_sweep) >= window {
            state.entries.retain(|_, timestamps| {
                timestamps.retain(|&timestamp| now.duration_since(timestamp) < window);
                !timestamps.is_empty()
            });
            state.last_sweep = now;
        }

        let entries = state.entries.entry(identifier).or_default();

        // Prune timestamps outside the window.
        entries.retain(|&timestamp| now.duration_since(timestamp) < window);

        if entries.len() >= self.max_requests as usize {
            return false;
        }

        entries.push(now);
        true
    }
}

impl SlidingWindowRateLimiter {
    // Maximum number of requests one address may send per window.
    pub(crate) fn max_requests(&self) -> u32 {
        self.max_requests
    }

    // Length of the sliding window in seconds.
    pub(crate) fn window_secs(&self) -> u64 {
        self.window_secs
    }

    // Returns every tracked address with the number of requests still counted
    // inside the current window, ordered from most to least used.
    pub(crate) async fn snapshot(&self) -> Vec<(IpAddr, usize)> {
        let state = self.inner.read().await;
        let now = Instant::now();
        let window = std::time::Duration::from_secs(self.window_secs);
        let mut records: Vec<(IpAddr, usize)> = state
            .entries
            .iter()
            .filter_map(|(ip, timestamps)| {
                let used = timestamps
                    .iter()
                    .filter(|timestamp| now.duration_since(**timestamp) < window)
                    .count();
                (used > 0).then_some((*ip, used))
            })
            .collect();
        records.sort_by_key(|(ip, used)| (std::cmp::Reverse(*used), *ip));
        records
    }

    // Drops the recorded requests for one address, or for every address when
    // no address is given.
    pub(crate) async fn clear(&self, ip: Option<IpAddr>) {
        let mut state = self.inner.write().await;
        match ip {
            Some(ip) => {
                state.entries.remove(&ip);
            }
            None => state.entries.clear(),
        }
    }
}

fn extract_client_ip(
    request: &Request,
    trusted_proxy_addresses: &HashSet<IpAddr>,
    trusted_proxy_secret_digest: Option<&[u8; 32]>,
) -> Result<IpAddr, ErrorResponse> {
    if request
        .extensions()
        .get::<ConnectInfo<crate::server::LocalProxyConnection>>()
        .is_some()
    {
        return super::encrypted_transport::authenticate_proxy_secret(
            request,
            trusted_proxy_secret_digest,
        )
        .then(|| {
            request
                .headers()
                .get("x-real-ip")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse().ok())
        })
        .flatten()
        .ok_or_else(|| ErrorResponse::BadRequest("Client address unavailable.".to_string()));
    }
    let peer_address = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|connection| connection.0.ip())
        .ok_or_else(|| ErrorResponse::InternalError("Client address unavailable.".to_string()))?;

    if super::encrypted_transport::is_trusted_proxy(
        request,
        peer_address,
        trusted_proxy_addresses,
        trusted_proxy_secret_digest,
    ) && let Some(client_address) = request
        .headers()
        .get("x-real-ip")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
    {
        return Ok(client_address);
    }

    Ok(peer_address)
}

#[derive(Clone, Copy)]
pub(crate) struct ClientAddress(pub(crate) IpAddr);

pub async fn rate_limit_login(
    state: State<Arc<ServerState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let client_address = match extract_client_ip(
        &request,
        &state.trusted_proxy_addresses,
        state.trusted_proxy_secret_digest.as_ref(),
    ) {
        Ok(client_address) => client_address,
        Err(error) => return error.into_response(),
    };
    if !state.login_rate_limiter.allow(client_address).await {
        tracing::warn!(%client_address, "Login address rate limit reached.");
        return ErrorResponse::TooManyRequests(
            "Too many login attempts. Please try again later.".to_string(),
        )
        .into_response();
    }

    request
        .extensions_mut()
        .insert(ClientAddress(client_address));
    next.run(request).await
}

pub async fn rate_limit_refresh(
    state: State<Arc<ServerState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let client_address = match extract_client_ip(
        &request,
        &state.trusted_proxy_addresses,
        state.trusted_proxy_secret_digest.as_ref(),
    ) {
        Ok(client_address) => client_address,
        Err(error) => return error.into_response(),
    };
    if !state.refresh_rate_limiter.allow(client_address).await {
        tracing::warn!(%client_address, "Refresh address rate limit reached.");
        return ErrorResponse::TooManyRequests(
            "Too many refresh attempts. Please try again later.".to_string(),
        )
        .into_response();
    }

    request
        .extensions_mut()
        .insert(ClientAddress(client_address));
    next.run(request).await
}

pub async fn rate_limit_register(
    state: State<Arc<ServerState>>,
    request: Request,
    next: Next,
) -> Response {
    let client_address = match extract_client_ip(
        &request,
        &state.trusted_proxy_addresses,
        state.trusted_proxy_secret_digest.as_ref(),
    ) {
        Ok(client_address) => client_address,
        Err(error) => return error.into_response(),
    };
    if !state.register_rate_limiter.allow(client_address).await {
        return ErrorResponse::TooManyRequests(
            "Too many registration attempts. Please try again later.".to_string(),
        )
        .into_response();
    }

    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::{SlidingWindowRateLimiter, extract_client_ip};
    use axum::body::Body;
    use axum::extract::{ConnectInfo, Request};
    use axum::http::HeaderValue;
    use sha2::{Digest, Sha256};
    use std::collections::HashSet;
    use std::net::{IpAddr, SocketAddr};

    #[test]
    fn direct_connections_ignore_forwarded_address_headers() {
        let peer_address: SocketAddr = "192.0.2.10:2424".parse().expect("Valid peer address.");
        let mut request = Request::new(Body::empty());
        request.extensions_mut().insert(ConnectInfo(peer_address));
        request
            .headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_static("198.51.100.11"));
        request
            .headers_mut()
            .insert("x-real-ip", HeaderValue::from_static("198.51.100.12"));
        request.headers_mut().insert(
            "x-baihua-proxy-secret",
            HeaderValue::from_static("known-test-proxy-secret"),
        );
        let secret_digest: [u8; 32] = Sha256::digest(b"known-test-proxy-secret").into();

        assert_eq!(
            extract_client_ip(&request, &HashSet::new(), Some(&secret_digest))
                .expect("Peer address must be available."),
            peer_address.ip()
        );
    }

    #[test]
    fn trusted_proxy_requires_matching_secret_before_using_reported_address() {
        let peer_address: SocketAddr = "192.0.2.10:2424".parse().expect("Valid peer address.");
        let mut request = Request::new(Body::empty());
        request.extensions_mut().insert(ConnectInfo(peer_address));
        request
            .headers_mut()
            .insert("x-real-ip", HeaderValue::from_static("198.51.100.12"));
        let trusted_addresses = HashSet::from([peer_address.ip()]);
        let secret_digest: [u8; 32] = Sha256::digest(b"known-test-proxy-secret").into();

        assert_eq!(
            extract_client_ip(&request, &trusted_addresses, Some(&secret_digest))
                .expect("Peer address must be available."),
            peer_address.ip()
        );

        request.headers_mut().insert(
            "x-baihua-proxy-secret",
            HeaderValue::from_static("known-test-proxy-secret"),
        );
        assert_eq!(
            extract_client_ip(&request, &trusted_addresses, Some(&secret_digest))
                .expect("Trusted proxy address must be available."),
            "198.51.100.12"
                .parse::<IpAddr>()
                .expect("Valid client address.")
        );
    }

    #[tokio::test]
    async fn snapshot_counts_the_requests_inside_the_window() {
        let limiter = SlidingWindowRateLimiter::new(3, 60);
        let first_address: IpAddr = "192.0.2.1"
            .parse()
            .expect("The literal address must parse.");
        let second_address: IpAddr = "192.0.2.2"
            .parse()
            .expect("The literal address must parse.");

        assert!(limiter.allow(first_address).await);
        assert!(limiter.allow(first_address).await);
        assert!(limiter.allow(second_address).await);

        assert_eq!(
            limiter.snapshot().await,
            vec![(first_address, 2), (second_address, 1)]
        );
    }

    #[tokio::test]
    async fn clear_removes_one_address_and_keeps_the_others() {
        let limiter = SlidingWindowRateLimiter::new(3, 60);
        let blocked_address: IpAddr = "192.0.2.1"
            .parse()
            .expect("The literal address must parse.");
        let other_address: IpAddr = "192.0.2.2"
            .parse()
            .expect("The literal address must parse.");
        limiter.allow(blocked_address).await;
        limiter.allow(other_address).await;

        limiter.clear(Some(blocked_address)).await;
        assert_eq!(limiter.snapshot().await, vec![(other_address, 1)]);

        limiter.clear(None).await;
        assert!(limiter.snapshot().await.is_empty());
    }
}
