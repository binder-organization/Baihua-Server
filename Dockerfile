# =============================================================================
# Baihua Server - Production Docker Image
# =============================================================================
# Build:   docker build -t baihua-server .
# Run:     docker run -e BAIHUA_SESSION_RETRY_ENCRYPTION_KEY=... -e POSTGRES_HOST=database ... baihua-server
# Compose: docker compose --profile production up -d
#
# Multi-platform build (e.g. build AMD64 on ARM Mac):
#   docker buildx build --platform linux/amd64 -t baihua-server .
# =============================================================================

# Stage 1: Build ---------------------------------------------------------------
FROM rust:1.100.1-slim-bookworm AS builder
WORKDIR /app

# Install build-time system dependencies
#   CMake and a C++ compiler build the AWS-LC provider.
#   OpenSSL development headers and pkg-config support the DB client.
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake g++ libssl-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
RUN mkdir src \
    && printf 'fn main() {}\n' > src/main.rs \
    && cargo build --release --locked

COPY src/ src/
COPY migrations/ migrations/
RUN touch src/main.rs && cargo build --release --locked

# Stage 2: Runtime ------------------------------------------------------------
FROM debian:bookworm-slim
WORKDIR /app

# Create a non-root user for running the server process.
# Security: reduces blast radius of potential container escapes.
RUN groupadd -r baihua && useradd -r -g baihua -d /app -s /sbin/nologin baihua

# Install runtime system dependencies
#   ca-certificates — TLS verification for outbound HTTPS (GitHub API, etc.)
#   curl            — HEALTHCHECK probe
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl gosu \
    && rm -rf /var/lib/apt/lists/*

# Binary
COPY --from=builder /app/target/release/baihua-server .
# SQL migrations — loaded at startup by sqlx::migrate::Migrator
# (looks for ./migrations/ relative to the binary in production mode)
COPY --from=builder /app/migrations/ migrations/
COPY --chmod=755 deploy/entrypoint.sh /usr/local/bin/baihua-entrypoint

# Pre-create the app data directory. The server auto-generates a
# production-ready config.toml on first startup via load_or_create_profile().
RUN mkdir -p /app/.baihua/logs /app/.baihua/avatars \
    && chown -R baihua:baihua /app

EXPOSE 2424

# ---------------------------------------------------------------------------
# HEALTHCHECK
# Verifies both the server process AND database connectivity.
# /greet (src/greet.rs) executes "SELECT 1" against PostgreSQL.
#
# Note: startup order is gated by docker-compose (database → service_healthy → server).
# For standalone runs, ensure the database is reachable before this container starts.
# ---------------------------------------------------------------------------
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD if [ -n "${BAIHUA_PROXY_SOCKET:-}" ]; then curl -f --unix-socket "$BAIHUA_PROXY_SOCKET" http://localhost/greet; elif [ -n "${BAIHUA_RELAY_PROXY_SOCKET:-}" ]; then curl -f --unix-socket "$BAIHUA_RELAY_PROXY_SOCKET" http://localhost/health; else curl -f http://localhost:2424/greet; fi

# ---------------------------------------------------------------------------
# REQUIRED RUNTIME ENVIRONMENT VARIABLES
# None of these are set in the image — they MUST be provided at runtime:
#
#   BAIHUA_ENV        Set "production" for production mode (JSON logs, no console)
#   BAIHUA_SESSION_RETRY_ENCRYPTION_KEY        64 random hexadecimal characters. MANDATORY in production.
#   POSTGRES_USER     Database user
#   POSTGRES_PASSWORD Database password
#   POSTGRES_HOST     Database hostname (use "database" when running with docker-compose)
#   POSTGRES_PORT     Database port (use "5432" in container networks)
#   POSTGRES_DB       Database name
#
# See .env.example for defaults and docker-compose.yml for production setup.
# ---------------------------------------------------------------------------
ENTRYPOINT ["baihua-entrypoint"]
CMD ["./baihua-server"]
