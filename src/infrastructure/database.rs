use crate::infrastructure::config::DatabaseConfiguration;
use crate::infrastructure::environment::Environment;
use anyhow::{Context, Result};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{Pool, Postgres};
use std::path::Path;

fn configure_transport(
    connection: PgConnectOptions,
    security: &str,
    trusted_root_certificate_path: &str,
) -> Result<PgConnectOptions> {
    let mode = match security {
        "disable" => PgSslMode::Disable,
        "require" => PgSslMode::Require,
        "verify-ca" => PgSslMode::VerifyCa,
        "verify-full" => PgSslMode::VerifyFull,
        _ => anyhow::bail!(
            "DB transport security must be disable, require, verify-ca, or verify-full."
        ),
    };
    let connection = connection.ssl_mode(mode);
    if trusted_root_certificate_path.is_empty() {
        Ok(connection)
    } else {
        Ok(connection.ssl_root_cert(trusted_root_certificate_path))
    }
}

pub async fn get_pool(
    environment: Environment,
    config: &DatabaseConfiguration,
    require_local_socket: bool,
    deployment_owner_token: Option<uuid::Uuid>,
) -> Result<Pool<Postgres>> {
    let user = environment.require_variable("POSTGRES_USER", "user")?;
    let password = environment.require_variable("POSTGRES_PASSWORD", "password")?;
    let database = environment.variable_or("POSTGRES_DB", "baihua");
    let port = environment
        .variable_or("POSTGRES_PORT", "2423")
        .parse()
        .context("Invalid DB port.")?;

    let connection = PgConnectOptions::new_without_pgpass()
        .username(&user)
        .password(&password)
        .database(&database)
        .port(port);
    let connection = match std::env::var("POSTGRES_SOCKET_DIRECTORY") {
        Ok(directory) if Path::new(&directory).is_absolute() => {
            connection.socket(directory).ssl_mode(PgSslMode::Disable)
        }
        Ok(_) => anyhow::bail!("POSTGRES_SOCKET_DIRECTORY must be an absolute directory."),
        Err(std::env::VarError::NotPresent) if !require_local_socket => {
            if environment.is_production() {
                match config.transport_security.as_str() {
                    "disable" => tracing::warn!(
                        "DB transport encryption is explicitly disabled. Use only a protected local network."
                    ),
                    "require" => tracing::warn!(
                        "DB transport is encrypted without server certificate verification. Prefer verify-full."
                    ),
                    "verify-ca" => tracing::warn!(
                        "DB transport does not verify the server hostname. Prefer verify-full."
                    ),
                    _ => {}
                }
            }
            configure_transport(
                connection.host(&environment.variable_or("POSTGRES_HOST", "localhost")),
                &config.transport_security,
                &config.trusted_root_certificate_path,
            )?
        }
        Err(_) => anyhow::bail!("A local DB socket is required for post-quantum deployment."),
    };
    let connection = match deployment_owner_token {
        Some(token) => connection.options([("baihua.deployment_owner", token.to_string())]),
        None => connection,
    };

    PgPoolOptions::new()
        .max_connections(config.max_connections)
        .min_connections(config.min_connections)
        .idle_timeout(std::time::Duration::from_secs(
            config.pool_idle_timeout_secs,
        ))
        .max_lifetime(std::time::Duration::from_secs(
            config.pool_max_lifetime_secs,
        ))
        .connect_with(connection)
        .await
        .context("Failed to connect to database.")
}

#[cfg(test)]
mod tests {
    use super::configure_transport;
    use sqlx::postgres::{PgConnectOptions, PgSslMode};

    #[test]
    fn database_transport_never_allows_automatic_plaintext_fallback() {
        for security in ["prefer", "allow", "", "verify-fuul"] {
            assert!(
                configure_transport(PgConnectOptions::new_without_pgpass(), security, "").is_err()
            );
        }
        for (security, expected) in [
            ("disable", PgSslMode::Disable),
            ("require", PgSslMode::Require),
            ("verify-ca", PgSslMode::VerifyCa),
            ("verify-full", PgSslMode::VerifyFull),
        ] {
            let connection =
                configure_transport(PgConnectOptions::new_without_pgpass(), security, "")
                    .expect("The explicit transport policy must be accepted.");
            assert_eq!(
                format!("{:?}", connection.get_ssl_mode()),
                format!("{expected:?}")
            );
        }
    }
}
