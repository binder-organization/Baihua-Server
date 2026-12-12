use crate::infrastructure::config::DatabaseConfiguration;
use crate::infrastructure::environment::Environment;
use anyhow::{Context, Result};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{Pool, Postgres};
use std::path::Path;

pub async fn get_pool(
    environment: Environment,
    config: &DatabaseConfiguration,
    require_local_socket: bool,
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
            connection.host(&environment.variable_or("POSTGRES_HOST", "localhost"))
        }
        Err(_) => anyhow::bail!("A local DB socket is required for post-quantum deployment."),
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
