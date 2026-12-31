use sqlx::PgConnection;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::common::error::ErrorResponse;

// The lock connection is separate from the business pool; only its own
// round trip can prove that the session-level advisory lock is still held.
const DEFAULT_PROBE_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub struct DeploymentLockHealth {
    lost: AtomicBool,
    lost_notice: Notify,
}

impl DeploymentLockHealth {
    fn new() -> Self {
        Self {
            lost: AtomicBool::new(false),
            lost_notice: Notify::new(),
        }
    }

    pub fn is_lost(&self) -> bool {
        self.lost.load(Ordering::SeqCst)
    }

    fn mark_lost(&self) {
        self.lost.store(true, Ordering::SeqCst);
        self.lost_notice.notify_waiters();
    }

    // Resolves once, after the dedicated lock connection has failed a probe.
    pub async fn wait_lost(&self) {
        loop {
            let notice = self.lost_notice.notified();
            if self.is_lost() {
                return;
            }
            notice.await;
            if self.is_lost() {
                return;
            }
        }
    }
}

pub struct DeploymentLock {
    health: Arc<DeploymentLockHealth>,
    probe: JoinHandle<()>,
}

impl DeploymentLock {
    pub fn start(connection: PgConnection) -> Self {
        let health = Arc::new(DeploymentLockHealth::new());
        let probe_health = health.clone();
        let probe = tokio::spawn(async move {
            probe_connection(connection, probe_health).await;
        });
        info!(
            "Deployment lock probe interval: {:.3}s; timeout: {:.3}s.",
            DEFAULT_PROBE_INTERVAL.as_secs_f64(),
            DEFAULT_PROBE_TIMEOUT.as_secs_f64()
        );
        Self { health, probe }
    }

    pub fn health(&self) -> Arc<DeploymentLockHealth> {
        self.health.clone()
    }

    // Stop probing and release the session advisory lock with the connection.
    pub async fn release(self) {
        self.probe.abort();
        let _ = self.probe.await;
    }
}

// File mutations run inside the transaction that records their references.
// Taking the ownership row lock before touching the filesystem makes a takeover
// wait until this transaction finishes instead of racing its database writes.
pub async fn require_deployment_ownership(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<(), ErrorResponse> {
    let owned: Option<bool> = sqlx::query_scalar(
        "SELECT current_setting('baihua.deployment_owner', true) = owner_token::text
         FROM deployment_ownership
         WHERE singleton
         FOR SHARE",
    )
    .fetch_optional(&mut **transaction)
    .await?;
    if owned != Some(true) {
        return Err(ErrorResponse::ServiceUnavailable(
            "The server no longer owns this account database. Retry after restart.".to_string(),
        ));
    }
    Ok(())
}

async fn probe_connection(mut connection: PgConnection, health: Arc<DeploymentLockHealth>) {
    let mut interval = tokio::time::interval_at(
        tokio::time::Instant::now() + DEFAULT_PROBE_INTERVAL,
        DEFAULT_PROBE_INTERVAL,
    );
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        let started = Instant::now();
        let probe = tokio::time::timeout(
            DEFAULT_PROBE_TIMEOUT,
            sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&mut connection),
        )
        .await;
        let failure = match probe {
            Ok(Ok(_)) => continue,
            Ok(Err(error)) => error.to_string(),
            Err(_) => "probe timed out".to_string(),
        };
        warn!(
            probe_interval_seconds = DEFAULT_PROBE_INTERVAL.as_secs_f64(),
            failure_time = %chrono::Utc::now(),
            elapsed_milliseconds = started.elapsed().as_millis(),
            "The account database deployment lock connection failed: {failure}. Stopping writes."
        );
        health.mark_lost();
        return;
    }
}
