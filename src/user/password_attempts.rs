use crate::common::error::ErrorResponse;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tracing::warn;

const MAXIMUM_TRACKED_IDENTIFIERS: usize = 32768;
const RETENTION: Duration = Duration::from_secs(15 * 60);
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(crate) struct PasswordAttempts {
    accounts: Mutex<AttemptCollection>,
    unknown_identifiers: Mutex<AttemptCollection>,
}

struct AttemptCollection {
    entries: HashMap<String, AttemptState>,
    last_sweep: Instant,
}

impl Default for AttemptCollection {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            last_sweep: Instant::now(),
        }
    }
}

struct AttemptState {
    failures: u32,
    active: bool,
    last_attempt: Instant,
    allowed_after: Instant,
}

pub(crate) struct PasswordAttempt<'a> {
    attempts: &'a Mutex<AttemptCollection>,
    identifier: String,
    completed: bool,
}

impl PasswordAttempts {
    pub(crate) fn begin(&self, identifier: String) -> Result<PasswordAttempt<'_>, ErrorResponse> {
        Self::begin_in(&self.accounts, identifier)
    }

    pub(crate) fn begin_unknown(
        &self,
        identifier: String,
    ) -> Result<PasswordAttempt<'_>, ErrorResponse> {
        Self::begin_in(&self.unknown_identifiers, identifier)
    }

    fn begin_in(
        entries: &Mutex<AttemptCollection>,
        identifier: String,
    ) -> Result<PasswordAttempt<'_>, ErrorResponse> {
        let now = Instant::now();
        let mut attempts = entries.lock().unwrap_or_else(|error| error.into_inner());
        if now.duration_since(attempts.last_sweep) >= SWEEP_INTERVAL {
            attempts.entries.retain(|_, state| {
                state.active || now.duration_since(state.last_attempt) < RETENTION
            });
            attempts.last_sweep = now;
        }
        if !attempts.entries.contains_key(&identifier)
            && attempts.entries.len() >= MAXIMUM_TRACKED_IDENTIFIERS
        {
            return Err(ErrorResponse::TooManyRequests(
                "Too many password attempts. Please try again later.".to_string(),
            ));
        }
        let state = attempts
            .entries
            .entry(identifier.clone())
            .or_insert(AttemptState {
                failures: 0,
                active: false,
                last_attempt: now,
                allowed_after: now,
            });
        if !state.active && now.duration_since(state.last_attempt) >= RETENTION {
            state.failures = 0;
            state.allowed_after = now;
        }
        if state.active || now < state.allowed_after {
            warn!("Password attempt limited.");
            return Err(ErrorResponse::TooManyRequests(
                "Too many password attempts. Please try again later.".to_string(),
            ));
        }
        state.active = true;
        state.last_attempt = now;
        Ok(PasswordAttempt {
            attempts: entries,
            identifier,
            completed: false,
        })
    }
}

impl AttemptState {
    fn record_failure(&mut self) {
        let now = Instant::now();
        self.active = false;
        self.last_attempt = now;
        self.failures = self.failures.saturating_add(1);
        if self.failures >= 5 {
            self.allowed_after = now + Duration::from_secs(1_u64 << (self.failures - 5).min(6));
        }
    }
}

impl PasswordAttempt<'_> {
    pub(crate) fn complete(mut self, success: bool) {
        let mut attempts = self
            .attempts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if success {
            attempts.entries.remove(&self.identifier);
        } else if let Some(state) = attempts.entries.get_mut(&self.identifier) {
            state.record_failure();
        }
        self.completed = true;
    }
}

impl Drop for PasswordAttempt<'_> {
    fn drop(&mut self) {
        if !self.completed {
            let mut attempts = self
                .attempts
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if let Some(state) = attempts.entries.get_mut(&self.identifier) {
                state.record_failure();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::PasswordAttempts;
    use std::time::Instant;

    #[test]
    fn account_cooldown_counts_cancellation_and_resets_after_success() {
        let limiter = PasswordAttempts::default();
        let identifier = "account".to_string();
        let attempt = limiter.begin(identifier.clone()).unwrap();
        assert!(limiter.begin(identifier.clone()).is_err());
        drop(attempt);
        for _ in 0..4 {
            limiter.begin(identifier.clone()).unwrap().complete(false);
        }
        assert!(limiter.begin(identifier.clone()).is_err());
        limiter
            .accounts
            .lock()
            .unwrap()
            .entries
            .get_mut(&identifier)
            .unwrap()
            .allowed_after = Instant::now();
        limiter.begin(identifier.clone()).unwrap().complete(true);
        assert!(limiter.accounts.lock().unwrap().entries.is_empty());
        assert!(limiter.begin(identifier).is_ok());
    }
}
