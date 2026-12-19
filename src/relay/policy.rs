use anyhow::{Context, Result, ensure};
use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignedPolicy {
    payload: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    revision: i64,
    minimum_protocol_version: i32,
    valid_from: DateTime<Utc>,
    valid_until: DateTime<Utc>,
    suites: Vec<Suite>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Suite {
    pub(super) name: String,
    protocol_version: i32,
    key_agreement: String,
    pub(super) identity_signature: String,
    encryption: String,
    key_derivation: String,
    reviewed_protocol: String,
}

pub(super) struct Policy {
    pub(super) signed: SignedPolicy,
    document: Document,
}

impl Policy {
    pub(super) async fn load(pool: &PgPool) -> Result<Self> {
        let path =
            std::env::var("BAIHUA_RELAY_POLICY_PATH").context("Relay policy path is required.")?;
        let key_path = std::env::var("BAIHUA_RELAY_POLICY_PUBLIC_KEY_PATH")
            .context("Relay policy public key is required.")?;
        let bytes = tokio::fs::read(path).await?;
        ensure!(bytes.len() <= 131072, "Relay policy is too large.");
        let signed: SignedPolicy = serde_json::from_slice(&bytes)?;
        let key = STANDARD.decode(tokio::fs::read_to_string(key_path).await?.trim())?;
        let payload = STANDARD.decode(&signed.payload)?;
        let signature = STANDARD.decode(&signed.signature)?;
        ensure!(
            key.len() == 1952 && signature.len() == 3309,
            "Invalid relay policy key or signature length."
        );
        UnparsedPublicKey::new(&ML_DSA_65, key)
            .verify(&payload, &signature)
            .map_err(|_| anyhow::anyhow!("Relay policy signature verification failed."))?;
        let document: Document = serde_json::from_slice(&payload)?;
        ensure!(
            document.revision > 0
                && document.minimum_protocol_version > 0
                && document.valid_from <= Utc::now()
                && document.valid_until > Utc::now()
                && !document.suites.is_empty()
                && document.suites.len() <= 32,
            "Relay policy validity is invalid."
        );
        let mut identifiers = std::collections::HashSet::new();
        for suite in &document.suites {
            ensure!(
                suite.protocol_version >= document.minimum_protocol_version
                    && !suite.name.is_empty()
                    && suite.name.len() <= 64
                    && suite.name.bytes().all(|byte| byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'-' | b'_'))
                    && identifiers.insert((suite.protocol_version, suite.name.as_str()))
                    && matches!(
                        suite.key_agreement.as_str(),
                        "X25519+ML-KEM-768" | "X25519+ML-KEM-1024"
                    )
                    && matches!(suite.identity_signature.as_str(), "ML-DSA-65" | "ML-DSA-87")
                    && suite.encryption == "AES-256-GCM"
                    && suite.key_derivation == "HKDF-SHA-512"
                    && !suite.reviewed_protocol.trim().is_empty()
                    && suite.reviewed_protocol.len() <= 1024,
                "Relay policy contains a suite below the required security standard."
            );
        }
        let digest = Sha256::digest(&payload);
        let result = sqlx::query(
            "INSERT INTO anonymous_relay.policy_version (singleton, revision, digest) VALUES (true, $1, $2)
             ON CONFLICT (singleton) DO UPDATE SET revision = EXCLUDED.revision, digest = EXCLUDED.digest
             WHERE policy_version.revision < EXCLUDED.revision
                OR (policy_version.revision = EXCLUDED.revision AND policy_version.digest = EXCLUDED.digest)",
        ).bind(document.revision).bind(digest.as_slice()).execute(pool).await?;
        ensure!(
            result.rows_affected() == 1,
            "Relay policy rollback or revision conflict."
        );
        Ok(Self { signed, document })
    }

    pub(super) fn suite(&self, version: i32, name: &str) -> Option<&Suite> {
        if self.document.valid_from > Utc::now() || self.document.valid_until <= Utc::now() {
            return None;
        }
        self.document
            .suites
            .iter()
            .find(|suite| suite.protocol_version == version && suite.name == name)
    }
}

impl Suite {
    pub(super) fn encapsulation_public_key_bytes(&self) -> usize {
        if self.key_agreement == "X25519+ML-KEM-1024" {
            1568
        } else {
            1184
        }
    }
}
