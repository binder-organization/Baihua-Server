use crate::common::error::ErrorResponse;
use aws_lc_rs::aead::{AES_256_GCM, Aad, Nonce, RandomizedNonceKey};
use axum::body::Bytes;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http_body_util::{BodyExt, Full, Limited};
use hyper::Request;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::UnixStream;
use uuid::Uuid;
use zeroize::Zeroizing;

const FORMAT_VERSION: u8 = 1;
const AES_GCM_NONCE_BYTES: usize = 12;
const MAXIMUM_VAULT_RESPONSE_BYTES: usize = 16 * 1024;

#[derive(Clone)]
pub(crate) struct VaultTransit {
    socket: PathBuf,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct WrappedDataKey {
    pub(super) version: u32,
    ciphertext: String,
}

#[derive(Deserialize)]
struct TransitResult {
    data: TransitData,
}

#[derive(Deserialize)]
struct TransitData {
    plaintext: Option<String>,
    ciphertext: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    format_version: u8,
    wrapped_data_key: WrappedDataKey,
    nonce: [u8; AES_GCM_NONCE_BYTES],
    ciphertext: String,
}

#[derive(Clone, Copy)]
pub(super) struct ObjectContext {
    pub scope: Uuid,
    pub object: Uuid,
    pub kind: &'static str,
}

impl ObjectContext {
    pub(super) fn associated_data(self) -> Vec<u8> {
        let mut data = Vec::with_capacity(41 + self.kind.len());
        data.extend_from_slice(b"baihua");
        data.push(FORMAT_VERSION);
        data.extend_from_slice(self.scope.as_bytes());
        data.extend_from_slice(self.object.as_bytes());
        data.extend_from_slice(self.kind.as_bytes());
        data
    }

    fn transit_context(self) -> String {
        STANDARD.encode(self.associated_data())
    }
}

pub(super) fn unavailable() -> ErrorResponse {
    ErrorResponse::ServiceUnavailable("Room key service is unavailable. Retry later.".to_string())
}

pub(super) fn integrity_failure() -> ErrorResponse {
    ErrorResponse::InternalError("Managed encryption integrity check failed.".to_string())
}

impl VaultTransit {
    pub(crate) fn from_environment() -> anyhow::Result<Option<Self>> {
        let Some(path) = std::env::var_os("BAIHUA_VAULT_TRANSIT_SOCKET") else {
            return Ok(None);
        };
        if path.is_empty() {
            return Ok(None);
        }
        let socket = PathBuf::from(path);
        anyhow::ensure!(
            socket.is_absolute(),
            "The Vault Transit socket must be an absolute path."
        );
        Ok(Some(Self { socket }))
    }

    async fn request(&self, operation: &str, payload: Value) -> Result<TransitData, ErrorResponse> {
        tokio::time::timeout(Duration::from_secs(3), async {
            let stream = UnixStream::connect(&self.socket)
                .await
                .map_err(|_| unavailable())?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(|_| unavailable())?;
            let mut connection_tasks = tokio::task::JoinSet::new();
            connection_tasks.spawn(connection);
            async {
                let request = Request::post(format!("/v1/transit/{operation}/baihua"))
                    .header("host", "localhost")
                    .header("content-type", "application/json")
                    .header("connection", "close")
                    .body(Full::new(Bytes::from(payload.to_string())))
                    .map_err(|_| unavailable())?;
                let response = sender
                    .send_request(request)
                    .await
                    .map_err(|_| unavailable())?;
                if !response.status().is_success() {
                    return Err(unavailable());
                }
                let body = Limited::new(response.into_body(), MAXIMUM_VAULT_RESPONSE_BYTES)
                    .collect()
                    .await
                    .map_err(|_| unavailable())?
                    .to_bytes();
                let parsed: TransitResult =
                    serde_json::from_slice(&body).map_err(|_| unavailable())?;
                Ok(parsed.data)
            }
            .await
        })
        .await
        .map_err(|_| unavailable())?
    }

    pub(super) async fn create_data_key(
        &self,
        context: ObjectContext,
    ) -> Result<(Zeroizing<Vec<u8>>, WrappedDataKey), ErrorResponse> {
        let mut response = self
            .request(
                "datakey/plaintext",
                json!({
                    "bits": 256, "context": context.transit_context(),
                }),
            )
            .await?;
        let ciphertext = response.ciphertext.take().ok_or_else(unavailable)?;
        let version = wrapped_version(&ciphertext).ok_or_else(unavailable)?;
        Ok((
            decode_key(response.plaintext.take())?,
            WrappedDataKey {
                version,
                ciphertext,
            },
        ))
    }

    pub(super) async fn open_data_key(
        &self,
        context: ObjectContext,
        wrapped: &WrappedDataKey,
    ) -> Result<Zeroizing<Vec<u8>>, ErrorResponse> {
        if wrapped_version(&wrapped.ciphertext) != Some(wrapped.version) {
            return Err(integrity_failure());
        }
        let response = self
            .request(
                "decrypt",
                json!({
                    "ciphertext": wrapped.ciphertext, "context": context.transit_context(),
                }),
            )
            .await?;
        decode_key(response.plaintext)
    }

    pub(super) async fn rewrap_key(
        &self,
        context: ObjectContext,
        wrapped: &WrappedDataKey,
        target_version: u32,
    ) -> Result<Option<WrappedDataKey>, ErrorResponse> {
        if wrapped_version(&wrapped.ciphertext) != Some(wrapped.version) {
            return Err(integrity_failure());
        }
        if wrapped.version >= target_version {
            return Ok(None);
        }
        let response = self
            .request(
                "rewrap",
                json!({
                    "ciphertext": wrapped.ciphertext, "context": context.transit_context(),
                    "key_version": target_version,
                }),
            )
            .await?;
        let ciphertext = response.ciphertext.ok_or_else(unavailable)?;
        let version = wrapped_version(&ciphertext).ok_or_else(unavailable)?;
        if version < target_version {
            return Err(unavailable());
        }
        Ok(Some(WrappedDataKey {
            version,
            ciphertext,
        }))
    }

    pub(super) async fn rewrap_envelope(
        &self,
        context: ObjectContext,
        stored: &[u8],
        target_version: u32,
    ) -> Result<Option<Vec<u8>>, ErrorResponse> {
        let mut envelope: Envelope =
            serde_json::from_slice(stored).map_err(|_| integrity_failure())?;
        if envelope.format_version != FORMAT_VERSION {
            return Err(integrity_failure());
        }
        let Some(wrapped) = self
            .rewrap_key(context, &envelope.wrapped_data_key, target_version)
            .await?
        else {
            return Ok(None);
        };
        envelope.wrapped_data_key = wrapped;
        Ok(Some(
            serde_json::to_vec(&envelope).map_err(|_| integrity_failure())?,
        ))
    }

    pub(super) async fn seal(
        &self,
        context: ObjectContext,
        data: &impl Serialize,
    ) -> Result<Vec<u8>, ErrorResponse> {
        let (key, wrapped_data_key) = self.create_data_key(context).await?;
        let mut plaintext =
            Zeroizing::new(serde_json::to_vec(data).map_err(|_| integrity_failure())?);
        let cipher =
            RandomizedNonceKey::new(&AES_256_GCM, &key).map_err(|_| integrity_failure())?;
        let nonce = cipher
            .seal_in_place_append_tag(Aad::from(context.associated_data()), &mut *plaintext)
            .map_err(|_| integrity_failure())?;
        let nonce = *nonce.as_ref();
        let envelope = Envelope {
            format_version: FORMAT_VERSION,
            wrapped_data_key,
            nonce,
            ciphertext: STANDARD.encode(&*plaintext),
        };
        serde_json::to_vec(&envelope).map_err(|_| integrity_failure())
    }

    pub(super) async fn open<Payload: DeserializeOwned>(
        &self,
        context: ObjectContext,
        stored: &[u8],
    ) -> Result<Payload, ErrorResponse> {
        let envelope: Envelope = serde_json::from_slice(stored).map_err(|_| integrity_failure())?;
        if envelope.format_version != FORMAT_VERSION {
            return Err(integrity_failure());
        }
        let key = self
            .open_data_key(context, &envelope.wrapped_data_key)
            .await?;
        let mut buffer = Zeroizing::new(
            STANDARD
                .decode(envelope.ciphertext)
                .map_err(|_| integrity_failure())?,
        );
        let cipher =
            RandomizedNonceKey::new(&AES_256_GCM, &key).map_err(|_| integrity_failure())?;
        let plaintext = cipher
            .open_in_place(
                Nonce::assume_unique_for_key(envelope.nonce),
                Aad::from(context.associated_data()),
                &mut buffer,
            )
            .map_err(|_| integrity_failure())?;
        serde_json::from_slice(plaintext).map_err(|_| integrity_failure())
    }
}

fn wrapped_version(ciphertext: &str) -> Option<u32> {
    let header = ciphertext.strip_prefix("vault:v")?.split_once(':')?.0;
    header.parse().ok().filter(|version| *version > 0)
}

fn decode_key(encoded: Option<String>) -> Result<Zeroizing<Vec<u8>>, ErrorResponse> {
    let encoded = Zeroizing::new(encoded.ok_or_else(unavailable)?);
    let key = Zeroizing::new(
        STANDARD
            .decode(encoded.as_bytes())
            .map_err(|_| unavailable())?,
    );
    if key.len() != 32 {
        return Err(unavailable());
    }
    Ok(key)
}

pub(crate) async fn room_vault<'state>(
    state: &'state crate::ServerState,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    room_id: Uuid,
) -> Result<Option<&'state VaultTransit>, ErrorResponse> {
    let managed_writes: bool = sqlx::query_scalar("SELECT managed_writes FROM rooms WHERE id = $1")
        .bind(room_id)
        .fetch_one(&mut **transaction)
        .await?;
    managed_writes
        .then(|| state.vault_transit.as_ref().ok_or_else(unavailable))
        .transpose()
}

pub(super) async fn reveal<Payload: DeserializeOwned>(
    state: &crate::ServerState,
    context: ObjectContext,
    value: Option<Vec<u8>>,
    ordinary_value: Option<Payload>,
) -> Result<Option<Payload>, ErrorResponse> {
    if let Some(envelope) = value {
        let vault = state.vault_transit.as_ref().ok_or_else(unavailable)?;
        Ok(Some(vault.open(context, &envelope).await?))
    } else {
        Ok(ordinary_value)
    }
}

pub(super) fn room_name_context(room_id: Uuid) -> ObjectContext {
    ObjectContext {
        scope: room_id,
        object: room_id,
        kind: "room_name",
    }
}

pub(super) fn reaction_key_context(room_id: Uuid) -> ObjectContext {
    ObjectContext {
        scope: room_id,
        object: room_id,
        kind: "reaction_index",
    }
}

pub(super) fn vault(state: &crate::ServerState) -> Result<&VaultTransit, ErrorResponse> {
    state.vault_transit.as_ref().ok_or_else(unavailable)
}

pub(super) async fn provision_room(
    state: &crate::ServerState,
    room_id: Uuid,
    name: &str,
) -> Result<(Vec<u8>, Value), ErrorResponse> {
    let vault = vault(state)?;
    let name = vault.seal(room_name_context(room_id), &name).await?;
    let (_, index_key) = vault.create_data_key(reaction_key_context(room_id)).await?;
    let index_key = serde_json::to_value(index_key).map_err(|_| integrity_failure())?;
    Ok((name, index_key))
}
