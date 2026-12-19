use crate::ServerState;
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::infrastructure::config::EmailVerificationConfiguration;
use anyhow::Context;
use axum::Json;
use axum::extract::{
    Query, State,
    rejection::{JsonRejection, QueryRejection},
};
use axum::http::StatusCode;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{Duration, Utc};
use lettre::message::{Mailbox, Message};
use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use lettre::transport::smtp::client::{
    Certificate, CertificateStore, Tls, TlsParameters, TlsVersion,
};
use lettre::{SmtpTransport, Transport};
use rand::{TryRngCore, rngs::OsRng};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::sync::{Arc, LazyLock};
use std::time::Duration as StandardDuration;
use tokio::sync::Semaphore;
use tracing::warn;
use uuid::Uuid;

static MAIL_DELIVERY_LIMIT: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(16)));

#[derive(Deserialize)]
pub struct VerificationRequest {
    token: String,
}

#[derive(Deserialize)]
pub struct ResendRequest {
    email: String,
    username: Option<String>,
}

pub async fn verify_email(
    State(state): State<Arc<ServerState>>,
    request: Result<Query<VerificationRequest>, QueryRejection>,
) -> Result<StandardResponse, ErrorResponse> {
    let Query(request) = request
        .map_err(|_| ErrorResponse::Validation("A verification token is required.".to_string()))?;
    let token = URL_SAFE_NO_PAD
        .decode(&request.token)
        .map_err(|_| ErrorResponse::Validation("Invalid verification token.".to_string()))?;
    if token.len() != 32 {
        return Err(ErrorResponse::Validation(
            "Invalid verification token.".to_string(),
        ));
    }
    let token_hash = Sha256::digest(&token);
    let user_id: Uuid =
        sqlx::query_scalar("SELECT user_id FROM email_verification_tokens WHERE token_hash = $1")
            .bind(token_hash.as_slice())
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| {
                ErrorResponse::Validation("Verification link has expired or was used.".to_string())
            })?;
    let mut transaction = state.pool.begin().await?;
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(user_id)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or_else(|| {
            ErrorResponse::Validation("Verification link has expired or was used.".to_string())
        })?;
    sqlx::query(
        "SELECT 1 FROM email_verification_tokens WHERE user_id = $1 AND token_hash = $2 AND expires_at > now() FOR UPDATE",
    )
    .bind(user_id)
    .bind(token_hash.as_slice())
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| ErrorResponse::Validation("Verification link has expired or was used.".to_string()))?;
    sqlx::query(
        "UPDATE users SET email_verified_at = now() WHERE id = $1 AND email_verified_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut *transaction)
    .await?;
    sqlx::query("DELETE FROM email_verification_tokens WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;

    Ok(StandardResponse::success(
        StatusCode::OK,
        "Email address verified successfully.".to_string(),
        json!(null),
    ))
}

pub async fn resend_verification(
    State(state): State<Arc<ServerState>>,
    request: Result<Json<ResendRequest>, JsonRejection>,
) -> Result<StandardResponse, ErrorResponse> {
    let Json(request) = request
        .map_err(|_| ErrorResponse::Validation("A valid email address is required.".to_string()))?;
    if request.email.len() > 254 || !request.email.contains('@') {
        return Err(ErrorResponse::Validation(
            "Invalid email address.".to_string(),
        ));
    }
    let user_id = if let Some(username) = request.username.as_deref() {
        sqlx::query_scalar(
            "SELECT id FROM users WHERE lower(email) = lower($1) AND username = $2 AND email_verified_at IS NULL",
        )
        .bind(&request.email)
        .bind(username.to_ascii_lowercase())
        .fetch_optional(&state.pool)
        .await?
    } else {
        let matching_users: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM users WHERE lower(email) = lower($1) AND email_verified_at IS NULL LIMIT 2",
        )
        .bind(&request.email)
        .fetch_all(&state.pool)
        .await?;
        if matching_users.len() == 1 {
            matching_users.into_iter().next()
        } else {
            None
        }
    };
    if let Some(user_id) = user_id {
        match send_verification(&state, user_id).await {
            Err(
                ErrorResponse::TooManyRequests(_)
                | ErrorResponse::ServiceUnavailable(_)
                | ErrorResponse::NotFound(_),
            ) => {}
            result => result?,
        }
    }
    Ok(StandardResponse::success(
        StatusCode::OK,
        "If this address needs verification, a message has been sent.".to_string(),
        json!(null),
    ))
}

pub(crate) fn install_post_quantum_mail_provider() -> anyhow::Result<()> {
    use rustls::SignatureScheme;
    use rustls::crypto::WebPkiSupportedAlgorithms;
    use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};
    use webpki::aws_lc_rs::ML_DSA_44;

    static SIGNATURE_VERIFICATION: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
        all: &[ML_DSA_44],
        mapping: &[(SignatureScheme::ML_DSA_44, &[ML_DSA_44])],
    };
    let mut provider = default_provider();
    provider.kx_groups = vec![kx_group::X25519MLKEM768];
    provider.cipher_suites = vec![cipher_suite::TLS13_AES_256_GCM_SHA384];
    provider.signature_verification_algorithms = SIGNATURE_VERIFICATION;
    provider
        .install_default()
        .map_err(|_| anyhow::anyhow!("Failed to install the post-quantum mail transport policy."))
}

pub(crate) fn mail_transport_parameters(
    configuration: &EmailVerificationConfiguration,
    require_post_quantum: bool,
) -> anyhow::Result<TlsParameters> {
    let mut parameters = TlsParameters::builder(configuration.server_address.clone());
    if require_post_quantum {
        anyhow::ensure!(
            !configuration.trusted_root_certificate_path.is_empty(),
            "Post-quantum mail requires a dedicated trusted root certificate."
        );
        parameters = parameters
            .certificate_store(CertificateStore::None)
            .set_min_tls_version(TlsVersion::Tlsv13);
    }
    if !configuration.trusted_root_certificate_path.is_empty() {
        let certificate = std::fs::read(&configuration.trusted_root_certificate_path)
            .context("Failed to read the trusted mail certificate.")?;
        parameters = parameters.add_root_certificate(
            Certificate::from_pem(&certificate).context("Invalid trusted mail certificate.")?,
        );
    }
    parameters
        .build()
        .context("Failed to configure mail transport.")
}

pub async fn send_verification(
    state: &Arc<ServerState>,
    user_id: Uuid,
) -> Result<(), ErrorResponse> {
    let configuration = &state.configuration.email_verification;
    let content = if configuration.template_path.is_empty() {
        "Hello {{username}},\n\nVerify your email address: {{verification_url}}\n\nThis link expires in {{expires_minutes}} minutes.\n"
            .to_string()
    } else {
        tokio::fs::read_to_string(&configuration.template_path)
            .await
            .map_err(|error| {
                ErrorResponse::InternalError(format!("Cannot read mail template: {error}"))
            })?
    };
    let mut transaction = state.pool.begin().await?;
    let row = sqlx::query(
        "SELECT username, email, email_verified_at FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| ErrorResponse::NotFound("User not found.".to_string()))?;
    if row
        .get::<Option<chrono::DateTime<Utc>>, _>("email_verified_at")
        .is_some()
    {
        return Ok(());
    }
    let username: String = row.get("username");
    let email: String = row.get("email");
    let delivery = reserve_delivery(state, &mut transaction, user_id, &email).await?;

    let mut token = [0_u8; 32];
    OsRng.try_fill_bytes(&mut token).map_err(|_| {
        ErrorResponse::InternalError("Failed to generate a verification token.".to_string())
    })?;
    let token_hash = Sha256::digest(token);
    let encoded_token = URL_SAFE_NO_PAD.encode(token);
    let verification_url = format!(
        "{}/api/v1/user/verify-email?token={}",
        configuration.verification_url.trim_end_matches('/'),
        encoded_token
    );
    let content = content
        .replace("{{username}}", &username)
        .replace("{{verification_url}}", &verification_url)
        .replace(
            "{{expires_minutes}}",
            &configuration.token_lifetime_minutes.to_string(),
        );
    let message = build_message(configuration, &email, &configuration.subject, content)?;
    let previous: Option<(Vec<u8>, chrono::DateTime<Utc>)> = sqlx::query_as(
        "SELECT token_hash, expires_at FROM email_verification_tokens WHERE user_id = $1 AND expires_at > now()",
    ).bind(user_id).fetch_optional(&mut *transaction).await?;
    sqlx::query(
        "INSERT INTO email_verification_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3) ON CONFLICT (user_id) DO UPDATE SET token_hash = excluded.token_hash, expires_at = excluded.expires_at",
    )
    .bind(user_id)
    .bind(token_hash.as_slice())
    .bind(Utc::now() + Duration::minutes(i64::from(configuration.token_lifetime_minutes)))
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;

    let state = Arc::clone(state);
    // Finish delivery even if the caller disconnects while mail is in transit.
    tokio::spawn(async move {
        let result = send_mail(&state, message).await;
        let mut transaction = state.pool.begin().await?;
        sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE").bind(user_id).fetch_optional(&mut *transaction).await?;
        if result.is_err() {
            if let Some((previous_hash, previous_expiration)) = previous {
                sqlx::query("UPDATE email_verification_tokens SET token_hash = $1, expires_at = $2 WHERE user_id = $3 AND token_hash = $4")
                    .bind(previous_hash).bind(previous_expiration).bind(user_id).bind(token_hash.as_slice())
                    .execute(&mut *transaction).await?;
            } else {
                sqlx::query("DELETE FROM email_verification_tokens WHERE user_id = $1 AND token_hash = $2")
                    .bind(user_id).bind(token_hash.as_slice()).execute(&mut *transaction).await?;
            }
        }
        finish_delivery(&mut transaction, delivery, result.is_ok()).await?;
        transaction.commit().await?;
        result
    }).await.map_err(|_| ErrorResponse::ServiceUnavailable("Email delivery is temporarily unavailable.".to_string()))?
}

pub(crate) async fn reserve_delivery(
    state: &ServerState,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    email: &str,
) -> Result<i64, ErrorResponse> {
    let configuration = &state.configuration.email_verification;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended(lower($1::text), 0))")
        .bind(email)
        .execute(&mut **transaction)
        .await?;
    sqlx::query(
        "DELETE FROM email_verification_sends WHERE user_id = $1 AND sent_at <= now() - interval '2 minutes'",
    )
    .bind(user_id)
    .execute(&mut **transaction)
    .await?;
    let sends: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM email_verification_sends AS sends JOIN users ON users.id = sends.user_id WHERE lower(users.email) = lower($1) AND sends.sent_at > now() - interval '1 minute'",
    )
    .bind(email)
    .fetch_one(&mut **transaction)
    .await?;
    if sends >= i64::from(configuration.sends_per_email_per_minute) {
        return Err(ErrorResponse::TooManyRequests(
            "Email verification send limit reached. Try again in one minute.".to_string(),
        ));
    }

    let active: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM email_verification_sends WHERE user_id = $1 AND completed_at IS NULL AND sent_at > now() - interval '2 minutes')")
        .bind(user_id).fetch_one(&mut **transaction).await?;
    if active {
        return Err(ErrorResponse::TooManyRequests(
            "Email verification send limit reached. Try again in one minute.".to_string(),
        ));
    }
    Ok(sqlx::query_scalar(
        "INSERT INTO email_verification_sends (user_id) VALUES ($1) RETURNING id",
    )
    .bind(user_id)
    .fetch_one(&mut **transaction)
    .await?)
}

pub(crate) async fn finish_delivery(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    delivery: i64,
    delivered: bool,
) -> Result<(), ErrorResponse> {
    sqlx::query(
        "UPDATE email_verification_sends SET completed_at = now(), delivered = $1 WHERE id = $2",
    )
    .bind(delivered)
    .bind(delivery)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

pub(crate) fn build_message(
    configuration: &EmailVerificationConfiguration,
    email: &str,
    subject: &str,
    content: String,
) -> Result<Message, ErrorResponse> {
    let sender: Mailbox = format!(
        "{} <{}>",
        configuration.sender_name, configuration.sender_address
    )
    .parse()
    .map_err(|error| ErrorResponse::InternalError(format!("Invalid mail sender: {error}")))?;
    let recipient: Mailbox = email.parse().map_err(|error| {
        ErrorResponse::InternalError(format!("Invalid recipient address: {error}"))
    })?;
    Message::builder()
        .from(sender)
        .to(recipient)
        .subject(subject)
        .body(content)
        .map_err(|error| {
            ErrorResponse::InternalError(format!("Cannot build verification message: {error}"))
        })
}

pub(crate) async fn send_mail(state: &ServerState, message: Message) -> Result<(), ErrorResponse> {
    let permit = MAIL_DELIVERY_LIMIT
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            warn!("Too many concurrent mail deliveries.");
            ErrorResponse::ServiceUnavailable(
                "Email delivery is temporarily unavailable.".to_string(),
            )
        })?;
    let configuration = &state.configuration.email_verification;
    let transport_configuration = configuration.clone();
    let require_post_quantum_mail = state.require_post_quantum_mail;
    let mail_access_token_path = state.mail_access_token_path.clone();
    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let _permit = permit;
        let parameters =
            mail_transport_parameters(&transport_configuration, require_post_quantum_mail)?;
        let transport = if transport_configuration.security == "implicit" {
            Tls::Wrapper(parameters)
        } else {
            Tls::Required(parameters)
        };
        let mut builder = SmtpTransport::builder_dangerous(&transport_configuration.server_address)
            .tls(transport)
            .port(transport_configuration.server_port)
            .timeout(Some(StandardDuration::from_secs(10)));
        if !mail_access_token_path.is_empty() {
            let token = std::fs::read_to_string(mail_access_token_path)
                .context("Failed to read the mail access token.")?;
            let token = token.trim();
            anyhow::ensure!(!token.is_empty(), "The mail access token is empty.");
            builder = builder
                .authentication(vec![Mechanism::Xoauth2])
                .credentials(Credentials::new(
                    transport_configuration.username,
                    token.to_owned(),
                ));
        } else if !transport_configuration.username.is_empty() {
            let password = std::env::var("BAIHUA_MAIL_PASSWORD")?;
            builder =
                builder.credentials(Credentials::new(transport_configuration.username, password));
        }
        builder.build().send(&message)?;
        Ok(())
    })
    .await
    .map_err(|_| {
        warn!("Mail delivery task failed.");
        ErrorResponse::ServiceUnavailable("Email delivery is temporarily unavailable.".to_string())
    })?
    .map_err(|_| {
        // A remote reply can include addresses or verification link contents.
        warn!("Encrypted verification mail could not be delivered.");
        ErrorResponse::ServiceUnavailable("Email delivery is temporarily unavailable.".to_string())
    })?;

    Ok(())
}
