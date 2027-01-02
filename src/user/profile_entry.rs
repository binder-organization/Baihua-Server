use super::profile::{validate_link, validate_text, validate_visibility};
use crate::ServerState;
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::middleware::authenticate::AuthenticatedUser;
use crate::middleware::validate::SensitiveJson;
use axum::Extension;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{patch, post};
use serde_json::{Map, Value, json};
use sqlx::{Postgres, Transaction};
use std::sync::{Arc, LazyLock};
use uuid::Uuid;

#[derive(Clone, Copy)]
enum Collection {
    SocialLinks,
    ContactMethods,
    Languages,
    Interests,
}

impl Collection {
    // Only server-defined identifiers are interpolated into statements.
    fn columns(self) -> (&'static str, &'static [&'static str]) {
        match self {
            Self::SocialLinks => ("user_social_links", &["platform", "url"]),
            Self::ContactMethods => ("user_contact_methods", &["type", "label", "value"]),
            Self::Languages => ("user_profile_languages", &["language"]),
            Self::Interests => ("user_profile_interests", &["interest"]),
        }
    }

    fn validate(self, entry: &mut Map<String, Value>) -> Result<(), ErrorResponse> {
        let (_, columns) = self.columns();
        if entry.keys().any(|key| {
            !matches!(key.as_str(), "position" | "visibility") && !columns.contains(&key.as_str())
        }) {
            return Err(ErrorResponse::Validation(
                "Unknown profile entry field.".to_string(),
            ));
        }
        if let Some(visibility) = entry.get("visibility") {
            validate_visibility(visibility)?;
        }
        if let Some(position) = entry.get("position")
            && !position
                .as_u64()
                .is_some_and(|number| i32::try_from(number).is_ok())
        {
            return Err(ErrorResponse::Validation(
                "Position must be a non-negative 32-bit integer.".to_string(),
            ));
        }
        for &field in columns {
            let value = entry
                .get_mut(field)
                .ok_or_else(|| ErrorResponse::Validation(format!("{field} is required.")))?;
            match field {
                "url" => validate_link(field, value)?,
                "value" => validate_text(field, value, 254)?,
                _ => validate_text(field, value, 80)?,
            }
        }
        if matches!(self, Self::ContactMethods) {
            let value = entry["value"].as_str().unwrap_or_default();
            match entry["type"].as_str() {
                Some("phone") => {
                    static PHONE_PATTERN: LazyLock<regex::Regex> = LazyLock::new(|| {
                        regex::Regex::new(r"^\+[1-9][0-9]{1,14}$").expect("Fixed phone pattern")
                    });
                    if !PHONE_PATTERN.is_match(value) {
                        return Err(ErrorResponse::Validation(
                            "Phone number must be in E.164 format.".to_string(),
                        ));
                    }
                }
                Some("email") => super::validate_email(value)?,
                Some("instant_messaging") => {}
                _ => {
                    return Err(ErrorResponse::Validation(
                        "Contact type must be phone, email or instant_messaging.".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }
}

pub(super) fn router() -> Router<Arc<ServerState>> {
    let mut router = Router::new();
    for (path, collection) in [
        ("/me/social-links", Collection::SocialLinks),
        ("/me/contact-methods", Collection::ContactMethods),
        ("/me/languages", Collection::Languages),
        ("/me/interests", Collection::Interests),
    ] {
        router = router.merge(
            Router::new()
                .route(path, post(create))
                .route(&format!("{path}/{{entry}}"), patch(update).delete(delete))
                .layer(Extension(collection)),
        );
    }
    router
}

fn entry_identifier(identifier: &str) -> Result<Uuid, ErrorResponse> {
    Uuid::parse_str(identifier)
        .map_err(|_| ErrorResponse::Validation("Invalid profile entry identifier.".to_string()))
}

fn missing_entry() -> ErrorResponse {
    ErrorResponse::NotFound("Profile entry not found.".to_string())
}

async fn finish(
    mut transaction: Transaction<'_, Postgres>,
    user_identifier: Uuid,
    status: StatusCode,
    message: &str,
    data: Value,
) -> Result<StandardResponse, ErrorResponse> {
    sqlx::query("UPDATE user_profiles SET updated_at = clock_timestamp() WHERE user_id = $1")
        .bind(user_identifier)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(StandardResponse::success(status, message.to_string(), data))
}

async fn create(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Extension(collection): Extension<Collection>,
    SensitiveJson(mut entry): SensitiveJson<Map<String, Value>>,
) -> Result<StandardResponse, ErrorResponse> {
    collection.validate(&mut entry)?;
    let (table, columns) = collection.columns();
    let columns = columns.join(", ");
    let mut transaction = state.pool.begin().await?;
    super::session::lock_account_session(&mut transaction, &user).await?;
    let statement = format!(
        "INSERT INTO {table} AS entry (id, user_id, {columns}, position, visibility)
         SELECT $1, $2, {columns}, COALESCE(position, 0), COALESCE(visibility, 'private')
         FROM jsonb_populate_record(NULL::{table}, $3)
         RETURNING to_jsonb(entry) - 'user_id'"
    );
    let created: Value = sqlx::query_scalar(&statement)
        .bind(Uuid::now_v7())
        .bind(user.user_id)
        .bind(Value::Object(entry))
        .fetch_one(&mut *transaction)
        .await?;
    finish(
        transaction,
        user.user_id,
        StatusCode::CREATED,
        "Profile entry created successfully.",
        json!({"entry": created}),
    )
    .await
}

async fn update(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Extension(collection): Extension<Collection>,
    Path(identifier): Path<String>,
    SensitiveJson(changes): SensitiveJson<Map<String, Value>>,
) -> Result<StandardResponse, ErrorResponse> {
    let identifier = entry_identifier(&identifier)?;
    if changes.is_empty() {
        return Err(ErrorResponse::BadRequest("Nothing to update.".to_string()));
    }
    let (table, columns) = collection.columns();
    let columns = columns.join(", ");
    let mut transaction = state.pool.begin().await?;
    super::session::lock_account_session(&mut transaction, &user).await?;
    let statement = format!(
        "SELECT to_jsonb(entry) - 'id' - 'user_id' FROM {table} AS entry WHERE user_id = $1 AND id = $2 FOR UPDATE"
    );
    let mut entry: Map<String, Value> =
        sqlx::query_scalar::<_, sqlx::types::Json<Map<String, Value>>>(&statement)
            .bind(user.user_id)
            .bind(identifier)
            .fetch_optional(&mut *transaction)
            .await?
            .ok_or_else(missing_entry)?
            .0;
    entry.extend(changes);
    collection.validate(&mut entry)?;
    let statement = format!(
        "UPDATE {table} AS entry SET ({columns}, position, visibility) =
            (SELECT {columns}, position, visibility FROM jsonb_populate_record(NULL::{table}, $3))
         WHERE user_id = $1 AND id = $2
         RETURNING to_jsonb(entry) - 'user_id'"
    );
    let updated: Value = sqlx::query_scalar(&statement)
        .bind(user.user_id)
        .bind(identifier)
        .bind(Value::Object(entry))
        .fetch_one(&mut *transaction)
        .await?;
    finish(
        transaction,
        user.user_id,
        StatusCode::OK,
        "Profile entry updated successfully.",
        json!({"entry": updated}),
    )
    .await
}

async fn delete(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Extension(collection): Extension<Collection>,
    Path(identifier): Path<String>,
) -> Result<StandardResponse, ErrorResponse> {
    let identifier = entry_identifier(&identifier)?;
    let (table, _) = collection.columns();
    let mut transaction = state.pool.begin().await?;
    super::session::lock_account_session(&mut transaction, &user).await?;
    let deleted = sqlx::query(&format!(
        "DELETE FROM {table} WHERE user_id = $1 AND id = $2"
    ))
    .bind(user.user_id)
    .bind(identifier)
    .execute(&mut *transaction)
    .await?;
    if deleted.rows_affected() != 1 {
        return Err(missing_entry());
    }
    finish(
        transaction,
        user.user_id,
        StatusCode::OK,
        "Profile entry deleted successfully.",
        Value::Null,
    )
    .await
}
