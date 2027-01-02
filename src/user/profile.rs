use crate::ServerState;
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::middleware::authenticate::AuthenticatedUser;
use crate::middleware::validate::SensitiveJson;
use axum::Extension;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde_json::{Map, Value, json};
use sqlx::{PgConnection, Row};
use std::sync::Arc;
use unicode_segmentation::UnicodeSegmentation;
use uuid::Uuid;

pub(super) fn validate_text(
    field: &str,
    value: &mut Value,
    maximum: usize,
) -> Result<(), ErrorResponse> {
    let text = value
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty() && !text.contains('\0'))
        .ok_or_else(|| ErrorResponse::Validation(format!("{field} must be a non-empty string.")))?;
    if text.graphemes(true).count() > maximum {
        return Err(ErrorResponse::Validation(format!(
            "{field} must be at most {maximum} characters long."
        )));
    }
    *value = json!(text);
    Ok(())
}

fn validate_optional_text(
    field: &str,
    value: &mut Value,
    maximum: usize,
) -> Result<(), ErrorResponse> {
    if value.is_null() {
        return Ok(());
    }
    validate_text(field, value, maximum)
}

pub(super) fn validate_link(field: &str, value: &mut Value) -> Result<(), ErrorResponse> {
    validate_text(field, value, 2048)?;
    let address = value.as_str().unwrap_or_default();
    if !(address.starts_with("https://") || address.starts_with("http://"))
        || address.chars().any(char::is_control)
        || !url::Url::parse(address).is_ok_and(|link| {
            link.has_host() && link.username().is_empty() && link.password().is_none()
        })
    {
        return Err(ErrorResponse::Validation(format!(
            "{field} must be a valid HTTP or HTTPS address without credentials."
        )));
    }
    Ok(())
}

pub(super) fn validate_visibility(value: &Value) -> Result<(), ErrorResponse> {
    if !matches!(value.as_str(), Some("private" | "authenticated")) {
        return Err(ErrorResponse::Validation(
            "Visibility must be private or authenticated.".to_string(),
        ));
    }
    Ok(())
}

fn validate_birthday(changes: &Map<String, Value>) -> Result<(), ErrorResponse> {
    match (changes.get("birthday_month"), changes.get("birthday_day")) {
        (None, None) | (Some(Value::Null), Some(Value::Null)) => return Ok(()),
        (Some(month), Some(day)) => {
            // A leap year allows a birthday on February 29 without storing a birth year.
            if let (Some(month), Some(day)) = (month.as_u64(), day.as_u64())
                && month <= 12
                && day <= 31
                && NaiveDate::from_ymd_opt(2000, month as u32, day as u32).is_some()
            {
                return Ok(());
            }
        }
        _ => {}
    }
    Err(ErrorResponse::Validation(
        "Provide a valid birthday month and day together or clear both.".to_string(),
    ))
}

fn validate_changes(changes: &mut Map<String, Value>) -> Result<(), ErrorResponse> {
    if changes.is_empty() {
        return Err(ErrorResponse::BadRequest("Nothing to update.".to_string()));
    }
    validate_birthday(changes)?;
    for (field, value) in changes.iter_mut() {
        match field.as_str() {
            "nickname" | "preferred_form_of_address" | "pronouns" | "gender" => {
                validate_optional_text(field, value, 40)?
            }
            "location" | "occupation" | "status_message" => {
                validate_optional_text(field, value, 80)?
            }
            "organization" => validate_optional_text(field, value, 100)?,
            "bio" => validate_optional_text(field, value, 200)?,
            "about" => validate_optional_text(field, value, 2000)?,
            "avatar" | "cover_image" if !value.is_null() => validate_link(field, value)?,
            "time_zone" => validate_optional_text(field, value, 128)?,
            "birthday_month" | "birthday_day" | "avatar" | "cover_image" => {}
            "status_expires_at" if value.is_null() => {}
            "status_expires_at" => {
                let expiration =
                    serde_json::from_value::<DateTime<Utc>>(value.clone()).map_err(|_| {
                        ErrorResponse::Validation(
                            "Provide a valid status expiration timestamp.".to_string(),
                        )
                    })?;
                if !(1..=9999).contains(&expiration.year()) {
                    return Err(ErrorResponse::Validation(
                        "Provide a valid status expiration timestamp.".to_string(),
                    ));
                }
                *value = json!(expiration);
            }
            "visibility" => {
                let settings = value
                    .as_object()
                    .filter(|settings| !settings.is_empty())
                    .ok_or_else(|| {
                        ErrorResponse::Validation(
                            "Provide at least one visibility setting.".to_string(),
                        )
                    })?;
                for setting in settings.values() {
                    validate_visibility(setting)?;
                }
            }
            _ => {
                return Err(ErrorResponse::Validation(
                    "Unknown profile field.".to_string(),
                ));
            }
        }
    }
    if changes.get("status_message") == Some(&Value::Null) {
        if changes
            .get("status_expires_at")
            .is_some_and(|expiration| !expiration.is_null())
        {
            return Err(ErrorResponse::Validation(
                "A status expiration requires a status message.".to_string(),
            ));
        }
        changes.insert("status_expires_at".to_string(), Value::Null);
    }
    Ok(())
}

pub(super) fn visible_fields(mut fields: Value, visibility: &Value, owner: bool) -> Value {
    if !owner && let Some(fields) = fields.as_object_mut() {
        fields.retain(|field, _| {
            let setting = match field.as_str() {
                "birthday_month" | "birthday_day" => "birthday",
                "status_expires_at" => "status_message",
                name => name,
            };
            visibility[setting] == "authenticated"
        });
    }
    fields
}

async fn read_profile(
    connection: &mut PgConnection,
    viewer: Uuid,
    username: Option<String>,
    message: &str,
) -> Result<StandardResponse, ErrorResponse> {
    let owner = username.is_none();
    let row = sqlx::query(
        "SELECT users.username, users.email,
                to_jsonb(profile) - 'user_id' AS fields, settings.visibility,
                profile.status_expires_at <= statement_timestamp() AS expired,
                (SELECT jsonb_object_agg(collection, items) FROM (
                    SELECT collection, jsonb_agg(
                        CASE WHEN $2::text IS NULL THEN details ELSE details - 'visibility' END
                        ORDER BY position, id) AS items
                    FROM user_profile_entries
                    WHERE user_id = users.id AND ($2::text IS NULL OR visibility = 'authenticated')
                    GROUP BY collection
                ) AS collections) AS entries
         FROM users
         JOIN user_profiles AS profile ON profile.user_id = users.id
         JOIN user_profile_settings AS settings ON settings.user_id = users.id
         WHERE users.is_enabled AND users.email_verified_at IS NOT NULL
           AND (CASE WHEN $2::text IS NULL THEN users.id = $1 ELSE users.username = $2 END)",
    )
    .bind(viewer)
    .bind(username)
    .fetch_optional(connection)
    .await?
    .ok_or_else(|| ErrorResponse::NotFound("User not found.".to_string()))?;

    let visibility: Value = row.get("visibility");
    let mut user = visible_fields(row.get("fields"), &visibility, owner);
    user["username"] = json!(row.get::<String, _>("username"));
    if owner {
        user["email"] = json!(row.get::<String, _>("email"));
        user["visibility"] = visibility;
    } else if row.get::<Option<bool>, _>("expired") == Some(true)
        && let Some(fields) = user.as_object_mut()
    {
        fields.remove("status_message");
        fields.remove("status_expires_at");
    }
    let entries: Option<Value> = row.get("entries");
    for collection in ["social_links", "contact_methods", "languages", "interests"] {
        user[collection] = entries
            .as_ref()
            .and_then(|entries| entries.get(collection))
            .cloned()
            .unwrap_or_else(|| json!([]));
    }
    Ok(StandardResponse::success(
        StatusCode::OK,
        message.to_string(),
        json!({"user": user}),
    ))
}

pub(super) async fn own_profile(
    connection: &mut PgConnection,
    viewer: Uuid,
    message: &str,
) -> Result<StandardResponse, ErrorResponse> {
    read_profile(connection, viewer, None, message).await
}

pub async fn get_own_profile(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
) -> Result<StandardResponse, ErrorResponse> {
    let mut connection = state.pool.acquire().await?;
    own_profile(
        &mut connection,
        user.user_id,
        "User profile retrieved successfully.",
    )
    .await
}

pub async fn get_public_profile(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(username): Path<String>,
) -> Result<StandardResponse, ErrorResponse> {
    let mut connection = state.pool.acquire().await?;
    read_profile(
        &mut connection,
        user.user_id,
        Some(username.to_ascii_lowercase()),
        "User profile retrieved successfully.",
    )
    .await
}

pub async fn update_profile(
    State(state): State<Arc<ServerState>>,
    Extension(user): Extension<AuthenticatedUser>,
    SensitiveJson(mut changes): SensitiveJson<Map<String, Value>>,
) -> Result<StandardResponse, ErrorResponse> {
    validate_changes(&mut changes)?;
    let mut transaction = state.pool.begin().await?;
    if changes.contains_key("avatar") {
        crate::infrastructure::deployment_lock::require_deployment_ownership(&mut transaction)
            .await?;
    }
    super::session::lock_account_session(&mut transaction, &user).await?;
    let current =
        sqlx::query("SELECT avatar, status_message FROM user_profiles WHERE user_id = $1")
            .bind(user.user_id)
            .fetch_one(&mut *transaction)
            .await?;
    if changes
        .get("status_expires_at")
        .is_some_and(|expiration| !expiration.is_null())
        && !changes.contains_key("status_message")
        && current.get::<Option<String>, _>("status_message").is_none()
    {
        return Err(ErrorResponse::Validation(
            "A status expiration requires a status message.".to_string(),
        ));
    }
    if let Some(zone) = changes.get("time_zone").and_then(Value::as_str) {
        let known: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_timezone_names WHERE name = $1)")
                .bind(zone)
                .fetch_one(&mut *transaction)
                .await?;
        if !known {
            return Err(ErrorResponse::Validation("Unknown time zone.".to_string()));
        }
    }

    if let Some(settings) = changes.remove("visibility") {
        let updated = sqlx::query(
            "UPDATE user_profile_visibility AS current SET visibility = requested.value::profile_visibility
             FROM jsonb_each_text($2) AS requested
             WHERE current.user_id = $1 AND current.field = requested.key"
        ).bind(user.user_id).bind(&settings).execute(&mut *transaction).await?;
        if updated.rows_affected() as usize != settings.as_object().map_or(0, Map::len) {
            return Err(ErrorResponse::Validation(
                "Unknown profile visibility field.".to_string(),
            ));
        }
    }
    let previous_avatar = changes
        .contains_key("avatar")
        .then(|| current.get::<Option<String>, _>("avatar"))
        .flatten();
    // Keep the writable column list explicit so a request cannot replace the owner or timestamps.
    sqlx::query(
        "UPDATE user_profiles AS profile SET
            (nickname, avatar, cover_image, bio, about, preferred_form_of_address, pronouns, gender,
             birthday_month, birthday_day, location, time_zone, occupation, organization, status_message, status_expires_at) =
            (SELECT nickname, avatar, cover_image, bio, about, preferred_form_of_address, pronouns, gender,
                    birthday_month, birthday_day, location, time_zone, occupation, organization, status_message, status_expires_at
             FROM jsonb_populate_record(profile, $2)),
            updated_at = clock_timestamp()
         WHERE user_id = $1"
    ).bind(user.user_id).bind(Value::Object(changes)).execute(&mut *transaction).await?;
    let response = own_profile(
        &mut transaction,
        user.user_id,
        "User profile updated successfully.",
    )
    .await?;
    transaction.commit().await?;
    super::avatar::remove_previous_avatar(&state, previous_avatar.as_deref()).await;
    Ok(response)
}
