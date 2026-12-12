use crate::ServerState;
use crate::common::StandardResponse;
use crate::common::error::ErrorResponse;
use crate::middleware::authenticate::AuthenticatedUser;
use axum::Extension;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;
use std::sync::Arc;

#[derive(Debug, Deserialize)]
pub struct SearchUsersQuery {
    pub username: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub offset: Option<u32>,
}

// Keep contact details private in directory search results.
pub async fn search_users(
    State(state): State<Arc<ServerState>>,
    Extension(_auth_user): Extension<AuthenticatedUser>,
    Query(params): Query<SearchUsersQuery>,
) -> Result<StandardResponse, ErrorResponse> {
    let username = params
        .username
        .as_deref()
        .filter(|username| !username.is_empty())
        .ok_or_else(|| {
            ErrorResponse::Validation("A non-empty username is required.".to_string())
        })?;

    // Cap the page size at 50 rows per request.
    let limit = params.limit.unwrap_or(20).min(50);
    if limit == 0 {
        return Err(ErrorResponse::Validation(
            "Search page limit must be at least 1.".to_string(),
        ));
    }
    let offset = params.offset.unwrap_or(0);

    let rows = sqlx::query(
        "SELECT username, nickname, bio, avatar FROM users \
         WHERE is_enabled = true AND email_verified_at IS NOT NULL AND username ILIKE '%' || $1 || '%' \
         ORDER BY created_at DESC, id DESC LIMIT $2 OFFSET $3",
    )
    .bind(username).bind(i64::from(limit)).bind(i64::from(offset)).fetch_all(&state.pool).await?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM users \
         WHERE is_enabled = true AND email_verified_at IS NOT NULL AND username ILIKE '%' || $1 || '%'",
    )
    .bind(username).fetch_one(&state.pool).await?;

    let users: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            json!({
                "username": row.get::<String, _>("username"),
                "nickname": row.get::<Option<String>, _>("nickname"),
                "bio": row.get::<Option<String>, _>("bio"),
                "avatar": row.get::<Option<String>, _>("avatar"),
            })
        })
        .collect();

    Ok(StandardResponse::success(
        StatusCode::OK,
        "Users searched successfully.".to_string(),
        json!({
            "users": users,
            "count": count,
            "limit": limit,
            "offset": offset,
        }),
    ))
}
