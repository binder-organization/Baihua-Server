use crate::common::StandardResponse;
use crate::infrastructure::environment::Environment;
use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use thiserror::Error;
use tracing::{error, info, warn};

#[derive(Error, Debug)]
pub enum ErrorResponse {
    #[error("Invalid JSON format: {0}")]
    Json(String),

    #[error("Verification failed: {0}")]
    Validation(String),

    #[error("Internal server error: {0}")]
    InternalError(String),

    #[error("Request information error: {0}")]
    BadRequest(String),

    #[error("Database error: {0}")]
    Database(String),

    #[error("Authentication failed: {0}")]
    Authentication(String),

    #[error("Authentication failed.")]
    Credential(&'static str),

    #[error("A refresh request has already been processed.")]
    SessionConflict(&'static str),

    #[error("Insufficient permissions: {0}")]
    Forbidden(String),

    #[error("Too many requests: {0}")]
    TooManyRequests(String),

    #[error("Request timed out: {0}")]
    RequestTimeout(String),

    #[error("Method not allowed: {0}")]
    MethodNotAllowed(String),

    #[error("Request body too large: {0}")]
    PayloadTooLarge(String),

    #[error("Service unavailable: {0}")]
    ServiceUnavailable(String),

    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Conflict: {0}")]
    Conflict(String),
}

impl ErrorResponse {
    pub fn status_code(&self) -> StatusCode {
        match self {
            ErrorResponse::Json(_) => StatusCode::BAD_REQUEST,
            ErrorResponse::Validation(_) => StatusCode::BAD_REQUEST,
            ErrorResponse::BadRequest(_) => StatusCode::BAD_REQUEST,
            ErrorResponse::Authentication(_) | ErrorResponse::Credential(_) => {
                StatusCode::UNAUTHORIZED
            }
            ErrorResponse::Forbidden(_) => StatusCode::FORBIDDEN,
            ErrorResponse::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
            ErrorResponse::RequestTimeout(_) => StatusCode::REQUEST_TIMEOUT,
            ErrorResponse::MethodNotAllowed(_) => StatusCode::METHOD_NOT_ALLOWED,
            ErrorResponse::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            ErrorResponse::ServiceUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            ErrorResponse::NotFound(_) => StatusCode::NOT_FOUND,
            ErrorResponse::Conflict(_) | ErrorResponse::SessionConflict(_) => StatusCode::CONFLICT,
            ErrorResponse::Database(_) | ErrorResponse::InternalError(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }

    pub(crate) fn error_code(&self) -> &'static str {
        match self {
            ErrorResponse::Authentication(_) | ErrorResponse::Credential(_) => {
                "AUTHENTICATION_ERROR"
            }
            ErrorResponse::Forbidden(_) => "FORBIDDEN_ERROR",
            ErrorResponse::Json(_) => "INVALID_JSON_ERROR",
            ErrorResponse::Validation(_) => "VALIDATION_ERROR",
            ErrorResponse::InternalError(_) => "INTERNAL_SERVER_ERROR",
            ErrorResponse::BadRequest(_) => "BAD_REQUEST_ERROR",
            ErrorResponse::Database(_) => "DATABASE_ERROR",
            ErrorResponse::TooManyRequests(_) => "RATE_LIMIT_ERROR",
            ErrorResponse::RequestTimeout(_) => "REQUEST_TIMEOUT_ERROR",
            ErrorResponse::MethodNotAllowed(_) => "METHOD_NOT_ALLOWED_ERROR",
            ErrorResponse::PayloadTooLarge(_) => "PAYLOAD_TOO_LARGE_ERROR",
            ErrorResponse::ServiceUnavailable(_) => "SERVICE_UNAVAILABLE_ERROR",
            ErrorResponse::NotFound(_) => "NOT_FOUND_ERROR",
            ErrorResponse::Conflict(_) | ErrorResponse::SessionConflict(_) => "CONFLICT_ERROR",
        }
    }

    // Message shown to the client.
    // In production, internal and database errors return a generic message
    // to avoid leaking implementation details.
    pub(crate) fn client_message(&self) -> String {
        match self {
            ErrorResponse::InternalError(_) | ErrorResponse::Database(_) => {
                if Environment::from_environment().is_production() {
                    "An internal error occurred. Please try again later.".to_string()
                } else {
                    self.to_string()
                }
            }
            Self::SessionConflict("DEVICE_LIMIT_REACHED") => {
                "Login device limit reached.".to_string()
            }
            _ => self.to_string(),
        }
    }

    pub(crate) fn reason(&self) -> Option<&'static str> {
        match self {
            Self::Credential(reason) | Self::SessionConflict(reason) => Some(*reason),
            _ => None,
        }
    }

    fn to_response(&self) -> StandardResponse {
        let mut response = StandardResponse::error(
            self.status_code(),
            self.error_code().to_string(),
            self.client_message(),
        );
        response.body.reason = self.reason().map(str::to_string);
        response
    }
}

impl IntoResponse for ErrorResponse {
    fn into_response(self) -> Response {
        let response = self.to_response();

        // Log error.
        if response.status.is_server_error() {
            warn!(
                status = %response.status,
                code = response.body.code,
                response_id = %response.body.response_id,
                "Server returned an error."
            );
        } else {
            info!(
                "Server returned an error: HTTP status code: '{}', code: '{}', message: '{}', ID: '{}'.",
                response.status,
                response.body.code,
                response.body.message,
                response.body.response_id
            );
        }

        (response.status, Json(response.body)).into_response()
    }
}

// sqlx failures convert via `?` so handlers skip per-call map_err blocks.
// Every variant, including RowNotFound, surfaces as a Database error.
impl From<sqlx::Error> for ErrorResponse {
    fn from(error: sqlx::Error) -> Self {
        if let Some(database_error) = error.as_database_error() {
            // Database messages can contain row values; retain only diagnostic categories.
            error!(
                database_error_code = ?database_error.code(),
                database_constraint = database_error.constraint(),
                database_table = database_error.table(),
                "DB operation failed."
            );
        } else {
            let category = match &error {
                sqlx::Error::Configuration(_) => "configuration",
                sqlx::Error::InvalidArgument(_) => "invalid_argument",
                sqlx::Error::Io(_) => "connection_io",
                sqlx::Error::Tls(_) => "transport_security",
                sqlx::Error::Protocol(_) => "protocol",
                sqlx::Error::RowNotFound => "row_not_found",
                sqlx::Error::TypeNotFound { .. } => "type_not_found",
                sqlx::Error::ColumnIndexOutOfBounds { .. } => "column_index_out_of_bounds",
                sqlx::Error::ColumnNotFound(_) => "column_not_found",
                sqlx::Error::ColumnDecode { .. } => "column_decode",
                sqlx::Error::Encode(_) => "encode",
                sqlx::Error::Decode(_) => "decode",
                sqlx::Error::AnyDriverError(_) => "driver",
                sqlx::Error::PoolTimedOut => "pool_timeout",
                sqlx::Error::PoolClosed => "pool_closed",
                sqlx::Error::WorkerCrashed => "worker_crashed",
                sqlx::Error::Migrate(_) => "migration",
                sqlx::Error::InvalidSavePointStatement => "invalid_savepoint",
                sqlx::Error::BeginFailed => "transaction_begin_failed",
                _ => "unknown",
            };
            error!(database_error_kind = category, "DB operation failed.");
        }
        ErrorResponse::Database(error.to_string())
    }
}
