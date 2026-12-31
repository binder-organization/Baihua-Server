use crate::ServerState;
use crate::common::error::ErrorResponse;
use axum::extract::{FromRequest, Request};
use http_body_util::BodyExt;
use serde::de::DeserializeOwned;
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

pub struct SensitiveJson<Value>(pub Value);

impl<Value: DeserializeOwned> FromRequest<Arc<ServerState>> for SensitiveJson<Value> {
    type Rejection = ErrorResponse;

    async fn from_request(
        request: Request,
        state: &Arc<ServerState>,
    ) -> Result<Self, Self::Rejection> {
        let content_type = request
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        if !content_type.starts_with("application/json") {
            return Err(ErrorResponse::Validation(
                "Content-Type must be 'application/json'.".to_string(),
            ));
        }
        let maximum_size = state.configuration.web.max_body_size as usize;
        let mut body = request.into_body();
        let mut contents = Zeroizing::new(Vec::new());
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| {
                ErrorResponse::PayloadTooLarge(format!(
                    "Request body too large (max {maximum_size} bytes)."
                ))
            })?;
            if let Ok(data) = frame.into_data() {
                let exceeds_limit = data.len() > maximum_size.saturating_sub(contents.len());
                if !exceeds_limit {
                    let required_size = contents.len() + data.len();
                    if required_size > contents.capacity() {
                        let mut expanded = Zeroizing::new(Vec::with_capacity(
                            required_size
                                .max(contents.capacity().saturating_mul(2))
                                .min(maximum_size),
                        ));
                        expanded.extend_from_slice(&contents);
                        contents = expanded;
                    }
                    contents.extend_from_slice(&data);
                }
                if let Ok(mut data) = data.try_into_mut() {
                    data.as_mut().zeroize();
                }
                if exceeds_limit {
                    return Err(ErrorResponse::PayloadTooLarge(format!(
                        "Request body too large (max {maximum_size} bytes)."
                    )));
                }
            }
        }
        let value = serde_json::from_slice(&contents).map_err(|error| {
            ErrorResponse::Json(format!(
                "Invalid request data at line {}, column {}.",
                error.line(),
                error.column()
            ))
        })?;
        Ok(Self(value))
    }
}
