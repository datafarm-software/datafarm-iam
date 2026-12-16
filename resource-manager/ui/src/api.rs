//! Client for the admin API. Every call carries the logged-in user's own
//! access token (ADR 0003); the API decides what that user may do.

use serde::{Deserialize, de::DeserializeOwned};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// The token was rejected: log in again.
    #[error("not authenticated")]
    Unauthorized,
    #[error("forbidden")]
    Forbidden,
    #[error("not found")]
    NotFound,
    #[error("api returned {0}")]
    Upstream(u16),
    #[error("api unreachable: {0}")]
    Transport(String),
}

#[derive(Debug, Clone, Deserialize)]
pub struct GrantDto {
    pub node_id: Uuid,
    #[serde(default)]
    pub role: String,
}

#[derive(Clone)]
pub struct ApiClient {
    http: reqwest::Client,
    base: String,
}

impl ApiClient {
    pub fn new(base: String, http: reqwest::Client) -> Self {
        Self { http, base }
    }

    pub async fn get<T: DeserializeOwned>(&self, token: &str, path: &str) -> Result<T, ApiError> {
        let resp = self
            .http
            .get(format!("{}{path}", self.base))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| ApiError::Transport(e.to_string()))?;
        let status = resp.status();
        match status.as_u16() {
            200..=299 => resp.json().await.map_err(|e| ApiError::Transport(e.to_string())),
            401 => Err(ApiError::Unauthorized),
            403 => Err(ApiError::Forbidden),
            404 => Err(ApiError::NotFound),
            code => Err(ApiError::Upstream(code)),
        }
    }

    /// Active grants of a user (`GET /v1/users/{id}/grants`).
    pub async fn user_grants(&self, token: &str, user_id: &str) -> Result<Vec<GrantDto>, ApiError> {
        self.get(token, &format!("/v1/users/{user_id}/grants")).await
    }
}
