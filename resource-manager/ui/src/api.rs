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
    /// The API refused the request as invalid or conflicting (400/409/422); carries its message.
    #[error("rejected: {0}")]
    Rejected(String),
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

#[derive(Debug, Clone, Deserialize)]
pub struct TreeNode {
    pub id: Uuid,
    pub parent_id: Option<Uuid>,
    pub name: String,
    pub kc_org_alias: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NodeInfo {
    pub parent_id: Option<Uuid>,
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeviceDto {
    pub device_id: String,
    pub name: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UserDto {
    pub id: String,
    pub email: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NodeGrantDto {
    pub id: Uuid,
    pub node_id: Uuid,
    pub email: String,
    pub role: String,
    pub expires_at: Option<String>,
    #[serde(default)]
    pub expired: bool,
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
        let req = self.http.get(format!("{}{path}", self.base)).bearer_auth(token);
        let value = Self::send(req).await?;
        serde_json::from_value(value).map_err(|e| ApiError::Transport(e.to_string()))
    }

    /// A state-changing call. `body` is sent as JSON when present.
    pub async fn write(
        &self,
        method: reqwest::Method,
        token: &str,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, ApiError> {
        let mut req = self.http.request(method, format!("{}{path}", self.base)).bearer_auth(token);
        if let Some(b) = body {
            req = req.json(&b);
        }
        Self::send(req).await
    }

    async fn send(req: reqwest::RequestBuilder) -> Result<serde_json::Value, ApiError> {
        let resp = req.send().await.map_err(|e| ApiError::Transport(e.to_string()))?;
        let code = resp.status().as_u16();
        match code {
            200..=299 => {
                let bytes = resp.bytes().await.map_err(|e| ApiError::Transport(e.to_string()))?;
                if bytes.is_empty() {
                    return Ok(serde_json::Value::Null);
                }
                serde_json::from_slice(&bytes).map_err(|e| ApiError::Transport(e.to_string()))
            }
            401 => Err(ApiError::Unauthorized),
            403 => Err(ApiError::Forbidden),
            404 => Err(ApiError::NotFound),
            400 | 409 | 422 => {
                let msg = resp
                    .json::<serde_json::Value>()
                    .await
                    .ok()
                    .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
                    .unwrap_or_else(|| "The API rejected the request.".into());
                Err(ApiError::Rejected(msg))
            }
            code => Err(ApiError::Upstream(code)),
        }
    }

    pub async fn pending_users(&self, token: &str) -> Result<Vec<UserDto>, ApiError> {
        self.get(token, "/v1/users/pending").await
    }

    pub async fn tree(&self, token: &str, node: Uuid) -> Result<Vec<TreeNode>, ApiError> {
        self.get(token, &format!("/v1/nodes/{node}/tree")).await
    }

    pub async fn node(&self, token: &str, node: Uuid) -> Result<NodeInfo, ApiError> {
        self.get(token, &format!("/v1/nodes/{node}")).await
    }

    pub async fn node_devices(&self, token: &str, node: Uuid) -> Result<Vec<DeviceDto>, ApiError> {
        self.get(token, &format!("/v1/nodes/{node}/devices")).await
    }

    pub async fn node_users(&self, token: &str, node: Uuid) -> Result<Vec<UserDto>, ApiError> {
        self.get(token, &format!("/v1/nodes/{node}/users")).await
    }

    pub async fn node_grants(&self, token: &str, node: Uuid) -> Result<Vec<NodeGrantDto>, ApiError> {
        self.get(token, &format!("/v1/nodes/{node}/grants")).await
    }

    /// Active grants of a user (`GET /v1/users/{id}/grants`).
    pub async fn user_grants(&self, token: &str, user_id: &str) -> Result<Vec<GrantDto>, ApiError> {
        self.get(token, &format!("/v1/users/{user_id}/grants")).await
    }
}
