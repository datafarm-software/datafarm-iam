//! Configuration, read from the environment (a `.env` file is loaded in `main`).

use std::net::SocketAddr;

#[derive(Debug, Clone)]
pub struct Config {
    /// Realm issuer URL, e.g. `http://keycloak:8080/realms/DataFarm`. Must be
    /// the same hostname the browser uses, or the `iss` claim won't match.
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// Base URL of the admin API, e.g. `http://localhost:8080`.
    pub api_base_url: String,
    /// Where browsers reach this UI. Used to build the redirect URIs.
    pub public_url: String,
    pub bind: SocketAddr,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let get = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("{k} must be set"))
        };
        let bind = std::env::var("UI_BIND").unwrap_or_else(|_| "0.0.0.0:8083".into());
        let bind = bind
            .parse()
            .map_err(|e| format!("UI_BIND `{bind}` is not a socket address: {e}"))?;
        Ok(Self {
            issuer: get("KEYCLOAK_ISSUER")?.trim_end_matches('/').to_string(),
            client_id: get("UI_CLIENT_ID")?,
            client_secret: get("UI_CLIENT_SECRET")?,
            api_base_url: get("API_BASE_URL")?.trim_end_matches('/').to_string(),
            public_url: get("UI_PUBLIC_URL")?.trim_end_matches('/').to_string(),
            bind,
        })
    }

    pub fn redirect_uri(&self) -> String {
        format!("{}/auth/callback", self.public_url)
    }

    pub fn post_logout_uri(&self) -> String {
        format!("{}/", self.public_url)
    }

    /// Session cookies get the `Secure` flag when the UI is served over https.
    pub fn secure_cookies(&self) -> bool {
        self.public_url.starts_with("https://")
    }
}
