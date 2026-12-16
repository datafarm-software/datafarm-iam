//! Minimal OpenID Connect relying party: authorization code + PKCE (S256),
//! refresh, and RP-initiated logout against Keycloak.
//!
//! The ID token comes straight from the token endpoint over the back channel,
//! so (per OIDC Core 3.1.3.7) its signature isn't re-verified; `iss`, `aud`,
//! `azp`, `exp` and `nonce` are checked.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::OnceCell;
use url::Url;

use crate::{
    config::Config,
    util::{b64url, b64url_decode, ct_eq},
};

#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("identity provider unreachable: {0}")]
    Transport(String),
    #[error("identity provider rejected the request: {0}")]
    Rejected(String),
    #[error("invalid ID token: {0}")]
    InvalidIdToken(&'static str),
}

#[derive(Debug, Clone, Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    end_session_endpoint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TokenSet {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    /// Unix seconds.
    pub expires_at: i64,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: Option<String>,
    id_token: Option<String>,
    expires_in: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct Identity {
    pub sub: String,
    pub name: String,
    pub email: Option<String>,
}

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub struct OidcClient {
    cfg: Config,
    http: reqwest::Client,
    discovery: OnceCell<Discovery>,
}

pub fn pkce_challenge(verifier: &str) -> String {
    b64url(&Sha256::digest(verifier.as_bytes()))
}

impl OidcClient {
    pub fn new(cfg: Config, http: reqwest::Client) -> Self {
        Self { cfg, http, discovery: OnceCell::new() }
    }

    /// Discovery is fetched lazily so the UI can start before Keycloak is up.
    async fn discovery(&self) -> Result<&Discovery, OidcError> {
        self.discovery
            .get_or_try_init(|| async {
                let url = format!("{}/.well-known/openid-configuration", self.cfg.issuer);
                let d: Discovery = self
                    .http
                    .get(&url)
                    .send()
                    .await
                    .and_then(|r| r.error_for_status())
                    .map_err(|e| OidcError::Transport(e.to_string()))?
                    .json()
                    .await
                    .map_err(|e| OidcError::Transport(e.to_string()))?;
                if d.issuer != self.cfg.issuer {
                    return Err(OidcError::Rejected(format!(
                        "discovery issuer `{}` differs from KEYCLOAK_ISSUER `{}`",
                        d.issuer, self.cfg.issuer
                    )));
                }
                Ok(d)
            })
            .await
    }

    pub async fn authorization_url(&self, state: &str, nonce: &str, verifier: &str) -> Result<String, OidcError> {
        let d = self.discovery().await?;
        let mut url = Url::parse(&d.authorization_endpoint).map_err(|e| OidcError::Rejected(e.to_string()))?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.cfg.client_id)
            .append_pair("redirect_uri", &self.cfg.redirect_uri())
            .append_pair("scope", "openid profile email")
            .append_pair("state", state)
            .append_pair("nonce", nonce)
            .append_pair("code_challenge", &pkce_challenge(verifier))
            .append_pair("code_challenge_method", "S256");
        Ok(url.into())
    }

    async fn token_request(&self, form: &[(&str, &str)]) -> Result<TokenResponse, OidcError> {
        let d = self.discovery().await?;
        let resp = self
            .http
            .post(&d.token_endpoint)
            .basic_auth(&self.cfg.client_id, Some(&self.cfg.client_secret))
            .form(form)
            .send()
            .await
            .map_err(|e| OidcError::Transport(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return if status.is_server_error() {
                Err(OidcError::Transport(format!("token endpoint returned {status}")))
            } else {
                Err(OidcError::Rejected(format!("token endpoint returned {status}: {body}")))
            };
        }
        resp.json().await.map_err(|e| OidcError::Transport(e.to_string()))
    }

    fn token_set(r: TokenResponse) -> TokenSet {
        TokenSet {
            access_token: r.access_token,
            refresh_token: r.refresh_token,
            id_token: r.id_token,
            expires_at: now() + r.expires_in.unwrap_or(60),
        }
    }

    /// Exchange the authorization code and validate the ID token.
    pub async fn exchange_code(
        &self,
        code: &str,
        verifier: &str,
        nonce: &str,
    ) -> Result<(TokenSet, Identity), OidcError> {
        let redirect = self.cfg.redirect_uri();
        let r = self
            .token_request(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", &redirect),
                ("code_verifier", verifier),
            ])
            .await?;
        let tokens = Self::token_set(r);
        let id_token = tokens.id_token.as_deref().ok_or(OidcError::InvalidIdToken("missing"))?;
        let identity = self.validate_id_token(id_token, nonce)?;
        Ok((tokens, identity))
    }

    pub async fn refresh(&self, refresh_token: &str, keep_id_token: Option<String>) -> Result<TokenSet, OidcError> {
        let r = self
            .token_request(&[("grant_type", "refresh_token"), ("refresh_token", refresh_token)])
            .await?;
        let mut t = Self::token_set(r);
        // Keep the old refresh/id token if the provider didn't rotate them.
        t.refresh_token.get_or_insert_with(|| refresh_token.to_string());
        if t.id_token.is_none() {
            t.id_token = keep_id_token;
        }
        Ok(t)
    }

    fn validate_id_token(&self, id_token: &str, nonce: &str) -> Result<Identity, OidcError> {
        let bad = OidcError::InvalidIdToken;
        let payload = id_token.split('.').nth(1).ok_or(bad("malformed"))?;
        let bytes = b64url_decode(payload).ok_or(bad("malformed"))?;
        let c: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| bad("malformed"))?;
        if c["iss"].as_str() != Some(self.cfg.issuer.as_str()) {
            return Err(bad("issuer mismatch"));
        }
        let aud_ok = match &c["aud"] {
            serde_json::Value::String(s) => s == &self.cfg.client_id,
            serde_json::Value::Array(a) => a.iter().any(|v| v.as_str() == Some(self.cfg.client_id.as_str())),
            _ => false,
        };
        if !aud_ok {
            return Err(bad("audience mismatch"));
        }
        if let Some(azp) = c["azp"].as_str()
            && azp != self.cfg.client_id
        {
            return Err(bad("authorized party mismatch"));
        }
        if c["exp"].as_i64().is_none_or(|exp| exp <= now()) {
            return Err(bad("expired"));
        }
        if !c["nonce"].as_str().is_some_and(|n| ct_eq(n, nonce)) {
            return Err(bad("nonce mismatch"));
        }
        let sub = c["sub"].as_str().ok_or(bad("no subject"))?.to_string();
        let email = c["email"].as_str().map(str::to_string);
        let name = c["name"]
            .as_str()
            .or(c["preferred_username"].as_str())
            .or(email.as_deref())
            .unwrap_or("DataFarm user")
            .to_string();
        Ok(Identity { sub, name, email })
    }

    /// URL that ends the Keycloak session and comes back to the UI.
    pub async fn logout_url(&self, id_token_hint: Option<&str>) -> Result<Option<String>, OidcError> {
        let d = self.discovery().await?;
        let Some(ep) = &d.end_session_endpoint else { return Ok(None) };
        let mut url = Url::parse(ep).map_err(|e| OidcError::Rejected(e.to_string()))?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("client_id", &self.cfg.client_id)
                .append_pair("post_logout_redirect_uri", &self.cfg.post_logout_uri());
            if let Some(h) = id_token_hint {
                q.append_pair("id_token_hint", h);
            }
        }
        Ok(Some(url.into()))
    }
}
