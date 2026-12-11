//! Authentication and authorization for the admin API.
//!
//! Three separate gates, in order:
//! 1. the bearer token is a valid Keycloak JWT (signature, issuer, expiry);
//! 2. its `azp` is on the allowlist of DataFarm's own first-party clients;
//! 3. the caller holds an active `admin` grant on the target node or an ancestor
//!    (see [`AppState::authorize`]).

use std::{collections::HashSet, sync::Arc, time::Duration};

use axum::{
    extract::FromRequestParts,
    http::{HeaderMap, request::Parts},
};
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{Jwk, JwkSet},
};
use resources::{
    db::audit::{AuditContext, Channel, Origin},
    writer::IamWriter,
};
use serde::Deserialize;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::error::ApiError;

#[derive(Debug, Deserialize)]
struct Claims {
    sub: String,
    azp: Option<String>,
}

enum KeySource {
    /// Fetch from Keycloak, refreshing when a token names an unknown `kid`.
    Remote { url: String, client: reqwest::Client },
    /// Fixed key set (tests).
    Static,
}

pub struct TokenVerifier {
    issuer: String,
    allowed_azp: HashSet<String>,
    source: KeySource,
    keys: RwLock<JwkSet>,
    last_refresh: RwLock<Option<std::time::Instant>>,
}

/// Don't hammer Keycloak when someone sends tokens with made-up `kid`s.
const MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

impl TokenVerifier {
    /// Verifier that reads the realm's JWKS from Keycloak.
    pub fn remote(issuer: String, allowed_azp: Vec<String>) -> Self {
        let url = format!("{}/protocol/openid-connect/certs", issuer.trim_end_matches('/'));
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("http client");
        Self {
            issuer,
            allowed_azp: allowed_azp.into_iter().collect(),
            source: KeySource::Remote { url, client },
            keys: RwLock::new(JwkSet { keys: vec![] }),
            last_refresh: RwLock::new(None),
        }
    }

    /// Verifier over a fixed key set. For tests.
    pub fn with_static_keys(issuer: String, allowed_azp: Vec<String>, keys: JwkSet) -> Self {
        Self {
            issuer,
            allowed_azp: allowed_azp.into_iter().collect(),
            source: KeySource::Static,
            keys: RwLock::new(keys),
            last_refresh: RwLock::new(None),
        }
    }

    async fn refresh(&self) {
        let KeySource::Remote { url, client } = &self.source else {
            return;
        };
        if let Some(t) = *self.last_refresh.read().await
            && t.elapsed() < MIN_REFRESH_INTERVAL
        {
            return;
        }
        *self.last_refresh.write().await = Some(std::time::Instant::now());
        match client.get(url).send().await.and_then(|r| r.error_for_status()) {
            Ok(r) => match r.json::<JwkSet>().await {
                Ok(set) => *self.keys.write().await = set,
                Err(e) => eprintln!("jwks parse failed: {e}"),
            },
            Err(e) => eprintln!("jwks fetch failed: {e}"),
        }
    }

    async fn find_key(&self, kid: &str) -> Option<Jwk> {
        if let Some(k) = self.keys.read().await.find(kid) {
            return Some(k.clone());
        }
        self.refresh().await;
        self.keys.read().await.find(kid).cloned()
    }

    /// Validates the token and the `azp` allowlist, returning the caller.
    async fn verify(&self, token: &str) -> Result<(String, String), ApiError> {
        let header = decode_header(token).map_err(|_| ApiError::Unauthorized)?;
        // Asymmetric algorithms only: never let the token pick HMAC.
        if !matches!(
            header.alg,
            Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 | Algorithm::ES256 | Algorithm::ES384
        ) {
            return Err(ApiError::Unauthorized);
        }
        let kid = header.kid.ok_or(ApiError::Unauthorized)?;
        let jwk = self.find_key(&kid).await.ok_or(ApiError::Unauthorized)?;
        let key = DecodingKey::from_jwk(&jwk).map_err(|_| ApiError::Unauthorized)?;

        let mut v = Validation::new(header.alg);
        v.set_issuer(&[&self.issuer]);
        v.validate_aud = false; // Keycloak's `aud` varies by client; `azp` is the gate.
        v.set_required_spec_claims(&["exp", "iss", "sub"]);
        let claims = decode::<Claims>(token, &key, &v)
            .map_err(|_| ApiError::Unauthorized)?
            .claims;

        match claims.azp {
            Some(azp) if self.allowed_azp.contains(&azp) => Ok((claims.sub, azp)),
            _ => Err(ApiError::Forbidden("client not permitted")),
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub writer: Arc<IamWriter>,
    pub verifier: Arc<TokenVerifier>,
}

/// An authenticated caller from an allowed client. Says nothing yet about what they
/// may administer: use [`AppState::authorize`].
#[derive(Debug, Clone)]
pub struct Caller {
    pub user_id: String,
    pub azp: String,
    origin: Origin,
}

fn origin_from(h: &HeaderMap) -> Origin {
    let get = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).map(str::to_owned);
    Origin {
        trace_id: get("traceparent"),
        request_id: get("x-request-id"),
        source_ip: get("x-forwarded-for").map(|v| v.split(',').next().unwrap_or("").trim().to_owned()),
        user_agent: get("user-agent"),
    }
}

impl FromRequestParts<AppState> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let token = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(ApiError::Unauthorized)?;
        let (user_id, azp) = state.verifier.verify(token).await?;
        Ok(Caller {
            user_id,
            azp,
            origin: origin_from(&parts.headers),
        })
    }
}

impl AppState {
    /// Requires `caller` to hold an active admin grant on `node` or an ancestor
    /// (`None`: on a root node). On success returns the audit context to pass to the
    /// writer, already carrying the caller, `azp` and the authorizing grant.
    pub async fn authorize(
        &self,
        caller: &Caller,
        node: Option<&Uuid>,
    ) -> Result<AuditContext, ApiError> {
        let grant = self
            .writer
            .find_admin_grant(&caller.user_id, node)
            .await?
            .ok_or(ApiError::Forbidden("admin grant required"))?;
        Ok(
            AuditContext::user(caller.user_id.clone(), Channel::Api, caller.origin.clone())
                .azp(caller.azp.clone())
                .authorized_via(grant),
        )
    }
}
