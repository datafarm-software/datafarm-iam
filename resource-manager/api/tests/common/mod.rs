//! Test harness: a signing key whose public half is served as the verifier's JWKS,
//! a token minter, and an app builder wired to a per-test database.
//! The key in `test_ec_key.pem` is a throwaway used only by tests.
#![allow(dead_code)]

#[path = "../../../resources/tests/common/fixtures.rs"]
pub mod fixtures;

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Request, Response, StatusCode},
};
use http_body_util::BodyExt;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, jwk::JwkSet};
use resources::writer::IamWriter;
use resources_api::{
    auth::{AppState, TokenVerifier},
    routes::admin_router,
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;

pub const ISSUER: &str = "https://auth.test/realms/datafarm";
pub const FIRST_PARTY: &str = "datafarm-admin-ui";
pub const THIRD_PARTY: &str = "some-vendor-app";
const KID: &str = "test-key-1";
const PEM: &str = include_str!("test_ec_key.pem");

fn jwks() -> JwkSet {
    serde_json::from_value(json!({"keys": [{
        "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": KID,
        "x": "5ucbS4vqZorroi0poMG1_8YZa4uBR0BDtZ0UyXxZ2iw",
        "y": "icEjnt78ugfktcpJvSYS7kALzaZwDkqg-8l9VEYA2xY",
    }]}))
    .unwrap()
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Mint a token with full control over claims.
pub fn mint(sub: &str, azp: Option<&str>, iss: &str, exp: i64) -> String {
    let mut claims = json!({"sub": sub, "iss": iss, "exp": exp});
    if let Some(a) = azp {
        claims["azp"] = json!(a);
    }
    let mut h = Header::new(Algorithm::ES256);
    h.kid = Some(KID.into());
    encode(
        &h,
        &claims,
        &EncodingKey::from_ec_pem(PEM.as_bytes()).unwrap(),
    )
    .unwrap()
}

/// A valid token from the first-party client.
pub fn token_for(sub: &str) -> String {
    mint(sub, Some(FIRST_PARTY), ISSUER, now() + 300)
}

pub async fn login_to_pool(owner_pool: &PgPool, role: &str) -> PgPool {
    let role = role.to_owned();
    PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |conn, _| {
            let role = role.clone();
            Box::pin(async move {
                sqlx::query("SELECT set_config('role', $1, false)")
                    .bind(role)
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect_with(owner_pool.connect_options().as_ref().clone())
        .await
        .expect("login to pool")
}

pub struct TestApp {
    pub router: Router,
    pub writer: Arc<IamWriter>,
}

pub async fn app(owner_pool: &PgPool) -> TestApp {
    let pool = login_to_pool(owner_pool, "resource_manager").await;
    let writer = Arc::new(IamWriter::new(pool).await.unwrap());
    let verifier = Arc::new(TokenVerifier::with_static_keys(
        ISSUER.into(),
        vec![FIRST_PARTY.into()],
        jwks(),
    ));
    let state = AppState {
        writer: writer.clone(),
        verifier,
    };
    let (router, _) = admin_router(state).split_for_parts();
    TestApp { router, writer }
}

impl TestApp {
    pub async fn call(
        &self,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let body = match body {
            Some(b) => {
                req = req.header("content-type", "application/json");
                Body::from(b.to_string())
            }
            None => Body::empty(),
        };
        let res: Response<Body> = self
            .router
            .clone()
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, json)
    }
}

#[macro_export]
macro_rules! api_test {
    ($name:ident, $body:expr) => {
        #[sqlx::test(
            migrations = "../resources/migrations",
            fixtures(
                path = "../../resources/tests/fixtures",
                scripts("nodes", "users", "grants", "devices")
            )
        )]
        async fn $name(pool: sqlx::PgPool) {
            let app = $crate::common::app(&pool).await;
            #[allow(clippy::redundant_closure_call)]
            ($body)(app, pool).await
        }
    };
}
