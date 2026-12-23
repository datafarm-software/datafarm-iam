//! End-to-end tests of the UI against a fake Keycloak and a fake admin API.
//! The UI router is driven in-process; the fakes are real HTTP servers.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering},
    },
};

use axum::{
    Form, Json, Router,
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, Request, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use ui::config::Config;

const CLIENT_ID: &str = "datafarm-admin-ui";
const CLIENT_SECRET: &str = "s3cret";
const SUB: &str = "11111111-1111-1111-1111-111111111111";

// ---------- fake Keycloak ----------

struct Oidc {
    issuer: String,
    /// code -> (code_challenge, nonce)
    codes: Mutex<HashMap<String, (String, String)>>,
    expires_in: AtomicI64,
    reject_refresh: AtomicBool,
    wrong_nonce: AtomicBool,
    refreshes: AtomicUsize,
}

fn jwt(claims: Value) -> String {
    format!(
        "{}.{}.sig",
        B64.encode(r#"{"alg":"none"}"#),
        B64.encode(claims.to_string())
    )
}

async fn discovery(State(o): State<Arc<Oidc>>) -> Json<Value> {
    let i = &o.issuer;
    Json(json!({
        "issuer": i,
        "authorization_endpoint": format!("{i}/protocol/openid-connect/auth"),
        "token_endpoint": format!("{i}/protocol/openid-connect/token"),
        "end_session_endpoint": format!("{i}/protocol/openid-connect/logout"),
    }))
}

async fn token(
    State(o): State<Arc<Oidc>>,
    headers: HeaderMap,
    Form(f): Form<HashMap<String, String>>,
) -> axum::response::Response {
    let expected = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
    );
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        != Some(expected.as_str())
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid_client"})),
        )
            .into_response();
    }
    let bad = |e: &str| (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response();
    let expires_in = o.expires_in.load(Ordering::SeqCst);
    match f.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            let Some((challenge, nonce)) = o
                .codes
                .lock()
                .unwrap()
                .remove(f.get("code").map(String::as_str).unwrap_or(""))
            else {
                return bad("invalid_grant");
            };
            let verifier = f.get("code_verifier").cloned().unwrap_or_default();
            if B64.encode(Sha256::digest(verifier.as_bytes())) != challenge {
                return bad("invalid_grant");
            }
            if f.get("redirect_uri").map(String::as_str) != Some("http://ui.test/auth/callback") {
                return bad("invalid_grant");
            }
            let nonce = if o.wrong_nonce.load(Ordering::SeqCst) {
                "other".to_string()
            } else {
                nonce
            };
            let id_token = jwt(json!({
                "iss": o.issuer, "aud": CLIENT_ID, "azp": CLIENT_ID, "sub": SUB,
                "exp": 4_000_000_000i64, "nonce": nonce,
                "name": "Ada Lovelace", "email": "ada@datafarm.co.za",
            }));
            Json(json!({"access_token": "access-1", "refresh_token": "refresh-1", "id_token": id_token, "expires_in": expires_in}))
                .into_response()
        }
        Some("refresh_token") => {
            if o.reject_refresh.load(Ordering::SeqCst)
                || f.get("refresh_token").map(String::as_str) != Some("refresh-1")
            {
                return bad("invalid_grant");
            }
            o.refreshes.fetch_add(1, Ordering::SeqCst);
            Json(json!({"access_token": "access-2", "refresh_token": "refresh-1", "expires_in": 300})).into_response()
        }
        _ => bad("unsupported_grant_type"),
    }
}

async fn spawn(router: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    format!("http://{addr}")
}

async fn spawn_oidc() -> Arc<Oidc> {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}/realms/test", l.local_addr().unwrap());
    let o = Arc::new(Oidc {
        issuer,
        codes: Default::default(),
        expires_in: AtomicI64::new(300),
        reject_refresh: AtomicBool::new(false),
        wrong_nonce: AtomicBool::new(false),
        refreshes: AtomicUsize::new(0),
    });
    let r = Router::new()
        .route(
            "/realms/test/.well-known/openid-configuration",
            get(discovery),
        )
        .route("/realms/test/protocol/openid-connect/token", post(token))
        .with_state(o.clone());
    tokio::spawn(async move { axum::serve(l, r).await.unwrap() });
    o
}

// ---------- fake admin API ----------

struct Api {
    /// What `GET /v1/users/{id}/grants` answers.
    reply: Mutex<(u16, Value)>,
    /// Bearer tokens the API accepts.
    accepted: Mutex<Vec<String>>,
    seen: Mutex<Vec<(String, String)>>,
    /// Canned answers for everything else, keyed `"METHOD /path"`. Writes with no entry answer 204.
    routes: Mutex<HashMap<String, (u16, Value)>>,
    /// Every non-grants-list request: (method, path, JSON body, bearer token).
    calls: Mutex<Vec<(String, String, Value, String)>>,
}

const ROOT: &str = "22222222-2222-2222-2222-222222222222";
const CHILD: &str = "33333333-3333-3333-3333-333333333333";

async fn anything(
    State(a): State<Arc<Api>>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let token = bearer.strip_prefix("Bearer ").unwrap_or("").to_string();
    if !a.accepted.lock().unwrap().iter().any(|t| *t == token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let path = uri.path().to_string();
    a.calls.lock().unwrap().push((
        method.to_string(),
        path.clone(),
        serde_json::from_slice(&body).unwrap_or(Value::Null),
        token,
    ));
    match a.routes.lock().unwrap().get(&format!("{method} {path}")) {
        Some((code, body)) => {
            (StatusCode::from_u16(*code).unwrap(), Json(body.clone())).into_response()
        }
        None if method == axum::http::Method::GET => StatusCode::NOT_FOUND.into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

fn default_routes() -> HashMap<String, (u16, Value)> {
    let mut r = HashMap::new();
    r.insert(
        format!("GET /v1/nodes/{ROOT}/tree"),
        (
            200,
            json!([
                {"id": ROOT, "parent_id": null, "name": "Farm <One>", "kc_org_alias": "org-1"},
                {"id": CHILD, "parent_id": ROOT, "name": "Barn", "kc_org_alias": null},
            ]),
        ),
    );
    r.insert(
        format!("GET /v1/nodes/{ROOT}/devices"),
        (200, json!([{"device_id": "dev-1", "name": "Gate sensor"}])),
    );
    r.insert(
        format!("GET /v1/nodes/{ROOT}/users"),
        (200, json!([{"id": SUB, "email": "ada@example.com"}])),
    );
    r.insert(
        format!("GET /v1/nodes/{CHILD}/users"),
        (200, json!([{"id": "u2", "email": "bob@example.com"}])),
    );
    r.insert(format!("GET /v1/nodes/{CHILD}/devices"), (200, json!([])));
    r.insert(
        format!("GET /v1/nodes/{ROOT}/grants"),
        (200, json!([{"id": "aaaaaaaa-0000-0000-0000-000000000001", "node_id": ROOT, "user_id": SUB, "email": "ada@example.com", "role": "admin", "expires_at": null, "expired": false}])),
    );
    r.insert(
        format!("GET /v1/nodes/{CHILD}/grants"),
        (200, json!([
            {"id": "aaaaaaaa-0000-0000-0000-000000000001", "node_id": ROOT, "user_id": SUB, "email": "ada@example.com", "role": "admin", "expires_at": null, "expired": false},
            {"id": "aaaaaaaa-0000-0000-0000-000000000002", "node_id": CHILD, "user_id": "u2", "email": "bob@example.com", "role": "manager", "expires_at": "2027-01-31T23:59:59Z", "expired": false},
        ])),
    );
    r.insert(
        format!("GET /v1/nodes/{CHILD}"),
        (200, json!({"id": CHILD, "parent_id": ROOT})),
    );
    r
}

async fn grants(
    State(a): State<Arc<Api>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> axum::response::Response {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    a.seen.lock().unwrap().push((id, bearer.clone()));
    let token = bearer.strip_prefix("Bearer ").unwrap_or("");
    if !a.accepted.lock().unwrap().iter().any(|t| t == token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let (code, body) = a.reply.lock().unwrap().clone();
    (StatusCode::from_u16(code).unwrap(), Json(body)).into_response()
}

async fn spawn_api() -> (String, Arc<Api>) {
    let a = Arc::new(Api {
        reply: Mutex::new((200, json!([{"node_id": ROOT, "role": "admin"}]))),
        accepted: Mutex::new(vec!["access-1".into(), "access-2".into()]),
        seen: Default::default(),
        routes: Mutex::new(default_routes()),
        calls: Default::default(),
    });
    let url = spawn(
        Router::new()
            .route("/v1/users/{id}/grants", get(grants))
            .fallback(anything)
            .with_state(a.clone()),
    )
    .await;
    (url, a)
}

// ---------- a tiny browser ----------

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Resp {
    fn location(&self) -> String {
        self.headers
            .get(header::LOCATION)
            .expect("a Location header")
            .to_str()
            .unwrap()
            .to_string()
    }
}

struct Browser {
    app: Router,
    cookie: Option<String>,
}

impl Browser {
    async fn send(&mut self, req: Request<Body>) -> Resp {
        let mut req = req;
        if let Some(c) = &self.cookie {
            req.headers_mut().insert(header::COOKIE, c.parse().unwrap());
        }
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let (parts, body) = resp.into_parts();
        for sc in parts.headers.get_all(header::SET_COOKIE) {
            let sc = sc.to_str().unwrap();
            let pair = sc.split(';').next().unwrap();
            let (name, value) = pair.split_once('=').unwrap();
            if sc.contains("Max-Age=0") || value.is_empty() {
                self.cookie = None;
            } else {
                self.cookie = Some(format!("{name}={value}"));
            }
        }
        let body = String::from_utf8_lossy(&body.collect().await.unwrap().to_bytes()).to_string();
        Resp {
            status: parts.status,
            headers: parts.headers,
            body,
        }
    }

    async fn get(&mut self, path: &str) -> Resp {
        self.send(Request::get(path).body(Body::empty()).unwrap())
            .await
    }

    async fn post_form(&mut self, path: &str, form: &str) -> Resp {
        self.send(
            Request::post(path)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form.to_string()))
                .unwrap(),
        )
        .await
    }
}

struct World {
    browser: Browser,
    oidc: Arc<Oidc>,
    api: Arc<Api>,
}

async fn world() -> World {
    let oidc = spawn_oidc().await;
    let (api_url, api) = spawn_api().await;
    let cfg = Config {
        issuer: oidc.issuer.clone(),
        client_id: CLIENT_ID.into(),
        client_secret: CLIENT_SECRET.into(),
        api_base_url: api_url,
        public_url: "http://ui.test".into(),
        bind: "127.0.0.1:0".parse().unwrap(),
    };
    World {
        browser: Browser {
            app: ui::app(&cfg),
            cookie: None,
        },
        oidc,
        api,
    }
}

fn query(url: &str) -> HashMap<String, String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

impl World {
    /// `GET /login`, approve at the fake Keycloak, and return the callback response.
    async fn log_in(&mut self, return_to: Option<&str>) -> Resp {
        let path = match return_to {
            Some(r) => format!(
                "/login?{}",
                url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("return_to", r)
                    .finish()
            ),
            None => "/login".to_string(),
        };
        let r = self.browser.get(&path).await;
        let q = query(&r.location());
        let code = format!("code-{}", q["state"]);
        self.oidc.codes.lock().unwrap().insert(
            code.clone(),
            (q["code_challenge"].clone(), q["nonce"].clone()),
        );
        self.browser
            .get(&format!("/auth/callback?code={code}&state={}", q["state"]))
            .await
    }
}

fn csrf_of(html: &str) -> String {
    let marker = r#"name="csrf" value=""#;
    let i = html.find(marker).expect("a csrf field") + marker.len();
    html[i..].split('"').next().unwrap().to_string()
}

// ---------- tests ----------

#[tokio::test]
async fn login_round_trip_shows_user_and_calls_api_as_that_user() {
    let mut w = world().await;

    let r = w.browser.get("/").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/login?return_to=%2F");

    let r = w.browser.get("/login").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let auth_url = r.location();
    assert!(auth_url.starts_with(&format!("{}/protocol/openid-connect/auth?", w.oidc.issuer)));
    let q = query(&auth_url);
    assert_eq!(q["client_id"], CLIENT_ID);
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["redirect_uri"], "http://ui.test/auth/callback");
    assert!(q["scope"].contains("openid"));
    let set_cookie = r
        .headers
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        set_cookie.contains("HttpOnly") && set_cookie.contains("SameSite=Lax"),
        "{set_cookie}"
    );

    let cookie_before = w.browser.cookie.clone();
    let r = w.log_in(None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/");
    assert_ne!(
        w.browser.cookie, cookie_before,
        "session id must change on login"
    );

    let r = w.browser.get("/").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Ada Lovelace"));
    assert!(r.body.contains("Farm &lt;One&gt;"));
    let seen = w.api.seen.lock().unwrap().clone();
    assert_eq!(
        seen.last().unwrap(),
        &(SUB.to_string(), "Bearer access-1".to_string())
    );
}

#[tokio::test]
async fn login_returns_to_the_wanted_page_but_never_to_another_site() {
    let mut w = world().await;
    let r = w.browser.get("/?tab=a").await;
    assert_eq!(r.location(), "/login?return_to=%2F%3Ftab%3Da");
    let r = w.log_in(Some("/?tab=a")).await;
    assert_eq!(r.location(), "/?tab=a");

    let mut w = world().await;
    for evil in [
        "//evil.example/x",
        "https://evil.example/",
        "/\\evil.example",
    ] {
        let r = w.log_in(Some(evil)).await;
        assert_eq!(r.location(), "/", "return_to `{evil}` must be ignored");
    }
}

#[tokio::test]
async fn callback_rejects_wrong_state_replays_and_bad_nonce() {
    let mut w = world().await;

    // wrong state
    let r = w.browser.get("/login").await;
    let q = query(&r.location());
    w.oidc.codes.lock().unwrap().insert(
        "c1".into(),
        (q["code_challenge"].clone(), q["nonce"].clone()),
    );
    let r = w.browser.get("/auth/callback?code=c1&state=forged").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // the attempt is single use: even the right state no longer works
    let r = w
        .browser
        .get(&format!("/auth/callback?code=c1&state={}", q["state"]))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // no login in progress at all
    let mut w2 = world().await;
    let r = w2.browser.get("/auth/callback?code=x&state=y").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // Keycloak reports an error
    let r = w2.browser.get("/auth/callback?error=access_denied").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // ID token with the wrong nonce
    w.oidc.wrong_nonce.store(true, Ordering::SeqCst);
    let r = w.log_in(None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(
        w.browser.get("/").await.status.is_redirection(),
        "no session must result"
    );
}

#[tokio::test]
async fn unknown_or_expired_session_goes_to_login() {
    let mut w = world().await;
    w.browser.cookie = Some("df_admin_session=not-a-real-session".into());
    let r = w.browser.get("/").await;
    assert_eq!(r.location(), "/login?return_to=%2F");
}

#[tokio::test]
async fn access_token_is_refreshed_silently_and_refresh_failure_logs_out() {
    let mut w = world().await;
    w.oidc.expires_in.store(1, Ordering::SeqCst); // inside the refresh window straight away
    w.log_in(None).await;

    let r = w.browser.get("/").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(w.oidc.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(
        w.api.seen.lock().unwrap().last().unwrap().1,
        "Bearer access-2"
    );
    // the refreshed token lasts, so no second refresh
    w.browser.get("/").await;
    assert_eq!(w.oidc.refreshes.load(Ordering::SeqCst), 1);

    let mut w = world().await;
    w.oidc.expires_in.store(1, Ordering::SeqCst);
    w.log_in(None).await;
    w.oidc.reject_refresh.store(true, Ordering::SeqCst);
    let r = w.browser.get("/").await;
    assert_eq!(r.location(), "/login?return_to=%2F");
}

#[tokio::test]
async fn api_errors_map_to_pages() {
    let mut w = world().await;
    w.log_in(None).await;

    // 401 from the API: log in again, and come back
    w.api.accepted.lock().unwrap().clear();
    let r = w.browser.get("/").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/login?return_to=%2F");
    w.api.accepted.lock().unwrap().push("access-1".into());

    for code in [403, 404] {
        *w.api.reply.lock().unwrap() = (code, json!({"error": "x"}));
        let r = w.browser.get("/").await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "api {code}");
        assert!(r.body.contains("Not available"));
        assert!(
            r.body.contains("Ada Lovelace"),
            "errors keep the layout, so the user can still log out"
        );
    }

    *w.api.reply.lock().unwrap() = (500, json!({"error": "boom"}));
    let r = w.browser.get("/").await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY);
    assert!(r.body.contains("Something went wrong"));
    assert!(!r.body.contains("boom"));

    // signed in, but no admin grant anywhere
    *w.api.reply.lock().unwrap() = (
        200,
        json!([{"node_id": "22222222-2222-2222-2222-222222222222", "role": "member"}]),
    );
    let r = w.browser.get("/").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("No access"));
    *w.api.reply.lock().unwrap() = (200, json!([]));
    assert!(w.browser.get("/").await.body.contains("No access"));
}

#[tokio::test]
async fn form_posts_need_the_csrf_token() {
    let mut w = world().await;
    w.log_in(None).await;
    let page = w.browser.get("/").await;
    let token = csrf_of(&page.body);

    let r = w.browser.post_form("/logout", "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = w.browser.post_form("/logout", "csrf=wrong").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("Form expired"));
    // still logged in after the rejected attempts
    assert_eq!(w.browser.get("/").await.status, StatusCode::OK);

    // a different session's token doesn't work either
    let mut other = world().await;
    other.log_in(None).await;
    let other_token = csrf_of(&other.browser.get("/").await.body);
    assert_eq!(
        w.browser
            .post_form("/logout", &format!("csrf={other_token}"))
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    // a logged-out visitor can't post either
    let mut anon = world().await;
    assert_eq!(
        anon.browser
            .post_form("/logout", &format!("csrf={token}"))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn logout_ends_both_sessions() {
    let mut w = world().await;
    w.log_in(None).await;
    let token = csrf_of(&w.browser.get("/").await.body);

    let r = w
        .browser
        .post_form("/logout", &format!("csrf={token}"))
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let loc = r.location();
    assert!(
        loc.starts_with(&format!(
            "{}/protocol/openid-connect/logout?",
            w.oidc.issuer
        )),
        "{loc}"
    );
    let q = query(&loc);
    assert_eq!(q["post_logout_redirect_uri"], "http://ui.test/");
    assert_eq!(q["client_id"], CLIENT_ID);
    assert!(q["id_token_hint"].split('.').count() == 3);

    assert!(w.browser.get("/").await.status.is_redirection());
    assert!(
        w.browser.cookie.is_none() || w.browser.get("/").await.location().starts_with("/login")
    );
}

#[tokio::test]
async fn serves_the_stylesheet_with_brand_tokens() {
    let mut w = world().await;
    let r = w.browser.get("/static/app.css").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("--df-blue") && r.body.contains(".site-header"));
}

async fn logged_in() -> World {
    let mut w = world().await;
    w.log_in(None).await;
    w
}

fn calls_of(w: &World, method: &str) -> Vec<(String, Value)> {
    w.api
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.0 == method)
        .map(|c| (c.1.clone(), c.2.clone()))
        .collect()
}

#[tokio::test]
async fn home_shows_the_tree_and_the_roots_detail() {
    let mut w = logged_in().await;
    let r = w.browser.get("/").await;
    assert_eq!(r.status, StatusCode::OK);
    // names are escaped, the org marker shows, the selected node is highlighted
    assert!(r.body.contains(r#"<a href="/nodes/22222222-2222-2222-2222-222222222222" class="sel">Farm &lt;One&gt;</a> <span class="org""#), "{}", r.body);
    assert!(r.body.contains(r#"<details open>"#));
    assert!(
        r.body
            .contains(r#"<a href="/nodes/33333333-3333-3333-3333-333333333333">Barn</a>"#)
    );
    // the detail panel: device, homed user, own direct grant
    assert!(r.body.contains("Gate sensor") && r.body.contains("dev-1"));
    assert!(r.body.contains("ada@example.com"));
    assert!(
        r.body
            .contains("/grants/aaaaaaaa-0000-0000-0000-000000000001/revoke")
    );
    // the picker offers users homed anywhere in the tree
    assert!(
        r.body
            .contains(r#"<option value="u2">bob@example.com</option>"#)
    );
    // every API call carried the user's own token
    assert!(
        w.api
            .calls
            .lock()
            .unwrap()
            .iter()
            .all(|c| c.3 == "access-1")
    );
}

#[tokio::test]
async fn child_page_opens_the_path_and_separates_inherited_grants() {
    let mut w = logged_in().await;
    let r = w.browser.get(&format!("/nodes/{CHILD}")).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains(r#"class="sel">Barn</a>"#));
    assert!(
        r.body.contains("<details open>"),
        "the path to the selected node is open"
    );
    assert!(r.body.contains("(inherited from Farm &#60;One&#62;)"));
    // the inherited grant can't be edited here, the direct one can
    assert!(
        !r.body
            .contains("/grants/aaaaaaaa-0000-0000-0000-000000000001/revoke")
    );
    assert!(
        r.body
            .contains("/grants/aaaaaaaa-0000-0000-0000-000000000002/revoke")
    );
    assert!(r.body.contains(r#"value="2027-01-31""#));
    // a leaf without devices can be deleted; the root cannot
    assert!(r.body.contains(&format!("/nodes/{CHILD}/delete")));
    let root = w.browser.get("/").await;
    assert!(!root.body.contains(&format!("/nodes/{ROOT}/delete")));

    // a node outside the administered trees isn't available
    let r = w
        .browser
        .get("/nodes/99999999-9999-9999-9999-999999999999")
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn node_forms_call_the_api_and_flash_the_outcome() {
    let mut w = logged_in().await;
    let token = csrf_of(&w.browser.get("/").await.body);

    let r = w
        .browser
        .post_form(
            &format!("/nodes/{ROOT}/children"),
            &format!("csrf={token}&name=+Paddock+&kc_org_alias="),
        )
        .await;
    assert_eq!(
        (r.status, r.location()),
        (StatusCode::SEE_OTHER, format!("/nodes/{ROOT}"))
    );
    assert_eq!(
        calls_of(&w, "POST").pop().unwrap(),
        (
            "/v1/nodes".into(),
            json!({"parent_id": ROOT, "name": "Paddock", "kc_org_alias": null})
        )
    );
    assert!(
        w.browser
            .get(&format!("/nodes/{ROOT}"))
            .await
            .body
            .contains("Added")
    );

    w.browser
        .post_form(
            &format!("/nodes/{ROOT}/children"),
            &format!("csrf={token}&name=Org&kc_org_alias=org-9"),
        )
        .await;
    assert_eq!(
        calls_of(&w, "POST").pop().unwrap().1["kc_org_alias"],
        "org-9"
    );

    let r = w
        .browser
        .post_form(
            &format!("/nodes/{CHILD}/rename"),
            &format!("csrf={token}&name=Big+Barn"),
        )
        .await;
    assert_eq!(r.location(), format!("/nodes/{CHILD}"));
    assert_eq!(
        calls_of(&w, "PATCH").pop().unwrap(),
        (format!("/v1/nodes/{CHILD}"), json!({"name": "Big Barn"}))
    );

    // an empty name never reaches the API
    let before = w.api.calls.lock().unwrap().len();
    w.browser
        .post_form(
            &format!("/nodes/{ROOT}/children"),
            &format!("csrf={token}&name=+"),
        )
        .await;
    assert_eq!(w.api.calls.lock().unwrap().len(), before);
    assert!(
        w.browser
            .get(&format!("/nodes/{ROOT}"))
            .await
            .body
            .contains("needs a name")
    );

    // delete goes back to the parent
    let r = w
        .browser
        .post_form(&format!("/nodes/{CHILD}/delete"), &format!("csrf={token}"))
        .await;
    assert_eq!(r.location(), format!("/nodes/{ROOT}"));
    assert_eq!(
        calls_of(&w, "DELETE").pop().unwrap().0,
        format!("/v1/nodes/{CHILD}")
    );
    assert!(
        w.browser
            .get(&format!("/nodes/{ROOT}"))
            .await
            .body
            .contains("Node deleted")
    );

    // an API refusal comes back as a flash message, not an error page
    w.api.routes.lock().unwrap().insert(
        "POST /v1/nodes".into(),
        (422, json!({"error": "maximum depth reached"})),
    );
    let r = w
        .browser
        .post_form(
            &format!("/nodes/{ROOT}/children"),
            &format!("csrf={token}&name=Deep"),
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let page = w.browser.get(&format!("/nodes/{ROOT}")).await;
    assert!(page.body.contains("flash-error") && page.body.contains("maximum depth reached"));

    w.api.routes.lock().unwrap().insert(
        format!("DELETE /v1/nodes/{CHILD}"),
        (409, json!({"error": "node is not empty"})),
    );
    let r = w
        .browser
        .post_form(&format!("/nodes/{CHILD}/delete"), &format!("csrf={token}"))
        .await;
    assert_eq!(r.location(), format!("/nodes/{CHILD}"));
    assert!(
        w.browser
            .get(&format!("/nodes/{CHILD}"))
            .await
            .body
            .contains("node is not empty")
    );
}

#[tokio::test]
async fn grant_forms_call_the_api_and_flash_the_outcome() {
    let mut w = logged_in().await;
    let token = csrf_of(&w.browser.get("/").await.body);
    let gid = "aaaaaaaa-0000-0000-0000-000000000002";

    let r = w
        .browser
        .post_form(
            &format!("/nodes/{CHILD}/grants"),
            &format!("csrf={token}&user_id=u2&role=member&expires_at=2027-02-03"),
        )
        .await;
    assert_eq!(r.location(), format!("/nodes/{CHILD}"));
    assert_eq!(
        calls_of(&w, "POST").pop().unwrap(),
        (
            "/v1/grants".into(),
            json!({"user_id": "u2", "node_id": CHILD, "role": "member", "expires_at": "2027-02-03T23:59:59Z"})
        )
    );
    assert!(w.browser.get("/").await.body.contains("Grant added"));

    w.browser
        .post_form(
            &format!("/nodes/{CHILD}/grants"),
            &format!("csrf={token}&user_id=u2&role=member&expires_at="),
        )
        .await;
    assert_eq!(
        calls_of(&w, "POST").pop().unwrap().1["expires_at"],
        Value::Null
    );

    // a malformed date is rejected before the API is called
    let before = w.api.calls.lock().unwrap().len();
    w.browser
        .post_form(
            &format!("/nodes/{CHILD}/grants"),
            &format!("csrf={token}&user_id=u2&role=member&expires_at=soon"),
        )
        .await;
    assert_eq!(w.api.calls.lock().unwrap().len(), before);
    assert!(
        w.browser
            .get("/")
            .await
            .body
            .contains("The expiry date isn")
    );

    let r = w
        .browser
        .post_form(
            &format!("/grants/{gid}/expiry"),
            &format!("csrf={token}&node_id={CHILD}&expires_at=2028-01-01"),
        )
        .await;
    assert_eq!(r.location(), format!("/nodes/{CHILD}"));
    assert_eq!(
        calls_of(&w, "PATCH").pop().unwrap(),
        (
            format!("/v1/grants/{gid}"),
            json!({"expires_at": "2028-01-01T23:59:59Z"})
        )
    );
    w.browser
        .post_form(
            &format!("/grants/{gid}/expiry"),
            &format!("csrf={token}&node_id={CHILD}&expires_at="),
        )
        .await;
    assert_eq!(
        calls_of(&w, "PATCH").pop().unwrap().1,
        json!({"expires_at": null})
    );

    let r = w
        .browser
        .post_form(
            &format!("/grants/{gid}/revoke"),
            &format!("csrf={token}&node_id={CHILD}"),
        )
        .await;
    assert_eq!(r.location(), format!("/nodes/{CHILD}"));
    assert_eq!(
        calls_of(&w, "DELETE").pop().unwrap().0,
        format!("/v1/grants/{gid}")
    );
    assert!(w.browser.get("/").await.body.contains("Grant revoked"));

    // a duplicate grant (409) and a forbidden change surface as flashes
    w.api.routes.lock().unwrap().insert(
        "POST /v1/grants".into(),
        (
            409,
            json!({"error": "user already has an active grant on this node"}),
        ),
    );
    w.browser
        .post_form(
            &format!("/nodes/{CHILD}/grants"),
            &format!("csrf={token}&user_id=u2&role=admin"),
        )
        .await;
    assert!(
        w.browser
            .get("/")
            .await
            .body
            .contains("already has an active grant")
    );
    w.api.routes.lock().unwrap().insert(
        format!("DELETE /v1/grants/{gid}"),
        (403, json!({"error": "forbidden"})),
    );
    w.browser
        .post_form(
            &format!("/grants/{gid}/revoke"),
            &format!("csrf={token}&node_id={CHILD}"),
        )
        .await;
    assert!(w.browser.get("/").await.body.contains("You don"));
}

#[tokio::test]
async fn pending_users_are_listed_and_placed_for_root_admins() {
    let mut w = logged_in().await;
    // not a root admin: no header link, and the page is not available
    assert!(!w.browser.get("/").await.body.contains("Pending users"));
    assert_eq!(
        w.browser.get("/users/pending").await.status,
        StatusCode::NOT_FOUND
    );

    w.api.routes.lock().unwrap().insert(
        "GET /v1/users/pending".into(),
        (200, json!([{"id": "p1", "email": "new@example.com"}, {"id": "p2", "email": "newer@example.com"}])),
    );
    let home = w.browser.get("/").await;
    assert!(home.body.contains("Pending users (2)"));

    let page = w.browser.get("/users/pending").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("new@example.com") && page.body.contains("newer@example.com"));
    assert!(
        page.body.contains(&format!(
            r#"<option value="{CHILD}">Farm &#60;One&#62; / Barn</option>"#
        )),
        "{}",
        page.body
    );
    let token = csrf_of(&page.body);

    // place with a first role: home node first, then the grant
    let r = w
        .browser
        .post_form(
            "/users/p1/place",
            &format!("csrf={token}&node_id={CHILD}&role=member"),
        )
        .await;
    assert_eq!(
        (r.status, r.location()),
        (StatusCode::SEE_OTHER, "/users/pending".to_string())
    );
    let calls = w.api.calls.lock().unwrap().clone();
    let tail: Vec<_> = calls
        .iter()
        .rev()
        .take(2)
        .rev()
        .map(|c| (c.0.clone(), c.1.clone(), c.2.clone()))
        .collect();
    assert_eq!(
        tail[0],
        (
            "PUT".into(),
            "/v1/users/p1/home-node".into(),
            json!({"node_id": CHILD})
        )
    );
    assert_eq!(
        tail[1],
        (
            "POST".into(),
            "/v1/grants".into(),
            json!({"user_id": "p1", "node_id": CHILD, "role": "member"})
        )
    );
    assert!(
        w.browser
            .get("/users/pending")
            .await
            .body
            .contains("User placed and granted a role.")
    );

    // no role: just the placement
    w.browser
        .post_form(
            "/users/p2/place",
            &format!("csrf={token}&node_id={CHILD}&role="),
        )
        .await;
    assert_eq!(w.api.calls.lock().unwrap().last().unwrap().0, "PUT");
    assert!(
        w.browser
            .get("/users/pending")
            .await
            .body
            .contains("User placed.")
    );

    // no node chosen: nothing is sent
    let before = w.api.calls.lock().unwrap().len();
    w.browser
        .post_form("/users/p2/place", &format!("csrf={token}&node_id=&role="))
        .await;
    assert_eq!(w.api.calls.lock().unwrap().len(), before);
    assert!(
        w.browser
            .get("/users/pending")
            .await
            .body
            .contains("Pick a node")
    );

    // an API refusal is a flash, and no grant is attempted after it
    w.api.routes.lock().unwrap().insert(
        "PUT /v1/users/p1/home-node".into(),
        (409, json!({"error": "user is already placed"})),
    );
    w.browser
        .post_form(
            "/users/p1/place",
            &format!("csrf={token}&node_id={CHILD}&role=admin"),
        )
        .await;
    assert_eq!(w.api.calls.lock().unwrap().last().unwrap().0, "PUT");
    assert!(
        w.browser
            .get("/users/pending")
            .await
            .body
            .contains("user is already placed")
    );
}

// ---------- moving devices ----------

fn three_devices(w: &World) {
    w.api.routes.lock().unwrap().insert(
        format!("GET /v1/nodes/{ROOT}/devices"),
        (200, json!([
            {"device_id": "dev-1", "name": "Gate sensor"},
            {"device_id": "dev-2", "name": null},
            {"device_id": "pump/3 a", "name": "Pump"},
        ])),
    );
    w.api.routes.lock().unwrap().insert(
        format!("GET /v1/nodes/{CHILD}"),
        (200, json!({"id": CHILD, "parent_id": ROOT, "name": "Barn"})),
    );
}

#[tokio::test]
async fn devices_can_be_ticked_and_moved_from_the_node_page() {
    let mut w = logged_in().await;
    let body = w.browser.get("/").await.body;
    assert!(body.contains(r#"action="/devices/move""#));
    assert!(body.contains(&format!(r#"name="from" value="{ROOT}""#)));
    assert!(body.contains(r#"type="checkbox" name="device_id" value="dev-1""#));
    assert!(body.contains(r#"<script src="/static/app.js" defer></script>"#));
    let js = w.browser.get("/static/app.js").await;
    assert_eq!(js.status, StatusCode::OK);
    assert!(js.headers[header::CONTENT_TYPE].to_str().unwrap().starts_with("text/javascript"));
    // nothing to move, nothing to show
    let empty = w.browser.get(&format!("/nodes/{CHILD}")).await.body;
    assert!(!empty.contains("/devices/move"));
}

#[tokio::test]
async fn moving_devices_calls_the_api_once_each_and_links_the_destination() {
    let mut w = logged_in().await;
    three_devices(&w);
    let token = csrf_of(&w.browser.get("/").await.body);

    let r = w
        .browser
        .post_form(
            "/devices/move",
            &format!("csrf={token}&from={ROOT}&to={CHILD}&device_id=dev-1&device_id=pump%2F3+a"),
        )
        .await;
    assert_eq!((r.status, r.location()), (StatusCode::SEE_OTHER, format!("/nodes/{ROOT}")));
    assert_eq!(
        calls_of(&w, "PUT"),
        vec![
            ("/v1/devices/dev-1/node".into(), json!({"node_id": CHILD})),
            // the id stays one path segment
            ("/v1/devices/pump%2F3%20a/node".into(), json!({"node_id": CHILD})),
        ]
    );
    let page = w.browser.get("/").await.body;
    assert!(page.contains("Moved 2 devices to Barn."), "{page}");
    assert!(page.contains(&format!(r#"<a href="/nodes/{CHILD}">View Barn</a>"#)), "{page}");

    w.browser
        .post_form("/devices/move", &format!("csrf={token}&from={ROOT}&to={CHILD}&device_id=dev-2"))
        .await;
    assert!(w.browser.get("/").await.body.contains("Moved dev-2 to Barn."));
}

#[tokio::test]
async fn failed_moves_are_reported_by_name_and_the_rest_still_happen() {
    let mut w = logged_in().await;
    three_devices(&w);
    let token = csrf_of(&w.browser.get("/").await.body);
    w.api.routes.lock().unwrap().insert("PUT /v1/devices/dev-1/node".into(), (403, json!({"error": "forbidden"})));
    w.api.routes.lock().unwrap().insert("PUT /v1/devices/dev-2/node".into(), (500, json!({"error": "boom"})));

    let r = w
        .browser
        .post_form(
            "/devices/move",
            &format!("csrf={token}&from={ROOT}&to={CHILD}&device_id=dev-1&device_id=dev-2&device_id=pump%2F3+a&device_id=gone"),
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let page = w.browser.get("/").await.body;
    assert!(page.contains("Moved Pump to Barn."), "{page}");
    assert!(page.contains("Gate sensor wasn&#39;t moved: you don&#39;t have permission."), "{page}");
    assert!(page.contains("dev-2 wasn&#39;t moved: the admin API failed."), "{page}");
    // not on the source node any more: left where it is
    assert!(page.contains("gone wasn&#39;t moved: it&#39;s no longer on this node."), "{page}");
    assert!(!calls_of(&w, "PUT").iter().any(|c| c.0.contains("gone")));
    assert!(!page.contains("boom"));
}

#[tokio::test]
async fn a_move_needs_devices_and_another_node() {
    let mut w = logged_in().await;
    three_devices(&w);
    let token = csrf_of(&w.browser.get("/").await.body);

    for (form, message) in [
        (format!("from={ROOT}&to={CHILD}"), "Tick at least one device."),
        (format!("from={ROOT}&to=&device_id=dev-1"), "Choose a destination."),
        (format!("from={ROOT}&to={ROOT}&device_id=dev-1"), "already on that node"),
    ] {
        let r = w.browser.post_form("/devices/move", &format!("csrf={token}&{form}")).await;
        assert_eq!(r.location(), format!("/nodes/{ROOT}"));
        assert!(w.browser.get("/").await.body.contains(message), "{message}");
    }
    let r = w.browser.post_form("/devices/move", &format!("csrf={token}&from=x&to={CHILD}&device_id=dev-1")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(calls_of(&w, "PUT").is_empty());
    assert_eq!(
        w.browser.post_form("/devices/move", &format!("from={ROOT}&to={CHILD}&device_id=dev-1")).await.status,
        StatusCode::FORBIDDEN
    );
}
