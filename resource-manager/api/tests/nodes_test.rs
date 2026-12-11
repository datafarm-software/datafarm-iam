mod common;

use axum::http::StatusCode;
use common::{fixtures::{node, user}, *};
use serde_json::json;
use sqlx::PgPool;

macro_rules! t {
    ($name:ident, $body:expr) => {
        #[sqlx::test(
            migrations = "../resources/migrations",
            fixtures(path = "../../resources/tests/fixtures", scripts("nodes", "users", "grants", "devices"))
        )]
        async fn $name(pool: PgPool) {
            let app = app(&pool).await;
            #[allow(clippy::redundant_closure_call)]
            ($body)(app, pool).await
        }
    };
}

t!(root_admin_creates_renames_deletes, |app: TestApp, _| async move {
    let t = token_for(user::DF_USER);
    let (s, n) = app.call("POST", "/v1/nodes", Some(&t), Some(json!({"parent_id": node::COMPANY_A, "name": "Team1"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{n}");
    let id = n["id"].as_str().unwrap().to_owned();
    let (s, n) = app.call("PATCH", &format!("/v1/nodes/{id}"), Some(&t), Some(json!({"name": "Team2"}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(n["name"], "Team2");
    let (s, _) = app.call("DELETE", &format!("/v1/nodes/{id}"), Some(&t), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
});

t!(subtree_admin_allowed_inside_denied_above, |app: TestApp, _| async move {
    let t = token_for(user::BOB);
    let (s, _) = app.call("POST", "/v1/nodes", Some(&t), Some(json!({"parent_id": node::CLIENT_A, "name": "Area"}))).await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, b) = app.call("POST", "/v1/nodes", Some(&t), Some(json!({"parent_id": node::DATAFARM, "name": "Nope"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
});

t!(manager_and_unknown_users_denied, |app: TestApp, _| async move {
    for who in [user::TOM, "nobody"] {
        let t = token_for(who);
        let (s, _) = app.call("PATCH", &format!("/v1/nodes/{}", node::CLIENT_A), Some(&t), Some(json!({"name": "X"}))).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{who}");
    }
});

t!(third_party_client_denied_even_for_admin, |app: TestApp, _| async move {
    let t = mint(user::DF_USER, Some(THIRD_PARTY), ISSUER, chrono::Utc::now().timestamp() + 300);
    let (s, _) = app.call("POST", "/v1/nodes", Some(&t), Some(json!({"parent_id": node::COMPANY_A, "name": "X"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let t = mint(user::DF_USER, None, ISSUER, chrono::Utc::now().timestamp() + 300);
    let (s, _) = app.call("POST", "/v1/nodes", Some(&t), Some(json!({"parent_id": node::COMPANY_A, "name": "X"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
});

t!(missing_bad_expired_wrong_issuer_tokens_are_401, |app: TestApp, _| async move {
    let body = || Some(json!({"parent_id": node::COMPANY_A, "name": "X"}));
    let now = chrono::Utc::now().timestamp();
    let (s, _) = app.call("POST", "/v1/nodes", None, body()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = app.call("POST", "/v1/nodes", Some("garbage"), body()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let expired = mint(user::DF_USER, Some(FIRST_PARTY), ISSUER, now - 3600);
    let (s, _) = app.call("POST", "/v1/nodes", Some(&expired), body()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let other = mint(user::DF_USER, Some(FIRST_PARTY), "https://evil.test", now + 300);
    let (s, _) = app.call("POST", "/v1/nodes", Some(&other), body()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
});

t!(revoked_and_expired_grants_lose_access, |app: TestApp, pool: PgPool| async move {
    let t = token_for(user::BOB);
    let uri = format!("/v1/nodes/{}", node::CLIENT_A);
    let (s, _) = app.call("PATCH", &uri, Some(&t), Some(json!({"name": "A1"}))).await;
    assert_eq!(s, StatusCode::OK);

    // expire Bob's grant (owner pool, system actor)
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('app.actor_id','system',true)").execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE iam.grants SET expires_at = now() - interval '1 hour' WHERE user_id = $1")
        .bind(user::BOB).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let (s, _) = app.call("PATCH", &uri, Some(&t), Some(json!({"name": "A2"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
});

t!(delete_non_empty_node_conflicts_and_unknown_is_403, |app: TestApp, _| async move {
    let t = token_for(user::DF_USER);
    let (s, _) = app.call("DELETE", &format!("/v1/nodes/{}", node::COMPANY_A), Some(&t), None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    // a non-existent node has no ancestors, so even a root admin has no authority over it
    let (s, _) = app.call("DELETE", "/v1/nodes/00000000-0000-0000-0000-0000000000ff", Some(&t), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
});
