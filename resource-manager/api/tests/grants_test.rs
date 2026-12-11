mod common;

use axum::http::StatusCode;
use common::{TestApp, fixtures::{node, user}, mint, token_for, ISSUER};
use serde_json::json;

api_test!(admin_creates_changes_and_revokes, |app: TestApp, _| async move {
    let t = token_for(user::BOB);
    let (s, g) = app.call("POST", "/v1/grants", Some(&t), Some(json!({"user_id": user::UNASSIGNED_USER, "node_id": node::CLIENT_B, "role": "member"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{g}");
    assert_eq!(g["granted_by"], user::BOB);
    let id = g["id"].as_str().unwrap().to_string();
    let exp = (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339();
    let (s, g) = app.call("PATCH", &format!("/v1/grants/{id}"), Some(&t), Some(json!({"expires_at": exp}))).await;
    assert_eq!(s, StatusCode::OK, "{g}");
    assert!(g["expires_at"].is_string());
    let (s, g) = app.call("DELETE", &format!("/v1/grants/{id}"), Some(&t), None).await;
    assert_eq!(s, StatusCode::OK, "{g}");
    assert!(g["revoked_at"].is_string());
    let (s, _) = app.call("DELETE", &format!("/v1/grants/{id}"), Some(&t), None).await;
    assert_eq!(s, StatusCode::CONFLICT);
});

api_test!(duplicate_active_grant_conflicts, |app: TestApp, _| async move {
    let t = token_for(user::BOB);
    let body = json!({"user_id": user::UNASSIGNED_USER, "node_id": node::CLIENT_B, "role": "member"});
    let (s, _) = app.call("POST", "/v1/grants", Some(&t), Some(body.clone())).await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = app.call("POST", "/v1/grants", Some(&t), Some(body)).await;
    assert_eq!(s, StatusCode::CONFLICT);
});

api_test!(subtree_admin_cannot_grant_outside, |app: TestApp, _| async move {
    let t = token_for(user::BOB);
    let (s, _) = app.call("POST", "/v1/grants", Some(&t), Some(json!({"user_id": user::TOM, "node_id": node::DATAFARM, "role": "member"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
});

api_test!(manager_cannot_grant, |app: TestApp, _| async move {
    let t = token_for(user::TOM);
    let (s, _) = app.call("POST", "/v1/grants", Some(&t), Some(json!({"user_id": user::TOM, "node_id": node::CLIENT_A, "role": "admin"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
});

api_test!(third_party_azp_denied, |app: TestApp, _| async move {
    let t = mint(user::DF_USER, Some("other-app"), ISSUER, chrono::Utc::now().timestamp() + 300);
    let (s, _) = app.call("POST", "/v1/grants", Some(&t), Some(json!({"user_id": user::UNASSIGNED_USER, "node_id": node::CLIENT_B, "role": "member"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
});

api_test!(revoked_admin_loses_authority, |app: TestApp, pool: sqlx::PgPool| async move {
    let bob_grant: uuid::Uuid = sqlx::query_scalar("SELECT id FROM iam.grants WHERE user_id = $1 AND role = 'admin'")
        .bind(user::BOB).fetch_one(&pool).await.unwrap();
    let body = json!({"user_id": user::UNASSIGNED_USER, "node_id": node::CLIENT_B, "role": "member"});
    let bob = token_for(user::BOB);
    let (s, _) = app.call("DELETE", &format!("/v1/grants/{bob_grant}"), Some(&token_for(user::DF_USER)), None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = app.call("POST", "/v1/grants", Some(&bob), Some(body)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
});

api_test!(expired_admin_loses_authority, |app: TestApp, pool: sqlx::PgPool| async move {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('app.actor_id','system',true)").execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE iam.grants SET expires_at = now() - interval '1 hour' WHERE user_id = $1 AND role = 'admin'")
        .bind(user::BOB).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let (s, _) = app.call("POST", "/v1/grants", Some(&token_for(user::BOB)), Some(json!({"user_id": user::UNASSIGNED_USER, "node_id": node::CLIENT_B, "role": "member"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
});

api_test!(unknown_grant_hidden_from_non_root, |app: TestApp, _| async move {
    let id = uuid::Uuid::new_v4();
    let (s, _) = app.call("DELETE", &format!("/v1/grants/{id}"), Some(&token_for(user::BOB)), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = app.call("DELETE", &format!("/v1/grants/{id}"), Some(&token_for(user::DF_USER)), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
});
