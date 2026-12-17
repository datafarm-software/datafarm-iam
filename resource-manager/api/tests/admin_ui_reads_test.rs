mod common;

use axum::http::StatusCode;
use common::{
    TestApp,
    fixtures::{device, node, role, user},
    token_for,
};
use serde_json::{Value, json};

fn ids(v: &Value, key: &str) -> Vec<String> {
    v.as_array().unwrap().iter().map(|x| x[key].as_str().unwrap().to_owned()).collect()
}

// ---- devices: name ----

api_test!(register_with_name_and_patch_name, |app: TestApp, _| async move {
    let t = token_for(user::DF_USER);
    let (s, d) = app
        .call("POST", "/v1/devices", Some(&t),
            Some(json!({"device_id": "named-1", "node_id": node::CLIENT_A, "name": "Tractor"})))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{d}");
    assert_eq!(d["name"], "Tractor");

    let (s, d) = app
        .call("POST", "/v1/devices", Some(&t),
            Some(json!({"device_id": "unnamed-1", "node_id": node::CLIENT_A})))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{d}");
    assert!(d["name"].is_null());

    let (s, d) = app
        .call("PATCH", "/v1/devices/unnamed-1", Some(&t), Some(json!({"name": "Sprayer"})))
        .await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert_eq!(d["name"], "Sprayer");
    let (s, d) = app
        .call("PATCH", "/v1/devices/unnamed-1", Some(&t), Some(json!({"name": null})))
        .await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert!(d["name"].is_null());
});

api_test!(patch_device_name_is_audited, |app: TestApp, pool: sqlx::PgPool| async move {
    let t = token_for(user::DF_USER);
    let (s, _) = app
        .call("PATCH", &format!("/v1/devices/{}", device::DEV_1001), Some(&t), Some(json!({"name": "Audited"})))
        .await;
    assert_eq!(s, StatusCode::OK);
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM iam.audit_log WHERE target_type = 'device' AND op = 'U' AND target_id = $1",
    )
    .bind(device::DEV_1001)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
});

api_test!(patch_device_authorization, |app: TestApp, _| async move {
    let uri = format!("/v1/devices/{}", device::DEV_1001);
    // Bob is admin on CompanyA, an ancestor of ClientA
    let (s, _) = app.call("PATCH", &uri, Some(&token_for(user::BOB)), Some(json!({"name": "x"}))).await;
    assert_eq!(s, StatusCode::OK);
    // Tom is only a manager
    let (s, _) = app.call("PATCH", &uri, Some(&token_for(user::TOM)), Some(json!({"name": "x"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // unknown device: 404 for root admin, 403 otherwise
    let (s, _) = app.call("PATCH", "/v1/devices/nope", Some(&token_for(user::DF_USER)), Some(json!({"name": "x"}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = app.call("PATCH", "/v1/devices/nope", Some(&token_for(user::BOB)), Some(json!({"name": "x"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
});

// ---- GET /v1/nodes/{id}/tree ----

api_test!(tree_returns_subtree_parents_first, |app: TestApp, _| async move {
    let (s, v) = app
        .call("GET", &format!("/v1/nodes/{}/tree", node::DATAFARM), Some(&token_for(user::DF_USER)), None)
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let got = ids(&v, "id");
    assert_eq!(got.len(), 4);
    assert_eq!(got[0], node::DATAFARM.to_string());
    assert_eq!(got[1], node::COMPANY_A.to_string());
    let a = &v[0];
    assert!(a["parent_id"].is_null());
    assert_eq!(a["name"], node::DATAFARM_NAME);
    let company = v.as_array().unwrap().iter().find(|n| n["id"] == node::COMPANY_A.to_string()).unwrap();
    assert_eq!(company["parent_id"], node::DATAFARM.to_string());
    assert_eq!(company["keycloak_org_id"], node::COMPANY_A_ORG);
});

api_test!(tree_is_scoped_to_the_subtree_and_requires_admin, |app: TestApp, _| async move {
    let bob = token_for(user::BOB);
    let (s, v) = app.call("GET", &format!("/v1/nodes/{}/tree", node::COMPANY_A), Some(&bob), None).await;
    assert_eq!(s, StatusCode::OK);
    let got = ids(&v, "id");
    assert_eq!(got.len(), 3);
    assert!(!got.contains(&node::DATAFARM.to_string()));
    // above his grant
    let (s, _) = app.call("GET", &format!("/v1/nodes/{}/tree", node::DATAFARM), Some(&bob), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = app.call("GET", &format!("/v1/nodes/{}/tree", node::CLIENT_A), Some(&token_for(user::TOM)), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
});

// ---- GET /v1/nodes/{id}/devices ----

api_test!(node_devices_lists_direct_devices_only, |app: TestApp, _| async move {
    let t = token_for(user::DF_USER);
    let (s, v) = app.call("GET", &format!("/v1/nodes/{}/devices", node::CLIENT_A), Some(&t), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(ids(&v, "device_id"), vec![device::DEV_1001]);
    assert_eq!(v[0]["node_id"], node::CLIENT_A.to_string());
    assert!(v[0].as_object().unwrap().contains_key("name"));
    // not inherited upward
    let (s, v) = app.call("GET", &format!("/v1/nodes/{}/devices", node::COMPANY_A), Some(&t), None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(v.as_array().unwrap().is_empty());
});

api_test!(node_devices_requires_admin, |app: TestApp, _| async move {
    let uri = format!("/v1/nodes/{}/devices", node::CLIENT_A);
    let (s, _) = app.call("GET", &uri, Some(&token_for(user::BOB)), None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = app.call("GET", &uri, Some(&token_for(user::TOM)), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = app
        .call("GET", &format!("/v1/nodes/{}/devices", node::DATAFARM), Some(&token_for(user::BOB)), None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
});

// ---- GET /v1/nodes/{id}/users ----

api_test!(node_users_lists_home_node_users, |app: TestApp, _| async move {
    let t = token_for(user::DF_USER);
    let (s, v) = app.call("GET", &format!("/v1/nodes/{}/users", node::DATAFARM), Some(&t), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut got = ids(&v, "id");
    got.sort();
    assert_eq!(got, vec![user::DF_USER.to_owned(), user::UNASSIGNED_USER.to_owned()]);
    let (s, v) = app.call("GET", &format!("/v1/nodes/{}/users", node::CLIENT_A), Some(&t), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(ids(&v, "id"), vec![user::TOM]);
});

api_test!(node_users_requires_admin, |app: TestApp, _| async move {
    let (s, _) = app
        .call("GET", &format!("/v1/nodes/{}/users", node::DATAFARM), Some(&token_for(user::BOB)), None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = app
        .call("GET", &format!("/v1/nodes/{}/users", node::CLIENT_A), Some(&token_for(user::TOM)), None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
});

// ---- GET /v1/nodes/{id}/grants ----

api_test!(node_grants_include_inherited_expired_flag_and_omit_revoked,
    |app: TestApp, pool: sqlx::PgPool| async move {
    let df = token_for(user::DF_USER);
    // two extra grants on ClientA: Bob's will expire, the unassigned user's is revoked
    let (s, expiring) = app
        .call("POST", "/v1/grants", Some(&df),
            Some(json!({"user_id": user::BOB, "node_id": node::CLIENT_A, "role": "member"})))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{expiring}");
    let (s, revoked) = app
        .call("POST", "/v1/grants", Some(&df),
            Some(json!({"user_id": user::UNASSIGNED_USER, "node_id": node::CLIENT_A, "role": "manager"})))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{revoked}");
    let (s, _) = app
        .call("DELETE", &format!("/v1/grants/{}", revoked["id"].as_str().unwrap()), Some(&df), None)
        .await;
    assert_eq!(s, StatusCode::OK);
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('app.actor_id','system',true)").execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE iam.grants SET expires_at = now() - interval '1 hour' WHERE id = $1::uuid")
        .bind(expiring["id"].as_str().unwrap()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();

    let (s, v) = app.call("GET", &format!("/v1/nodes/{}/grants", node::CLIENT_A), Some(&df), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let rows = v.as_array().unwrap();
    // DataFarm admin (inherited), CompanyA admin Bob (inherited), Tom manager (direct), expired member
    assert_eq!(rows.len(), 4, "{v}");
    assert!(!rows.iter().any(|g| g["id"] == revoked["id"]));

    let find = |u: &str, n: uuid::Uuid| {
        rows.iter().find(|g| g["user_id"] == u && g["node_id"] == n.to_string()).unwrap_or_else(|| panic!("{u} @ {n} missing: {v}"))
    };
    let df_g = find(user::DF_USER, node::DATAFARM);
    assert_eq!(df_g["role"], role::ADMIN);
    assert_eq!(df_g["email"], user::DF_USER_EMAIL);
    assert_eq!(df_g["expired"], false);
    assert_eq!(find(user::BOB, node::COMPANY_A)["email"], user::BOB_EMAIL);
    assert_eq!(find(user::TOM, node::CLIENT_A)["role"], role::MANAGER);
    let exp = find(user::BOB, node::CLIENT_A);
    assert_eq!(exp["expired"], true);
    assert!(exp["expires_at"].is_string());

    // Descendant grants don't leak upward: CompanyA doesn't list Tom's ClientA grant.
    let (_, v) = app.call("GET", &format!("/v1/nodes/{}/grants", node::COMPANY_A), Some(&df), None).await;
    assert!(!ids(&v, "user_id").contains(&user::TOM.to_owned()));
});

api_test!(node_grants_requires_admin, |app: TestApp, _| async move {
    let (s, v) = app
        .call("GET", &format!("/v1/nodes/{}/grants", node::CLIENT_A), Some(&token_for(user::BOB)), None)
        .await;
    assert_eq!(s, StatusCode::OK);
    // Bob sees the inherited DataFarm grant too, even though he can't administer DataFarm
    assert!(ids(&v, "user_id").contains(&user::DF_USER.to_owned()));
    let (s, _) = app
        .call("GET", &format!("/v1/nodes/{}/grants", node::CLIENT_A), Some(&token_for(user::TOM)), None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = app
        .call("GET", &format!("/v1/nodes/{}/grants", node::DATAFARM), Some(&token_for(user::BOB)), None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
});

// ---- GET /v1/users/{id}/grants ----

api_test!(user_grants_lists_active_grants, |app: TestApp, _| async move {
    let df = token_for(user::DF_USER);
    let (s, v) = app.call("GET", &format!("/v1/users/{}/grants", user::BOB), Some(&df), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let rows = v.as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["node_id"], node::COMPANY_A.to_string());
    assert_eq!(rows[0]["role"], role::ADMIN);

    // revoke it: no longer listed
    let (s, _) = app.call("DELETE", &format!("/v1/grants/{}", rows[0]["id"].as_str().unwrap()), Some(&df), None).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = app.call("GET", &format!("/v1/users/{}/grants", user::BOB), Some(&df), None).await;
    assert!(v.as_array().unwrap().is_empty());
});

api_test!(user_grants_authorization, |app: TestApp, _| async move {
    // Bob administers CompanyA, Tom's home (ClientA) is below it
    let (s, v) = app
        .call("GET", &format!("/v1/users/{}/grants", user::TOM), Some(&token_for(user::BOB)), None)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v.as_array().unwrap().len(), 1);
    // Tom isn't an admin of Bob's home
    let (s, _) = app
        .call("GET", &format!("/v1/users/{}/grants", user::BOB), Some(&token_for(user::TOM)), None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // pending user (no home node): root admin only
    let uri = format!("/v1/users/{}/grants", user::PENDING_USER);
    let (s, _) = app.call("GET", &uri, Some(&token_for(user::BOB)), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = app.call("GET", &uri, Some(&token_for(user::DF_USER)), None).await;
    assert_eq!(s, StatusCode::OK);
    // unknown user: 404 for root admin, 403 otherwise
    let (s, _) = app.call("GET", "/v1/users/nobody/grants", Some(&token_for(user::DF_USER)), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = app.call("GET", "/v1/users/nobody/grants", Some(&token_for(user::BOB)), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
});

api_test!(user_can_read_self_and_own_grants, |app: TestApp, _| async move {
    // Tom is only a manager, not an admin of anything, yet may read himself.
    let tok = token_for(user::TOM);
    let (s, v) = app.call("GET", &format!("/v1/users/{}", user::TOM), Some(&tok), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["id"], user::TOM);
    let (s, v) = app
        .call("GET", &format!("/v1/users/{}/grants", user::TOM), Some(&tok), None)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v.as_array().unwrap().len(), 1);
    // a pending user (no home node) can read themselves too
    let (s, _) = app
        .call(
            "GET",
            &format!("/v1/users/{}/grants", user::PENDING_USER),
            Some(&token_for(user::PENDING_USER)),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    // but self-read doesn't open anyone else
    let (s, _) = app
        .call("GET", &format!("/v1/users/{}", user::BOB), Some(&tok), None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
});
