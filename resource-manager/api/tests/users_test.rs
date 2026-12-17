mod common;

use axum::http::StatusCode;
use common::{
    ISSUER, TestApp,
    fixtures::{node, user},
    mint, token_for,
};
use serde_json::json;

api_test!(root_admin_lists_pending, |app: TestApp, _| async move {
    let (s, v) = app
        .call(
            "GET",
            "/v1/users/pending",
            Some(&token_for(user::DF_USER)),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let ids: Vec<_> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["id"].as_str().unwrap().to_string())
        .collect();
    assert!(ids.contains(&user::PENDING_USER.to_string()));
    assert!(
        v.as_array()
            .unwrap()
            .iter()
            .all(|u| u["status"] == "pending")
    );
});

api_test!(
    subtree_admin_cannot_list_pending,
    |app: TestApp, _| async move {
        let (s, _) = app
            .call(
                "GET",
                "/v1/users/pending",
                Some(&token_for(user::BOB)),
                None,
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = app.call("GET", "/v1/users/pending", None, None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
);

api_test!(
    assign_home_node_activates_pending,
    |app: TestApp, _| async move {
        let t = token_for(user::DF_USER);
        let (s, v) = app
            .call(
                "PUT",
                &format!("/v1/users/{}/home-node", user::PENDING_USER),
                Some(&t),
                Some(json!({"node_id": node::CLIENT_A})),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["status"], "active");
        assert_eq!(v["home_node_id"], node::CLIENT_A.to_string());
    }
);

api_test!(
    subtree_admin_places_pending_user_only_within_subtree,
    |app: TestApp, _| async move {
        let t = token_for(user::BOB);
        let path = format!("/v1/users/{}/home-node", user::PENDING_USER);
        // Target above Bob's authority is denied.
        let (s, _) = app
            .call(
                "PUT",
                &path,
                Some(&t),
                Some(json!({"node_id": node::DATAFARM})),
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        // Target inside Bob's subtree is allowed.
        let (s, v) = app
            .call(
                "PUT",
                &path,
                Some(&t),
                Some(json!({"node_id": node::CLIENT_B})),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["status"], "active");
    }
);

api_test!(
    subtree_admin_moves_within_but_not_out,
    |app: TestApp, _| async move {
        let t = token_for(user::BOB);
        let (s, v) = app
            .call(
                "PUT",
                &format!("/v1/users/{}/home-node", user::TOM),
                Some(&t),
                Some(json!({"node_id": node::CLIENT_A})),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        // destination above Bob's authority
        let (s, _) = app
            .call(
                "PUT",
                &format!("/v1/users/{}/home-node", user::TOM),
                Some(&t),
                Some(json!({"node_id": node::DATAFARM})),
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        // user homed outside Bob's authority
        let (s, _) = app
            .call(
                "PUT",
                &format!("/v1/users/{}/home-node", user::UNASSIGNED_USER),
                Some(&t),
                Some(json!({"node_id": node::CLIENT_A})),
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
);

api_test!(
    get_user_requires_admin_over_home_node,
    |app: TestApp, _| async move {
        let (s, v) = app
            .call(
                "GET",
                &format!("/v1/users/{}", user::TOM),
                Some(&token_for(user::BOB)),
                None,
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["email"], "tom@clienta.com");
        let (s, _) = app
            .call(
                "GET",
                &format!("/v1/users/{}", user::DF_USER),
                Some(&token_for(user::BOB)),
                None,
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = app
            .call(
                "GET",
                &format!("/v1/users/{}", user::TOM),
                Some(&token_for(user::TOM)),
                None,
            )
            .await;
        // a user may always read themselves, admin or not
        assert_eq!(s, StatusCode::OK);
        let (s, _) = app
            .call(
                "GET",
                &format!("/v1/users/{}", user::PENDING_USER),
                Some(&token_for(user::DF_USER)),
                None,
            )
            .await;
        assert_eq!(s, StatusCode::OK);
    }
);

api_test!(
    unknown_user_404_for_root_only,
    |app: TestApp, _| async move {
        let (s, _) = app
            .call(
                "GET",
                "/v1/users/nobody",
                Some(&token_for(user::DF_USER)),
                None,
            )
            .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = app
            .call("GET", "/v1/users/nobody", Some(&token_for(user::BOB)), None)
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
);

api_test!(
    third_party_and_expired_tokens_denied,
    |app: TestApp, _| async move {
        let now = chrono::Utc::now().timestamp();
        let t = mint(user::DF_USER, Some("other-app"), ISSUER, now + 300);
        let (s, _) = app.call("GET", "/v1/users/pending", Some(&t), None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let t = mint(user::DF_USER, Some(common::FIRST_PARTY), ISSUER, now - 300);
        let (s, _) = app.call("GET", "/v1/users/pending", Some(&t), None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
);
