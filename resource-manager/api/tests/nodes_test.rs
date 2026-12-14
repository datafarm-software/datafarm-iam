mod common;
use axum::http::StatusCode;
use common::{
    fixtures::{client_a_path, node, user},
    *,
};
use serde_json::json;
use sqlx::PgPool;

api_test!(
    root_admin_creates_renames_deletes,
    |app: TestApp, _| async move {
        let t = token_for(user::DF_USER);
        let (s, n) = app
            .call(
                "POST",
                "/v1/nodes",
                Some(&t),
                Some(json!({"parent_id": node::COMPANY_A, "name": "Team1"})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{n}");
        let id = n["id"].as_str().unwrap().to_owned();
        let (s, n) = app
            .call(
                "PATCH",
                &format!("/v1/nodes/{id}"),
                Some(&t),
                Some(json!({"name": "Team2"})),
            )
            .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(n["name"], "Team2");
        let (s, _) = app
            .call("DELETE", &format!("/v1/nodes/{id}"), Some(&t), None)
            .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    }
);

api_test!(
    subtree_admin_allowed_inside_denied_above,
    |app: TestApp, _| async move {
        let t = token_for(user::BOB);
        let (s, _) = app
            .call(
                "POST",
                "/v1/nodes",
                Some(&t),
                Some(json!({"parent_id": node::CLIENT_A, "name": "Area"})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED);
        let (s, b) = app
            .call(
                "POST",
                "/v1/nodes",
                Some(&t),
                Some(json!({"parent_id": node::DATAFARM, "name": "Nope"})),
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    }
);

api_test!(
    manager_and_unknown_users_denied,
    |app: TestApp, _| async move {
        for who in [user::TOM, "nobody"] {
            let t = token_for(who);
            let (s, _) = app
                .call(
                    "PATCH",
                    &format!("/v1/nodes/{}", node::CLIENT_A),
                    Some(&t),
                    Some(json!({"name": "X"})),
                )
                .await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{who}");
        }
    }
);

api_test!(
    third_party_client_denied_even_for_admin,
    |app: TestApp, _| async move {
        let t = mint(
            user::DF_USER,
            Some(THIRD_PARTY),
            ISSUER,
            chrono::Utc::now().timestamp() + 300,
        );
        let (s, _) = app
            .call(
                "POST",
                "/v1/nodes",
                Some(&t),
                Some(json!({"parent_id": node::COMPANY_A, "name": "X"})),
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let t = mint(
            user::DF_USER,
            None,
            ISSUER,
            chrono::Utc::now().timestamp() + 300,
        );
        let (s, _) = app
            .call(
                "POST",
                "/v1/nodes",
                Some(&t),
                Some(json!({"parent_id": node::COMPANY_A, "name": "X"})),
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
);

api_test!(
    missing_bad_expired_wrong_issuer_tokens_are_401,
    |app: TestApp, _| async move {
        let body = || Some(json!({"parent_id": node::COMPANY_A, "name": "X"}));
        let now = chrono::Utc::now().timestamp();
        let (s, _) = app.call("POST", "/v1/nodes", None, body()).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let (s, _) = app.call("POST", "/v1/nodes", Some("garbage"), body()).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let expired = mint(user::DF_USER, Some(FIRST_PARTY), ISSUER, now - 3600);
        let (s, _) = app.call("POST", "/v1/nodes", Some(&expired), body()).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let other = mint(
            user::DF_USER,
            Some(FIRST_PARTY),
            "https://evil.test",
            now + 300,
        );
        let (s, _) = app.call("POST", "/v1/nodes", Some(&other), body()).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
);

api_test!(
    revoked_and_expired_grants_lose_access,
    |app: TestApp, pool: PgPool| async move {
        let t = token_for(user::BOB);
        let uri = format!("/v1/nodes/{}", node::CLIENT_A);
        let (s, _) = app
            .call("PATCH", &uri, Some(&t), Some(json!({"name": "A1"})))
            .await;
        assert_eq!(s, StatusCode::OK);

        // expire Bob's grant (owner pool, system actor)
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SELECT set_config('app.actor_id','system',true)")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE iam.grants SET expires_at = now() - interval '1 hour' WHERE user_id = $1",
        )
        .bind(user::BOB)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let (s, _) = app
            .call("PATCH", &uri, Some(&t), Some(json!({"name": "A2"})))
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
);

api_test!(
    delete_non_empty_node_conflicts_and_unknown_is_403,
    |app: TestApp, _| async move {
        let t = token_for(user::DF_USER);
        let (s, _) = app
            .call(
                "DELETE",
                &format!("/v1/nodes/{}", node::COMPANY_A),
                Some(&t),
                None,
            )
            .await;
        assert_eq!(s, StatusCode::CONFLICT);
        // a non-existent node has no ancestors, so even a root admin has no authority over it
        let (s, _) = app
            .call(
                "DELETE",
                "/v1/nodes/00000000-0000-0000-0000-0000000000ff",
                Some(&t),
                None,
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
);

api_test!(
    get_node_by_id_returns_node_for_admin,
    |app: TestApp, _| async move {
        let t = token_for(user::DF_USER);
        let (s, n) = app
            .call("GET", &format!("/v1/nodes/{}", node::CLIENT_A), Some(&t), None)
            .await;
        assert_eq!(s, StatusCode::OK, "{n}");
        assert_eq!(n["id"], node::CLIENT_A.to_string());
        assert_eq!(n["parent_id"], node::COMPANY_A.to_string());
        assert_eq!(n["name"], node::CLIENT_A_NAME);
        assert_eq!(n["keycloak_org_id"], node::CLIENT_A_ORG);
        assert_eq!(n["path"], client_a_path());
    }
);

api_test!(
    get_node_by_id_respects_subtree_authority,
    |app: TestApp, _| async move {
        // Bob administers CompanyA: allowed inside, denied above.
        let t = token_for(user::BOB);
        let (s, _) = app
            .call("GET", &format!("/v1/nodes/{}", node::CLIENT_A), Some(&t), None)
            .await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = app
            .call("GET", &format!("/v1/nodes/{}", node::DATAFARM), Some(&t), None)
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        // Tom is only a manager, and unknown users hold nothing.
        for who in [user::TOM, "nobody"] {
            let t = token_for(who);
            let (s, _) = app
                .call("GET", &format!("/v1/nodes/{}", node::CLIENT_A), Some(&t), None)
                .await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{who}");
        }
    }
);

api_test!(
    get_unknown_node_by_id_is_403,
    |app: TestApp, _| async move {
        // same convention as delete: a non-existent node has no ancestors to authorize against
        let t = token_for(user::DF_USER);
        let (s, _) = app
            .call("GET", "/v1/nodes/00000000-0000-0000-0000-0000000000ff", Some(&t), None)
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
);

api_test!(
    find_node_by_org_returns_org_node,
    |app: TestApp, _| async move {
        let t = token_for(user::DF_USER);
        for (org, id, name) in [
            (node::COMPANY_A_ORG, node::COMPANY_A, node::COMPANY_A_NAME),
            (node::CLIENT_A_ORG, node::CLIENT_A, node::CLIENT_A_NAME),
            (node::CLIENT_B_ORG, node::CLIENT_B, node::CLIENT_B_NAME),
        ] {
            let (s, n) = app
                .call("GET", &format!("/v1/nodes?keycloak_org_id={org}"), Some(&t), None)
                .await;
            assert_eq!(s, StatusCode::OK, "{org}: {n}");
            assert_eq!(n["id"], id.to_string());
            assert_eq!(n["name"], name);
            assert_eq!(n["keycloak_org_id"], org);
        }
    }
);

api_test!(
    find_node_by_org_unknown_org_is_404_for_root_admin_403_otherwise,
    |app: TestApp, _| async move {
        let uri = "/v1/nodes?keycloak_org_id=no-such-org";
        let (s, _) = app
            .call("GET", uri, Some(&token_for(user::DF_USER)), None)
            .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = app
            .call("GET", uri, Some(&token_for(user::BOB)), None)
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
);

api_test!(
    find_node_by_org_respects_subtree_authority,
    |app: TestApp, _| async move {
        let t = token_for(user::BOB);
        let (s, _) = app
            .call(
                "GET",
                &format!("/v1/nodes?keycloak_org_id={}", node::CLIENT_A_ORG),
                Some(&t),
                None,
            )
            .await;
        assert_eq!(s, StatusCode::OK);
        // Tom is only a manager, so he is denied even for the org he is homed in.
        let (s, _) = app
            .call(
                "GET",
                &format!("/v1/nodes?keycloak_org_id={}", node::CLIENT_A_ORG),
                Some(&token_for(user::TOM)),
                None,
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
);

api_test!(
    find_node_by_org_requires_query_and_valid_token,
    |app: TestApp, _| async move {
        let uri = format!("/v1/nodes?keycloak_org_id={}", node::CLIENT_A_ORG);
        let (s, _) = app.call("GET", &uri, None, None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let (s, _) = app
            .call("GET", "/v1/nodes", Some(&token_for(user::DF_USER)), None)
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let t = mint(
            user::DF_USER,
            Some(THIRD_PARTY),
            ISSUER,
            chrono::Utc::now().timestamp() + 300,
        );
        let (s, _) = app.call("GET", &uri, Some(&t), None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
);
