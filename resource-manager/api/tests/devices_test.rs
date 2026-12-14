mod common;

use axum::http::StatusCode;
use common::{
    ISSUER, TestApp,
    fixtures::{device, node, user},
    mint, token_for,
};
use serde_json::json;

api_test!(
    admin_registers_moves_and_removes,
    |app: TestApp, _| async move {
        let t = token_for(user::DF_USER);
        let (s, d) = app
            .call(
                "POST",
                "/v1/devices",
                Some(&t),
                Some(json!({"device_id": "new-1", "node_id": node::CLIENT_A})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{d}");
        let (s, d) = app
            .call(
                "PUT",
                "/v1/devices/new-1/node",
                Some(&t),
                Some(json!({"node_id": node::CLIENT_B})),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{d}");
        assert_eq!(d["node_id"], node::CLIENT_B.to_string());
        let (s, _) = app
            .call("DELETE", "/v1/devices/new-1", Some(&t), None)
            .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    }
);

api_test!(
    duplicate_registration_conflicts,
    |app: TestApp, _| async move {
        let t = token_for(user::DF_USER);
        let (s, _) = app
            .call(
                "POST",
                "/v1/devices",
                Some(&t),
                Some(json!({"device_id": device::DEV_1001, "node_id": node::CLIENT_A})),
            )
            .await;
        assert_eq!(s, StatusCode::CONFLICT);
    }
);

api_test!(
    subtree_admin_cannot_register_outside_or_move_out,
    |app: TestApp, _| async move {
        let t = token_for(user::BOB);
        let (s, _) = app
            .call(
                "POST",
                "/v1/devices",
                Some(&t),
                Some(json!({"device_id": "b-1", "node_id": node::CLIENT_B})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED);
        let (s, _) = app
            .call(
                "POST",
                "/v1/devices",
                Some(&t),
                Some(json!({"device_id": "b-2", "node_id": node::DATAFARM})),
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        // destination above Bob's authority
        let (s, _) = app
            .call(
                "PUT",
                &format!("/v1/devices/{}/node", device::DEV_1001),
                Some(&t),
                Some(json!({"node_id": node::DATAFARM})),
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
);

api_test!(
    manager_and_third_party_denied,
    |app: TestApp, _| async move {
        let t = token_for(user::TOM);
        let (s, _) = app
            .call(
                "DELETE",
                &format!("/v1/devices/{}", device::DEV_1001),
                Some(&t),
                None,
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let t = mint(
            user::DF_USER,
            Some("other-app"),
            ISSUER,
            chrono::Utc::now().timestamp() + 300,
        );
        let (s, _) = app
            .call(
                "DELETE",
                &format!("/v1/devices/{}", device::DEV_1001),
                Some(&t),
                None,
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = app
            .call(
                "DELETE",
                &format!("/v1/devices/{}", device::DEV_1001),
                None,
                None,
            )
            .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
);

api_test!(
    unknown_device_404_for_root_admin_403_otherwise,
    |app: TestApp, _| async move {
        let (s, _) = app
            .call(
                "DELETE",
                "/v1/devices/nope",
                Some(&token_for(user::DF_USER)),
                None,
            )
            .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = app
            .call(
                "DELETE",
                "/v1/devices/nope",
                Some(&token_for(user::BOB)),
                None,
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
);
