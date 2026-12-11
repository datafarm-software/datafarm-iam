mod common;
use chrono::{DateTime, NaiveDate, Utc};
use common::*;
use resources::db::audit::AuditContext;
use resources::db::grants::{NewGrant, Role, UpdateGrant};
use resources::error::Error;
use resources::writer::IamWriter;
use sqlx::PgPool;
use uuid::uuid;

#[sqlx::test(
    migrations = "./migrations",
    fixtures("nodes", "users", "grants", "devices")
)]
async fn test_crud_grants(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let unknown_user_id = "unknown_user".to_owned();
    let unknown_id = &uuid!("00000000-0000-0000-0000-000000000009");
    let writer = IamWriter::new(common::login_to_pool(&pool, "resource_manager").await).await?;
    let ctx = AuditContext::system();
    //Retrieve non existent returns Not Found
    // Non Existent User
    let err = writer
        .get_user_grants(&unknown_user_id, false)
        .await
        .expect_err("should throw error not found");
    assert!(
        matches!(err, Error::NotFound),
        "expected a not-found error, got: {err:?}"
    );
    // User exists but no grants returns empty
    let grants = writer
        .get_user_grants(fixtures::user::UNASSIGNED_USER, false)
        .await
        .expect("existing user with no direct grants should return empty");
    assert_eq!(grants.len(), 0);
    // Non Existent Node
    let err = writer
        .get_node_grants(&sub_division::node::SUB_DIVISION, false)
        .await
        .expect_err("should throw error not found");
    assert!(
        matches!(err, Error::NotFound),
        "expected a not-found error, got: {err:?}"
    );
    // Node exists but no grants returns empty
    let grants = writer
        .get_node_grants(&fixtures::node::CLIENT_B, false)
        .await
        .expect("existing node with no direct grants should return empty");
    assert_eq!(grants.len(), 0);
    // Non Existent Grant
    let err = writer
        .get_grant(unknown_id)
        .await
        .expect_err("should throw error not found");
    assert!(
        matches!(err, Error::NotFound),
        "expected a not-found error, got: {err:?}"
    );

    //Create
    let grant = writer
        .grant_user_access(
            &ctx,
            &NewGrant {
                user_id: fixtures::user::BOB,
                node_id: &fixtures::node::CLIENT_B,
                role: Role::Member,
                granted_by: Some(fixtures::user::DF_USER),
                expires_at: None,
            },
        )
        .await
        .expect("create should return grant");
    //Duplication returns Conflict
    let err = writer
        .grant_user_access(
            &ctx,
            &NewGrant {
                user_id: fixtures::user::BOB,
                node_id: &fixtures::node::CLIENT_B,
                role: Role::Member,
                granted_by: Some(fixtures::user::DF_USER),
                expires_at: None,
            },
        )
        .await
        .expect_err("duplicate grant should throw conflict");
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected a conflict error, got: {err:?}"
    );
    // Unknown node returns NotFound
    let err = writer
        .grant_user_access(
            &ctx,
            &NewGrant {
                user_id: fixtures::user::BOB,
                node_id: unknown_id,
                role: Role::Member,
                granted_by: Some(fixtures::user::DF_USER),
                expires_at: None,
            },
        )
        .await
        .expect_err("unknown node should throw error");
    assert!(
        matches!(err, Error::NotFound),
        "expected a not found error, got: {err:?}"
    );
    // Unknown user returns NotFound
    let err = writer
        .grant_user_access(
            &ctx,
            &NewGrant {
                user_id: &unknown_user_id,
                node_id: &fixtures::node::CLIENT_B,
                role: Role::Member,
                granted_by: Some(fixtures::user::DF_USER),
                expires_at: None,
            },
        )
        .await
        .expect_err("unknown user id should throw error");
    assert!(
        matches!(err, Error::NotFound),
        "expected a not found error, got: {err:?}"
    );

    //Read
    let get_grant = writer
        .get_grant(&grant.id)
        .await
        .expect("get grant should return grant");
    assert_eq!(get_grant.id, grant.id);
    assert_eq!(get_grant.user_id, fixtures::user::BOB);
    assert_eq!(get_grant.node_id, fixtures::node::CLIENT_B);
    assert_eq!(get_grant.role, Role::Member);
    assert_eq!(
        get_grant.granted_by,
        Some(fixtures::user::DF_USER.to_owned())
    );
    assert_eq!(get_grant.expires_at, None);
    assert_eq!(get_grant.revoked_at, None);

    let user_grants = writer
        .get_user_grants(fixtures::user::BOB, false)
        .await
        .expect("should return vec grants");
    // Tom should now have two grants. One for Client A, one for Client B.
    assert_eq!(user_grants.len(), 2);

    // Tom's grant on Client_B
    let node_grants = writer
        .get_node_grants(&fixtures::node::CLIENT_B, false)
        .await
        .expect("should return vec grants");
    assert_eq!(node_grants.len(), 1);

    //Update
    let naive_dt = NaiveDate::from_ymd_opt(2030, 11, 27)
        .expect("Invalid date")
        .and_hms_opt(14, 30, 0)
        .expect("Invalid time");
    let expiry_date: DateTime<Utc> = naive_dt.and_utc();
    let _grant = writer
        .update_grant(
            &ctx,
            &UpdateGrant {
                id: &grant.id,
                expires_at: Some(&expiry_date),
            },
        )
        .await
        .expect("update on existing grant should return grant");

    let err = writer
        .update_grant(
            &ctx,
            &UpdateGrant {
                id: unknown_id,
                expires_at: None,
            },
        )
        .await
        .expect_err("update on non existent grant should return error");
    assert!(
        matches!(err, Error::NotFound),
        "expected a not-found error, got: {err:?}"
    );

    //Delete = Revoke
    let err = writer
        .revoke_grant(&ctx, unknown_id)
        .await
        .expect_err("revoke on non existent should return error");
    assert!(
        matches!(err, Error::NotFound),
        "expected a not-found error, got: {err:?}"
    );

    let grant = writer
        .revoke_grant(&ctx, &grant.id)
        .await
        .expect("revoke should return grant");
    assert_eq!(grant.user_id, fixtures::user::BOB);
    assert_eq!(grant.node_id, fixtures::node::CLIENT_B);
    assert_eq!(grant.role, Role::Member);
    assert_eq!(grant.granted_by, Some(fixtures::user::DF_USER.to_owned()));
    assert_eq!(grant.expires_at, Some(expiry_date));
    //Revoke on already revoked returns Conflict
    let err = writer
        .revoke_grant(&ctx, &grant.id)
        .await
        .expect_err("revoke on already revoked should return error");
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected a conflict error, got: {err:?}"
    );
    //Getting only active grants should now return just one grant
    let user_grants = writer
        .get_user_grants(fixtures::user::BOB, true)
        .await
        .expect("should return vec grants");
    assert_eq!(user_grants.len(), 1);
    // Grant on same parameters as previously revoked grant should return a new grant
    let new_grant = writer
        .grant_user_access(
            &ctx,
            &NewGrant {
                user_id: fixtures::user::BOB,
                node_id: &fixtures::node::CLIENT_B,
                role: Role::Member,
                granted_by: Some(fixtures::user::DF_USER),
                expires_at: None,
            },
        )
        .await
        .expect("create should return grant");
    assert_ne!(grant.id, new_grant.id);
    //Getting all grants should return 3. 2 active, 1 revoked.
    let user_grants = writer
        .get_user_grants(fixtures::user::BOB, false)
        .await
        .expect("should return vec grants");
    assert_eq!(user_grants.len(), 3);
    //A grant created with an expiry stores it
    let expiring = writer
        .grant_user_access(
            &ctx,
            &NewGrant {
                user_id: fixtures::user::BOB,
                node_id: &fixtures::node::CLIENT_A,
                role: Role::Manager,
                granted_by: Some(fixtures::user::DF_USER),
                expires_at: Some(expiry_date),
            },
        )
        .await
        .expect("create with expiry should return grant");
    assert_eq!(expiring.expires_at, Some(expiry_date));
    //Active-only node listing excludes the revoked grant: only the new member grant
    let node_grants = writer
        .get_node_grants(&fixtures::node::CLIENT_B, true)
        .await
        .expect("should return vec grants");
    assert_eq!(node_grants.len(), 1);
    Ok(())
}
