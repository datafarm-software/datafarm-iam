mod common;
use chrono::DateTime;
use common::*;
use resources::db::audit::AuditContext;
use resources::db::users::{NewUser, UpdateUser, UserStatus};
use resources::error::Error;
use resources::writer::IamWriter;
use sqlx::PgPool;
use uuid::uuid;

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn test_crud_users(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let unknown_id = uuid!("12340000-0000-0000-0000-000000000001");
    let writer = IamWriter::new(common::login_to_pool(&pool, "resource_manager").await).await?;
    let ctx = AuditContext::system();

    //Retrieve non existent user returns Not Found
    let err = writer
        .get_user(&unknown_id)
        .await
        .expect_err("user should not exist");
    assert!(
        matches!(err, Error::NotFound),
        "expected a not-found error, got: {err:?}"
    );

    //Create: new users start pending with no home node
    let user = writer
        .insert_user(
            &ctx,
            &NewUser {
                keycloak_sub: sub_division::user::DAN_SUB.to_owned(),
                email: sub_division::user::DAN_EMAIL.to_owned(),
            },
        )
        .await
        .expect("insert should return user");
    assert_eq!(user.status, UserStatus::Pending);
    assert_eq!(user.home_node_id, None);
    assert!(user.created_at > DateTime::UNIX_EPOCH);

    //Existing email with different keycloak sub should return new user
    writer
        .insert_user(
            &ctx,
            &NewUser {
                keycloak_sub: "some other sub".to_owned(),
                email: sub_division::user::DAN_EMAIL.to_owned(),
            },
        )
        .await
        .expect("unique keycloak sub should return new user");

    //Duplicate keycloak sub should throw error
    let err = writer
        .insert_user(
            &ctx,
            &NewUser {
                keycloak_sub: sub_division::user::DAN_SUB.to_owned(),
                email: "different email".to_owned(),
            },
        )
        .await
        .expect_err("duplicate keycloak sub should throw error");
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected conflict error, got: {err:?}",
    );

    //Retrieve
    let got = writer.get_user(&user.id).await.expect("user should exist");
    assert_eq!(got, user);
    assert_eq!(got.keycloak_sub, sub_division::user::DAN_SUB);
    assert_eq!(got.email, sub_division::user::DAN_EMAIL);

    //Update profile fields on a pending user: still pending, still no node
    let updated = writer
        .update_user(
            &ctx,
            &UpdateUser {
                id: &user.id,
                keycloak_sub: None,
                email: Some("new email".to_owned()),
            },
        )
        .await
        .expect("update should return user if succeeded");
    assert_eq!(updated.id, user.id);
    assert_eq!(updated.keycloak_sub, sub_division::user::DAN_SUB);
    assert_eq!(updated.email, "new email");
    assert_eq!(updated.status, UserStatus::Pending);
    assert_eq!(updated.home_node_id, None);

    //Update to a keycloak sub that belongs to another user throws Conflict
    let err = writer
        .update_user(
            &ctx,
            &UpdateUser {
                id: &user.id,
                keycloak_sub: Some("some other sub".to_owned()),
                email: None,
            },
        )
        .await
        .expect_err("taken keycloak sub should throw error");
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected conflict error, got: {err:?}",
    );

    //Update unknown user throws Not Found
    let err = writer
        .update_user(
            &ctx,
            &UpdateUser {
                id: &unknown_id,
                keycloak_sub: None,
                email: Some(fixtures::user::TOM_EMAIL.to_owned()),
            },
        )
        .await
        .expect_err("unknown user id should throw error");
    assert!(
        matches!(err, Error::NotFound),
        "expected not found error, got: {err:?}",
    );

    //Assign unknown home node throws Not Found and leaves the user pending
    let err = writer
        .assign_home_node(&ctx, &user.id, &unknown_id)
        .await
        .expect_err("unknown node id should throw error");
    assert!(
        matches!(err, Error::NotFound),
        "expected not found error, got: {err:?}",
    );
    let still_pending = writer.get_user(&user.id).await?;
    assert_eq!(still_pending.status, UserStatus::Pending);
    assert_eq!(still_pending.home_node_id, None);

    //Assign home node to unknown user throws Not Found
    let err = writer
        .assign_home_node(&ctx, &unknown_id, &fixtures::node::CLIENT_A)
        .await
        .expect_err("unknown user id should throw error");
    assert!(
        matches!(err, Error::NotFound),
        "expected not found error, got: {err:?}",
    );

    //Assigning a home node activates a pending user
    let activated = writer
        .assign_home_node(&ctx, &user.id, &fixtures::node::CLIENT_A)
        .await
        .expect("assign should return the activated user");
    assert_eq!(activated.id, user.id);
    assert_eq!(activated.status, UserStatus::Active);
    assert_eq!(activated.home_node_id, Some(fixtures::node::CLIENT_A));

    //Assigning again moves an active user and keeps it active
    let moved = writer
        .assign_home_node(&ctx, &user.id, &fixtures::node::CLIENT_B)
        .await
        .expect("assign should move an active user");
    assert_eq!(moved.status, UserStatus::Active);
    assert_eq!(moved.home_node_id, Some(fixtures::node::CLIENT_B));

    //Profile updates on an active user leave status and node untouched
    let updated = writer
        .update_user(
            &ctx,
            &UpdateUser {
                id: &user.id,
                keycloak_sub: None,
                email: Some(fixtures::user::TOM_EMAIL.to_owned()),
            },
        )
        .await
        .expect("update should return user if succeeded");
    assert_eq!(updated.email, fixtures::user::TOM_EMAIL);
    assert_eq!(updated.status, UserStatus::Active);
    assert_eq!(updated.home_node_id, Some(fixtures::node::CLIENT_B));

    //Deactivate user keeps the home node
    let deactivated = writer
        .deactivate_user(&ctx, &user.id)
        .await
        .expect("deactivated user should be returned");
    assert_eq!(deactivated.id, user.id);
    assert_eq!(deactivated.keycloak_sub, sub_division::user::DAN_SUB);
    assert_eq!(deactivated.email, fixtures::user::TOM_EMAIL);
    assert_eq!(deactivated.home_node_id, Some(fixtures::node::CLIENT_B));
    assert_eq!(deactivated.status, UserStatus::Disabled);

    //Assigning a node to a disabled user does not reactivate it
    let reassigned = writer
        .assign_home_node(&ctx, &user.id, &fixtures::node::CLIENT_A)
        .await
        .expect("assign should succeed for a disabled user");
    assert_eq!(reassigned.status, UserStatus::Disabled);
    assert_eq!(reassigned.home_node_id, Some(fixtures::node::CLIENT_A));

    //Deactivate unknown user throws Not Found
    let err = writer
        .deactivate_user(&ctx, &unknown_id)
        .await
        .expect_err("deactivating an unknown user should throw error");
    assert!(
        matches!(err, Error::NotFound),
        "expected not found error, got: {err:?}",
    );
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn test_deactivate_pending_user(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let writer = IamWriter::new(common::login_to_pool(&pool, "resource_manager").await).await?;
    let ctx = AuditContext::system();

    //A user disabled in Keycloak before ever being placed has no node,
    //so the database must allow disabled without a home node.
    let user = writer
        .insert_user(
            &ctx,
            &NewUser {
                keycloak_sub: "never placed".to_owned(),
                email: "never.placed@example.com".to_owned(),
            },
        )
        .await?;
    let disabled = writer.deactivate_user(&ctx, &user.id).await?;
    assert_eq!(disabled.status, UserStatus::Disabled);
    assert_eq!(disabled.home_node_id, None);

    //...and it no longer shows up as pending
    let pending = writer.list_pending_users().await?;
    assert!(pending.iter().all(|u| u.id != user.id));
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn test_list_pending_users(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let writer = IamWriter::new(common::login_to_pool(&pool, "resource_manager").await).await?;
    let ctx = AuditContext::system();

    //Fixture users may or may not be pending, so compare against a baseline
    let baseline = writer.list_pending_users().await?;

    let first = writer
        .insert_user(
            &ctx,
            &NewUser {
                keycloak_sub: "pending one".to_owned(),
                email: "pending.one@example.com".to_owned(),
            },
        )
        .await?;
    let second = writer
        .insert_user(
            &ctx,
            &NewUser {
                keycloak_sub: "pending two".to_owned(),
                email: "pending.two@example.com".to_owned(),
            },
        )
        .await?;

    //Both new users are listed, and only pending users are listed
    let pending = writer.list_pending_users().await?;
    assert_eq!(pending.len(), baseline.len() + 2);
    assert!(pending.iter().all(|u| u.status == UserStatus::Pending));
    let listed_first = pending
        .iter()
        .find(|u| u.id == first.id)
        .expect("first user should be listed");
    let listed_second = pending
        .iter()
        .find(|u| u.id == second.id)
        .expect("second user should be listed");
    assert_eq!(listed_first.home_node_id, None);
    assert_eq!(listed_second.home_node_id, None);

    //Oldest first
    assert!(
        pending
            .windows(2)
            .all(|w| w[0].created_at <= w[1].created_at)
    );

    //Assigning a node removes the user from the pending list
    writer
        .assign_home_node(&ctx, &first.id, &fixtures::node::CLIENT_A)
        .await?;
    let pending = writer.list_pending_users().await?;
    assert_eq!(pending.len(), baseline.len() + 1);
    assert!(pending.iter().all(|u| u.id != first.id));
    assert!(pending.iter().any(|u| u.id == second.id));
    Ok(())
}
