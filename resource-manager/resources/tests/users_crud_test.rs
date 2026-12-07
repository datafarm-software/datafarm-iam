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
    //Retrieve non existent user returns Database Not Found
    let err = writer
        .get_user(&uuid!("12340000-0000-0000-0000-000000000001"))
        .await
        .expect_err("user should not exist");
    assert!(
        matches!(err, Error::NotFound),
        "expected a not-found error, got: {err:?}"
    );
    //Create
    let user = writer
        .insert_user(
            &ctx,
            &NewUser {
                keycloak_sub: sub_division::user::DAN_SUB.to_owned(),
                email: sub_division::user::DAN_EMAIL.to_owned(),
                home_node_id: fixtures::node::CLIENT_A,
            },
        )
        .await
        .expect("insert should return user");
    //Existing email with different keycloak sub should return new user
    writer
        .insert_user(
            &ctx,
            &NewUser {
                keycloak_sub: "some other sub".to_owned(),
                email: sub_division::user::DAN_EMAIL.to_owned(),
                home_node_id: fixtures::node::CLIENT_A,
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
                home_node_id: fixtures::node::CLIENT_B,
            },
        )
        .await
        .expect_err("duplicate keycloak sub should throw error");
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected conflict error, got: {err:?}",
    );
    //Unknown home node id throws Not Found
    let err = writer
        .insert_user(
            &ctx,
            &NewUser {
                keycloak_sub: "new user".to_owned(),
                email: "new email".to_owned(),
                home_node_id: unknown_id,
            },
        )
        .await
        .expect_err("unknown home id should throw error");
    assert!(
        matches!(err, Error::NotFound),
        "expected not found error, got: {err:?}",
    );
    //Retrieve
    let get_user = writer.get_user(&user.id).await.expect("user should exist");
    assert_eq!(&get_user.id, &user.id);
    assert_eq!(get_user.keycloak_sub, sub_division::user::DAN_SUB);
    assert_eq!(get_user.email, sub_division::user::DAN_EMAIL);
    assert_eq!(get_user.home_node_id, fixtures::node::CLIENT_A);
    assert_eq!(get_user.status, UserStatus::Active);
    assert!(user.created_at > DateTime::UNIX_EPOCH);
    //Update
    let u_user = writer
        .update_user(
            &ctx,
            &UpdateUser {
                id: &user.id,
                keycloak_sub: None,
                email: Some("new email".to_owned()),
                home_node_id: None,
                status: None,
            },
        )
        .await
        .expect("update should return user if succeeded");
    assert_eq!(&u_user.id, &user.id);
    assert_eq!(u_user.keycloak_sub, sub_division::user::DAN_SUB);
    assert_eq!(u_user.email, "new email".to_owned());
    assert_eq!(u_user.home_node_id, fixtures::node::CLIENT_A);
    assert_eq!(u_user.status, UserStatus::Active);
    assert!(user.created_at > DateTime::UNIX_EPOCH);

    let u_user = writer
        .update_user(
            &ctx,
            &UpdateUser {
                id: &user.id,
                keycloak_sub: None,
                email: Some(fixtures::user::TOM_EMAIL.to_owned()),
                home_node_id: Some(fixtures::node::CLIENT_B),
                status: None,
            },
        )
        .await
        .expect("update should return user if succeeded");
    assert_eq!(&u_user.id, &user.id);
    assert_eq!(u_user.keycloak_sub, sub_division::user::DAN_SUB);
    assert_eq!(u_user.email, fixtures::user::TOM_EMAIL);
    assert_eq!(u_user.home_node_id, fixtures::node::CLIENT_B);
    assert_eq!(u_user.status, UserStatus::Active);
    assert!(user.created_at > DateTime::UNIX_EPOCH);
    //Update to unknown home node id throws Not Found
    let err = writer
        .update_user(
            &ctx,
            &UpdateUser {
                id: &u_user.id,
                keycloak_sub: None,
                email: None,
                home_node_id: Some(unknown_id),
                status: None,
            },
        )
        .await
        .expect_err("unknown home id should throw error");
    assert!(
        matches!(err, Error::NotFound),
        "expected not found error, got: {err:?}",
    );
    //Update to unknown user id throws Not Found
    let err = writer
        .update_user(
            &ctx,
            &UpdateUser {
                id: &unknown_id,
                keycloak_sub: None,
                email: Some(fixtures::user::TOM_EMAIL.to_owned()),
                home_node_id: Some(fixtures::node::CLIENT_A),
                status: None,
            },
        )
        .await
        .expect_err("unknown user id should throw error");
    assert!(
        matches!(err, Error::NotFound),
        "expected not found error, got: {err:?}",
    );
    //Deactivate user
    let deactivated_user = writer
        .deactivate_user(&ctx, &user.id)
        .await
        .expect("deactivated user should be returned");
    assert_eq!(&deactivated_user.id, &user.id);
    assert_eq!(deactivated_user.keycloak_sub, sub_division::user::DAN_SUB);
    assert_eq!(deactivated_user.email, fixtures::user::TOM_EMAIL);
    assert_eq!(deactivated_user.home_node_id, fixtures::node::CLIENT_B);
    assert_eq!(deactivated_user.status, UserStatus::Disabled);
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
