mod common;
use common::*;
use resources::db::audit::AuditContext;
use resources::db::nodes::{MoveNode, NewNode, UpdateNode};
use resources::error::Error;
use resources::writer::IamWriter;
use sqlx::PgPool;
use uuid::uuid;

#[sqlx::test(
    migrations = "./migrations",
    fixtures("nodes", "users", "devices", "grants", "nodes_delete")
)]
async fn test_crud_nodes(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let non_existent_node = uuid!("12340000-0000-0000-0000-000000000001");
    let writer = IamWriter::new(common::login_to_pool(&pool, "resource_manager").await).await?;
    let ctx = AuditContext::system();
    //Retrieve non existent node returns Not Found
    let err = writer
        .get_node(&non_existent_node)
        .await
        .expect_err("node should not exist");
    assert!(
        matches!(err, Error::NotFound),
        "expected a not-found error, got: {err:?}"
    );
    //Create
    let node = writer
        .insert_node(
            &ctx,
            &NewNode {
                parent_id: Some(fixtures::node::CLIENT_A),
                name: sub_division::node::SUB_DIVISION_NAME.to_owned(),
                tags: vec![sub_division::node::SUB_DIVISION_TAG.to_owned()],
                keycloak_org_id: Some("org id".to_owned()),
            },
        )
        .await
        .expect("insert should return node");
    // Duplicate org id returns conflict. Some(org_id) signifies org root node.
    let err = writer
        .insert_node(
            &ctx,
            &NewNode {
                parent_id: Some(fixtures::node::CLIENT_B),
                name: "Some New Name".to_owned(),
                tags: vec![sub_division::node::SUB_DIVISION_TAG.to_owned()],
                keycloak_org_id: Some("org id".to_owned()),
            },
        )
        .await
        .expect_err("duplicate org id should return err");
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected conflict, got {err:?}"
    );
    //Retrieve
    let get_node = writer
        .get_node(&node.id)
        .await
        .expect("get should return node");
    assert_eq!(&get_node.id, &node.id);
    assert_eq!(get_node.parent_id, Some(fixtures::node::CLIENT_A));
    assert_eq!(get_node.name, sub_division::node::SUB_DIVISION_NAME);
    assert_eq!(
        node.tags,
        vec![sub_division::node::SUB_DIVISION_TAG.to_owned()]
    );
    assert_eq!(
        node.path,
        fixtures::ltree_path(&[
            fixtures::node::DATAFARM,
            fixtures::node::COMPANY_A,
            fixtures::node::CLIENT_A,
            node.id,
        ])
    );
    //Unknown parent_id returns Not Found
    let err = writer
        .insert_node(
            &ctx,
            &NewNode {
                parent_id: Some(non_existent_node),
                name: "Some New Name".to_owned(),
                tags: vec![],
                keycloak_org_id: Some("org id".to_owned()),
            },
        )
        .await
        .expect_err("unknown parent id should return err");
    assert!(
        matches!(err, Error::NotFound),
        "expected not found, got {err:?}"
    );
    //Update
    let u_node = writer
        .update_node(
            &ctx,
            &UpdateNode {
                id: &node.id,
                name: "New Name".to_owned(),
                tags: vec!["new-tag".to_owned()],
            },
        )
        .await
        .expect("update should return node");
    assert_eq!(u_node.name, "New Name".to_owned());
    assert_eq!(u_node.tags, vec!["new-tag".to_owned()]);
    //Update on unknown node returns Not Found
    let err = writer
        .update_node(
            &ctx,
            &UpdateNode {
                id: &non_existent_node,
                name: "x".to_owned(),
                tags: vec![],
            },
        )
        .await
        .expect_err("update on unknown node should return err");
    assert!(
        matches!(err, Error::NotFound),
        "expected not found, got {err:?}"
    );
    let move_node = writer
        .move_node(
            &ctx,
            &MoveNode {
                id: &node.id,
                parent_id: &fixtures::node::CLIENT_B,
            },
        )
        .await
        .expect("move should return node");
    assert_eq!(move_node.parent_id.clone(), Some(fixtures::node::CLIENT_B));
    assert_eq!(
        &move_node.path,
        &fixtures::ltree_path(&[
            fixtures::node::DATAFARM,
            fixtures::node::COMPANY_A,
            fixtures::node::CLIENT_B,
            node.id,
        ])
    );
    let err = writer
        .move_node(
            &ctx,
            &MoveNode {
                id: &get_node.id,
                parent_id: &move_node.id,
            },
        )
        .await
        .expect_err("move into own subtree should return err");
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected Conflict, got: {err:?}"
    );
    let err = writer
        .move_node(
            &ctx,
            &MoveNode {
                id: &non_existent_node,
                parent_id: &move_node.id,
            },
        )
        .await
        .expect_err("move into non existent node should return err");
    assert!(
        matches!(err, Error::NotFound),
        "expected Not Found, got: {err:?}"
    );
    //Delete
    let err = writer
        .delete_node(&ctx, &fixtures::node::DEL_BLOCKED_BY_CHILD)
        .await
        .expect_err("delete should be blocked by child and throw error");
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected conflict, got: {err:?}"
    );
    let err = writer
        .delete_node(&ctx, &fixtures::node::DEL_BLOCKED_BY_DEVICE)
        .await
        .expect_err("delete should be blocked by device and throw error");
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected conflict, got: {err:?}"
    );
    let err = writer
        .delete_node(&ctx, &fixtures::node::DEL_BLOCKED_BY_GRANT)
        .await
        .expect_err("delete should be blocked by grant and throw error");
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected conflict, got: {err:?}"
    );
    let err = writer
        .delete_node(&ctx, &fixtures::node::DEL_BLOCKED_BY_USER)
        .await
        .expect_err("delete should be blocked by user and throw error");
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected conflict, got: {err:?}"
    );
    let del_node = writer
        .delete_node(&ctx, &fixtures::node::DEL_EMPTY)
        .await
        .expect("successful delete should return node");
    assert_eq!(del_node.name, fixtures::node::DEL_EMPTY_NAME);
    assert_eq!(del_node.parent_id, Some(fixtures::node::CLIENT_B));
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes_limit"))]
async fn test_crud_node_limit(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let writer = IamWriter::new(common::login_to_pool(&pool, "resource_manager").await).await?;
    let ctx = AuditContext::system();
    //Create
    let err = writer
        .insert_node(
            &ctx,
            &NewNode {
                parent_id: Some(uuid!("00000000-0000-0000-0000-000000000008")),
                name: sub_division::node::SUB_DIVISION_NAME.to_owned(),
                tags: vec![sub_division::node::SUB_DIVISION_TAG.to_owned()],
                keycloak_org_id: Some("valid org id".to_owned()),
            },
        )
        .await
        .expect_err("should not be allowed to create node deeper than level 8");
    assert!(
        matches!(err, Error::NodeLimit),
        "expected a node-limit error, got: {err:?}"
    );
    Ok(())
}
