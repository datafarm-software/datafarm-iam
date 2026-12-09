mod common;
use common::*;
use resources::db::audit::AuditContext;
use resources::db::devices::{DeviceRequest, MoveDevice};
use resources::db::grants::{NewGrant, Role, UpdateGrant};
use resources::db::nodes::{MoveNode, NewNode};
use resources::writer::IamWriter;
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, sqlx::FromRow)]
struct AuditRow {
    action: String,
    op: String,
    actor_id: Option<Uuid>,
    subject_user_id: Option<String>,
    scopes: i32,
    changes: String,
}

/// Audit rows for one target, oldest first. Read through the test owner's pool, so the
/// fixture rows (written as 'system') are in the table too: always filter by target.
async fn rows_for(pool: &PgPool, target_type: &str, target_id: &str) -> Vec<AuditRow> {
    sqlx::query_as::<_, AuditRow>(
        "SELECT action, op, actor_id, subject_user_id,
                cardinality(scope_paths) AS scopes, changes::text AS changes
           FROM iam.audit_log
          WHERE target_type = $1 AND target_id = $2
          ORDER BY id",
    )
    .bind(target_type)
    .bind(target_id)
    .fetch_all(pool)
    .await
    .expect("audit query should succeed")
}

#[sqlx::test(
    migrations = "./migrations",
    fixtures("nodes", "users", "grants", "devices")
)]
async fn test_audit_rows_per_operation(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let writer = IamWriter::new(common::login_to_pool(&pool, "resource_manager").await).await?;
    let ctx = AuditContext::system();

    // Device create, then move: two rows, the move carries both scopes.
    writer
        .insert_device(
            &ctx,
            &DeviceRequest {
                device_id: "audit device".to_owned(),
                node_id: fixtures::node::CLIENT_A,
            },
        )
        .await?;
    writer
        .move_device(
            &ctx,
            &MoveDevice {
                device_id: "audit device".to_owned(),
                node_id: fixtures::node::COMPANY_A,
            },
        )
        .await?;
    let rows = rows_for(&pool, "device", "audit device").await;
    assert_eq!(rows.len(), 2, "got {rows:?}");
    assert_eq!(
        (rows[0].op.as_str(), rows[0].action.as_str()),
        ("I", "device.create")
    );
    assert_eq!(rows[0].actor_id, None, "system actor is stored as NULL");
    assert_eq!(rows[0].scopes, 1);
    assert_eq!(
        (rows[1].op.as_str(), rows[1].action.as_str()),
        ("U", "device.move")
    );
    assert_eq!(rows[1].scopes, 2, "a move records the old and new scope");
    assert!(rows[1].changes.contains("node_id"));

    // Grant create, then revoke: the revoke label is derived from the diff.
    let grant = writer
        .grant_user_access(
            &ctx,
            &NewGrant {
                user_id: fixtures::user::TOM,
                node_id: &fixtures::node::CLIENT_B,
                role: Role::Member,
                granted_by: Some(fixtures::user::DF_USER),
                expires_at: None,
            },
        )
        .await?;
    writer.revoke_grant(&ctx, &grant.id).await?;
    let rows = rows_for(&pool, "grant", &grant.id.to_string()).await;
    assert_eq!(rows.len(), 2, "got {rows:?}");
    assert_eq!(rows[0].action, "grant.create");
    assert_eq!(rows[1].action, "grant.revoke");
    assert_eq!(
        rows[1].subject_user_id,
        Some(fixtures::user::TOM.to_owned())
    );
    assert!(rows[1].changes.contains("revoked_at"));
    Ok(())
}

#[sqlx::test(
    migrations = "./migrations",
    fixtures("nodes", "users", "grants", "devices")
)]
async fn test_audit_subtree_move_writes_one_row(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = IamWriter::new(common::login_to_pool(&pool, "resource_manager").await).await?;
    let ctx = AuditContext::system();

    let node = writer
        .insert_node(
            &ctx,
            &NewNode {
                parent_id: Some(fixtures::node::CLIENT_A),
                name: "Audit Parent".to_owned(),
                tags: vec![],
                keycloak_org_id: None,
            },
        )
        .await?;
    let child = writer
        .insert_node(
            &ctx,
            &NewNode {
                parent_id: Some(node.id),
                name: "Audit Child".to_owned(),
                tags: vec![],
                keycloak_org_id: None,
            },
        )
        .await?;
    writer
        .move_node(
            &ctx,
            &MoveNode {
                id: &node.id,
                parent_id: &fixtures::node::CLIENT_B,
            },
        )
        .await?;

    let rows = rows_for(&pool, "node", &node.id.to_string()).await;
    assert_eq!(rows.len(), 2, "got {rows:?}");
    assert_eq!(rows[1].action, "node.move");
    assert_eq!(rows[1].scopes, 2, "a move records the old and new path");
    let child_rows = rows_for(&pool, "node", &child.id.to_string()).await;
    assert_eq!(
        child_rows.len(),
        1,
        "the descendant's path rewrite must not be audited, got {child_rows:?}"
    );
    Ok(())
}

#[sqlx::test(
    migrations = "./migrations",
    fixtures("nodes", "users", "grants", "devices", "nodes_delete")
)]
async fn test_audit_skips_blocked_deletes_and_noop_updates(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = IamWriter::new(common::login_to_pool(&pool, "resource_manager").await).await?;
    let ctx = AuditContext::system();

    // A blocked delete rolls back, and so does its audit row.
    writer
        .delete_node(&ctx, &fixtures::node::DEL_BLOCKED_BY_CHILD)
        .await
        .expect_err("delete should be blocked by child");
    let deletes: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM iam.audit_log
          WHERE op = 'D' AND target_type = 'node' AND target_id = $1",
    )
    .bind(fixtures::node::DEL_BLOCKED_BY_CHILD.to_string())
    .fetch_one(&pool)
    .await?;
    assert_eq!(deletes, 0);

    // A successful delete keeps the full old row: the only record of a hard delete.
    writer.delete_node(&ctx, &fixtures::node::DEL_EMPTY).await?;
    let rows = rows_for(&pool, "node", &fixtures::node::DEL_EMPTY.to_string()).await;
    let last = rows.last().expect("delete should be audited");
    assert_eq!(
        (last.op.as_str(), last.action.as_str()),
        ("D", "node.delete")
    );
    assert!(last.changes.contains(fixtures::node::DEL_EMPTY_NAME));

    // An update that changes nothing writes nothing.
    let grant = writer
        .grant_user_access(
            &ctx,
            &NewGrant {
                user_id: &fixtures::user::TOM,
                node_id: &fixtures::node::CLIENT_B,
                role: Role::Member,
                granted_by: Some(&fixtures::user::DF_USER),
                expires_at: None,
            },
        )
        .await?;
    writer
        .update_grant(
            &ctx,
            &UpdateGrant {
                id: &grant.id,
                expires_at: None,
            },
        )
        .await?;
    let rows = rows_for(&pool, "grant", &grant.id.to_string()).await;
    assert_eq!(
        rows.len(),
        1,
        "no-op update should not be audited, got {rows:?}"
    );
    Ok(())
}

#[sqlx::test(
    migrations = "./migrations",
    fixtures("nodes", "users", "grants", "devices")
)]
async fn test_audit_database_guarantees(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let writer_pool = common::login_to_pool(&pool, "resource_manager").await;

    // A write without audit context fails in the database.
    let err = sqlx::query("INSERT INTO iam.devices (device_id, node_id) VALUES ('no-ctx', $1)")
        .bind(fixtures::node::CLIENT_A)
        .execute(&writer_pool)
        .await
        .expect_err("write without audit context should fail");
    assert!(
        err.to_string().contains("audit context not set"),
        "unexpected error: {err}"
    );

    // The writer cannot forge log rows: only the trigger inserts.
    let err = sqlx::query(
        "INSERT INTO iam.audit_log (action, op, target_type, target_id, changes)
         VALUES ('x', 'I', 'device', 'x', '{}')",
    )
    .execute(&writer_pool)
    .await
    .expect_err("writer must not insert into audit_log directly");
    assert!(
        err.to_string().contains("permission denied"),
        "unexpected error: {err}"
    );

    // The log is append-only, even for the table owner (fixtures guarantee rows exist).
    let err = sqlx::query("UPDATE iam.audit_log SET reason = 'tamper'")
        .execute(&pool)
        .await
        .expect_err("audit_log must reject updates");
    assert!(
        err.to_string().contains("append-only"),
        "unexpected error: {err}"
    );
    Ok(())
}
