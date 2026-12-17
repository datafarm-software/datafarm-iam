mod common;
use common::fixtures::user;
use common::*;
use resources::db::audit::AuditContext;
use resources::db::users::UserStatus;
use resources::error::Error;
use resources::writer::IamWriter;
use resources::keycloak_event_processor::{UserEvent, UserEventKind, UserSnapshot};
use sqlx::PgPool;
use std::{collections::HashMap, sync::Arc};
use tokio::sync::mpsc;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn writer(pool: &PgPool) -> IamWriter {
    IamWriter::new(common::login_to_pool(pool, "resource_manager").await)
        .await
        .expect("writer should connect")
}

fn snapshot(kc_id: &str, email: Option<&str>) -> UserSnapshot {
    UserSnapshot {
        user_id: kc_id.to_string(),
        username: "someone".to_owned(),
        email: email.map(str::to_owned),
        first_name: Some("Some".to_owned()),
        last_name: Some("One".to_owned()),
        enabled: Some(true),
        email_verified: true,
        attributes: HashMap::new(),
    }
}

fn event(kc_id: &str, kind: UserEventKind) -> UserEvent {
    UserEvent {
        kind,
        event_id: Uuid::new_v4(),
        realm: "test-realm".to_owned(),
        user_id: kc_id.to_owned(),
        admin_id: user::DF_USER.to_owned(),
        occurred_at_ms: 1_700_000_000_000,
    }
}

fn updated(kc_id: &str, email: Option<&str>, enabled: bool) -> UserEvent {
    let mut snap = snapshot(kc_id, email);
    snap.enabled = Some(enabled);
    event(kc_id, UserEventKind::Updated(snap))
}

fn deleted(kc_id: &str) -> UserEvent {
    event(kc_id, UserEventKind::Deleted)
}

fn created(kc_id: &str, email: Option<&str>) -> UserEvent {
    event(kc_id, UserEventKind::Created(snapshot(kc_id, email)))
}

// ---------------------------------------------------------------------------
// Created: the row lands in the db as the schema says it should
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn created_event_inserts_pending_user(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let kc_id = "new_user";

    writer
        .keycloak_event_respond(created(kc_id, Some("new.user@example.com")))
        .await?;

    let user = writer.get_user(kc_id).await?;
    assert_eq!(user.id, kc_id.to_string());
    assert_eq!(user.email, "new.user@example.com");
    // schema defaults: pending, no home node, created_at filled in by the db
    assert_eq!(user.status, UserStatus::Pending);
    assert_eq!(user.home_node_id, None);
    assert!(user.created_at > chrono::DateTime::UNIX_EPOCH);

    // and it shows up in the pending queue
    let pending = writer.list_pending_users().await?;
    assert!(pending.iter().any(|u| u.id == user.id));
    Ok(())
}

/// The Keycloak admin who made the change is usually not an IAM user; the audit row
/// must not require it to be (audit_log.actor_id references users).
#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn created_event_by_a_keycloak_admin_unknown_to_iam_is_applied(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let mut ev = created("new_user", Some("new.user@example.com"));
    ev.admin_id = "keycloak-admin-not-in-iam".to_owned();

    writer.keycloak_event_respond(ev).await?;

    assert_eq!(writer.get_user("new_user").await?.status, UserStatus::Pending);
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn created_event_without_email_stores_empty_string(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let kc_id = "new_user";

    // iam.users.email is NOT NULL, so a missing Keycloak email becomes "".
    writer.keycloak_event_respond(created(kc_id, None)).await?;

    let user = writer.get_user(kc_id).await?;
    assert_eq!(user.email, "");
    assert_eq!(user.status, UserStatus::Pending);
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn created_event_uses_representation_id_not_event_id(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let kc_id = "new_user";
    let ev = created(kc_id, Some("ids@example.com"));
    let event_id = ev.event_id;

    writer.keycloak_event_respond(ev).await?;

    // the primary key is the Keycloak user id, never the event uid
    writer.get_user(kc_id).await?;
    let err = writer
        .get_user(&event_id.to_string())
        .await
        .expect_err("event uid must not become a user id");
    assert!(matches!(err, Error::NotFound), "got: {err:?}");
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn created_event_same_email_different_id_creates_second_user(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let (a, b) = ("a", "b");

    // email is not unique in the schema, only the Keycloak id is
    writer
        .keycloak_event_respond(created(a, Some("shared@example.com")))
        .await?;
    writer
        .keycloak_event_respond(created(b, Some("shared@example.com")))
        .await?;

    assert_eq!(writer.get_user(a).await?.email, "shared@example.com");
    assert_eq!(writer.get_user(b).await?.email, "shared@example.com");
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn redelivered_created_event_conflicts_and_leaves_user_untouched(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let kc_id = "new_user";

    writer
        .keycloak_event_respond(created(kc_id, Some("first@example.com")))
        .await?;

    // Keycloak retries / redelivers: same user id, different payload
    let err = writer
        .keycloak_event_respond(created(kc_id, Some("second@example.com")))
        .await
        .expect_err("duplicate keycloak id should fail");
    assert!(matches!(err, Error::Conflict(_)), "got: {err:?}");

    let user = writer.get_user(kc_id).await?;
    assert_eq!(user.email, "first@example.com");
    Ok(())
}

// ---------------------------------------------------------------------------
// Schema rules a created user must obey afterwards
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn created_user_cannot_be_forced_active_without_home_node(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let kc_id = "new_user";
    writer
        .keycloak_event_respond(created(kc_id, Some("check@example.com")))
        .await?;

    // CHECK active_users_have_a_home (SQLSTATE 23514)
    let err = sqlx::query("UPDATE iam.users SET status = 'active' WHERE id = $1")
        .bind(kc_id.to_string())
        .execute(&writer.pool)
        .await
        .expect_err("active without a home node must violate the check constraint");
    let code = err.as_database_error().and_then(|e| e.code());
    assert_eq!(code.as_deref(), Some("23514"), "got: {err:?}");

    let user = writer.get_user(kc_id).await?;
    assert_eq!(user.status, UserStatus::Pending);
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn created_user_is_activated_by_home_node_assignment(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let ctx = AuditContext::system();
    let kc_id = "new_user";
    let id = kc_id.to_string();

    writer
        .keycloak_event_respond(created(kc_id, Some("place.me@example.com")))
        .await?;
    let activated = writer
        .assign_home_node(&ctx, &id, &fixtures::node::CLIENT_A)
        .await?;

    assert_eq!(activated.status, UserStatus::Active);
    assert_eq!(activated.home_node_id, Some(fixtures::node::CLIENT_A));
    assert!(
        writer
            .list_pending_users()
            .await?
            .iter()
            .all(|u| u.id != id)
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// The background worker, end to end through the channel
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn worker_applies_created_events_and_drains_on_close(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = Arc::new(writer(&pool).await);
    let (tx, rx) = mpsc::channel(8);
    let handle = Arc::clone(&writer).process_user_events(rx);

    let ids: Vec<String> = (0..3).map(|i| format!("id{i:?}")).collect();
    for (i, id) in ids.iter().enumerate() {
        tx.send(created(id, Some(&format!("user{i}@example.com"))))
            .await?;
    }
    drop(tx);
    handle.await?; // returns once the channel is drained

    for (i, id) in ids.iter().enumerate() {
        let user = writer.get_user(&id.to_string()).await?;
        assert_eq!(user.email, format!("user{i}@example.com"));
        assert_eq!(user.status, UserStatus::Pending);
    }
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn worker_survives_failing_events(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let writer = Arc::new(writer(&pool).await);
    let (tx, rx) = mpsc::channel(8);
    let handle = Arc::clone(&writer).process_user_events(rx);

    let first = "first";
    let unknown = "unknown";
    let after = "after";

    tx.send(created(first, Some("first@example.com"))).await?;
    // each of these fails (NotFound / Conflict): logged and skipped, worker keeps going
    tx.send(deleted(unknown)).await?;
    tx.send(created(first, Some("dup@example.com"))).await?;
    // a later event still gets processed
    tx.send(created(after, Some("after@example.com"))).await?;
    drop(tx);
    handle.await?;

    let user = writer.get_user(first).await?;
    assert_eq!(user.email, "first@example.com");
    assert_eq!(user.status, UserStatus::Pending);
    assert_eq!(writer.get_user(after).await?.email, "after@example.com");
    assert!(matches!(
        writer.get_user(unknown).await,
        Err(Error::NotFound)
    ));
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn worker_applies_full_lifecycle_in_order(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = Arc::new(writer(&pool).await);
    let (tx, rx) = mpsc::channel(8);
    let handle = Arc::clone(&writer).process_user_events(rx);
    let kc_id = "new_user";

    tx.send(created(kc_id, Some("life@example.com"))).await?;
    tx.send(updated(kc_id, Some("cycle@example.com"), true))
        .await?;
    tx.send(deleted(kc_id)).await?;
    drop(tx);
    handle.await?;

    let user = writer.get_user(kc_id).await?;
    assert_eq!(user.email, "cycle@example.com");
    assert_eq!(user.status, UserStatus::Disabled);
    assert_eq!(user.home_node_id, None);
    Ok(())
}

// ---------------------------------------------------------------------------
// Updated
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn updated_event_changes_email_only(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let ctx = AuditContext::system();
    let kc_id = "new_user";
    let id = kc_id.to_string();

    writer
        .keycloak_event_respond(created(kc_id, Some("old@example.com")))
        .await?;
    writer
        .assign_home_node(&ctx, &id, &fixtures::node::CLIENT_A)
        .await?;

    writer
        .keycloak_event_respond(updated(kc_id, Some("new@example.com"), true))
        .await?;

    let user = writer.get_user(&id).await?;
    assert_eq!(user.email, "new@example.com");
    assert_eq!(user.status, UserStatus::Active);
    assert_eq!(user.home_node_id, Some(fixtures::node::CLIENT_A));
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn updated_event_keeps_pending_user_pending(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let kc_id = "new_user";

    writer
        .keycloak_event_respond(created(kc_id, Some("old@example.com")))
        .await?;
    writer
        .keycloak_event_respond(updated(kc_id, Some("new@example.com"), true))
        .await?;

    let user = writer.get_user(kc_id).await?;
    assert_eq!(user.email, "new@example.com");
    assert_eq!(user.status, UserStatus::Pending);
    assert_eq!(user.home_node_id, None);
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn updated_event_without_email_leaves_email_unchanged(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let kc_id = "new_user";

    writer
        .keycloak_event_respond(created(kc_id, Some("keep@example.com")))
        .await?;
    writer
        .keycloak_event_respond(updated(kc_id, None, true))
        .await?;

    assert_eq!(writer.get_user(kc_id).await?.email, "keep@example.com");
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn updated_event_with_enabled_false_disables_active_user(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let ctx = AuditContext::system();
    let kc_id = "new_user";
    let id = kc_id.to_string();

    writer
        .keycloak_event_respond(created(kc_id, Some("a@example.com")))
        .await?;
    writer
        .assign_home_node(&ctx, &id, &fixtures::node::CLIENT_B)
        .await?;

    writer
        .keycloak_event_respond(updated(kc_id, Some("b@example.com"), false))
        .await?;

    let user = writer.get_user(&id).await?;
    assert_eq!(user.email, "b@example.com");
    assert_eq!(user.status, UserStatus::Disabled);
    assert_eq!(user.home_node_id, Some(fixtures::node::CLIENT_B));
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn updated_event_with_enabled_false_disables_pending_user_without_node(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let kc_id = "new_user";
    let id = kc_id.to_string();

    writer
        .keycloak_event_respond(created(kc_id, Some("p@example.com")))
        .await?;
    writer
        .keycloak_event_respond(updated(kc_id, Some("p@example.com"), false))
        .await?;

    let user = writer.get_user(&id).await?;
    assert_eq!(user.status, UserStatus::Disabled);
    assert_eq!(user.home_node_id, None);
    assert!(
        writer
            .list_pending_users()
            .await?
            .iter()
            .all(|u| u.id != id)
    );
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn updated_event_with_enabled_true_restores_disabled_user_with_home_node(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let ctx = AuditContext::system();
    let kc_id = "new_user";
    let id = kc_id.to_string();

    writer
        .keycloak_event_respond(created(kc_id, Some("a@example.com")))
        .await?;
    writer
        .assign_home_node(&ctx, &id, &fixtures::node::CLIENT_A)
        .await?;
    writer.deactivate_user(&ctx, &id).await?;

    writer
        .keycloak_event_respond(updated(kc_id, Some("b@example.com"), true))
        .await?;

    let user = writer.get_user(&id).await?;
    assert_eq!(user.email, "b@example.com");
    assert_eq!(user.status, UserStatus::Active);
    assert_eq!(user.home_node_id, Some(fixtures::node::CLIENT_A));
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn updated_event_with_enabled_true_restores_unplaced_disabled_user_to_pending(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let kc_id = "new_user";

    writer
        .keycloak_event_respond(created(kc_id, Some("a@example.com")))
        .await?;
    writer.keycloak_event_respond(deleted(kc_id)).await?;
    writer
        .keycloak_event_respond(updated(kc_id, Some("a@example.com"), true))
        .await?;

    let user = writer.get_user(kc_id).await?;
    assert_eq!(user.status, UserStatus::Pending);
    assert_eq!(user.home_node_id, None);
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn updated_event_for_unknown_user_creates_pending_user(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let kc_id = "new_user";
    let baseline = writer.list_pending_users().await?.len();

    writer
        .keycloak_event_respond(updated(kc_id, Some("ghost@example.com"), true))
        .await?;

    let user = writer.get_user(kc_id).await?;
    assert_eq!(user.status, UserStatus::Pending);
    assert_eq!(user.email, "ghost@example.com");
    assert_eq!(user.home_node_id, None);
    assert_eq!(writer.list_pending_users().await?.len(), baseline + 1);
    Ok(())
}

// ---------------------------------------------------------------------------
// Deleted
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn deleted_event_disables_pending_user_without_node(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let kc_id = "new_user";
    let id = kc_id.to_string();

    // never placed: disabled must be allowed without a home node
    writer
        .keycloak_event_respond(created(kc_id, Some("gone@example.com")))
        .await?;
    writer.keycloak_event_respond(deleted(kc_id)).await?;

    let user = writer.get_user(&id).await?;
    assert_eq!(user.status, UserStatus::Disabled);
    assert_eq!(user.home_node_id, None);
    assert_eq!(user.email, "gone@example.com");
    assert!(
        writer
            .list_pending_users()
            .await?
            .iter()
            .all(|u| u.id != id)
    );
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn deleted_event_disables_active_user_and_keeps_home_node(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let ctx = AuditContext::system();
    let kc_id = "new_user";
    let id = kc_id.to_string();

    writer
        .keycloak_event_respond(created(kc_id, Some("act@example.com")))
        .await?;
    writer
        .assign_home_node(&ctx, &id, &fixtures::node::CLIENT_A)
        .await?;
    writer.keycloak_event_respond(deleted(kc_id)).await?;

    let user = writer.get_user(&id).await?;
    assert_eq!(user.status, UserStatus::Disabled);
    assert_eq!(user.home_node_id, Some(fixtures::node::CLIENT_A));
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn deleted_event_is_idempotent_for_already_disabled_user(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let kc_id = "new_user";

    writer
        .keycloak_event_respond(created(kc_id, Some("twice@example.com")))
        .await?;
    writer.keycloak_event_respond(deleted(kc_id)).await?;
    writer.keycloak_event_respond(deleted(kc_id)).await?;

    assert_eq!(writer.get_user(kc_id).await?.status, UserStatus::Disabled);
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn deleted_event_for_unknown_user_is_not_found(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;

    let err = writer
        .keycloak_event_respond(deleted("unknown"))
        .await
        .expect_err("delete for unknown user should fail");
    assert!(matches!(err, Error::NotFound), "got: {err:?}");
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users"))]
async fn resource_manager_cannot_hard_delete_users(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let writer = writer(&pool).await;
    let kc_id = "new_user";
    writer
        .keycloak_event_respond(created(kc_id, Some("keep@example.com")))
        .await?;

    // iam.users grants SELECT, INSERT, UPDATE only: this is why Deleted is a soft delete
    let err = sqlx::query("DELETE FROM iam.users WHERE id = $1")
        .bind(kc_id.to_string())
        .execute(&writer.pool)
        .await
        .expect_err("hard delete must be denied");
    let code = err.as_database_error().and_then(|e| e.code());
    assert_eq!(code.as_deref(), Some("42501"), "got: {err:?}"); // insufficient_privilege

    writer.get_user(&kc_id.to_string()).await?;
    Ok(())
}
