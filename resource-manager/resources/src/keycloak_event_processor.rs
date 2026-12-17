use crate::db::audit::AuditContext;
use crate::db::users::{NewUser, UpdateUser};
use crate::error::Error;
use crate::keycloak_event_processor::UserEventKind::{Created, Deleted, Updated};
use crate::writer::IamWriter;
use axum::{
    body::Bytes,
    extract::{FromRef, FromRequest, Request},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Deserializer};
use sha2::Sha256;
use std::{collections::HashMap, sync::Arc};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Domain types: what the api sends down the mpsc channel
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct UserEvent {
    pub kind: UserEventKind,
    /// Keycloak's `uid`. Unique per event, use it as an idempotency key.
    pub event_id: Uuid,
    pub realm: String,
    /// Keycloak user id (`resourceId`).
    pub user_id: String,
    /// Keycloak authDetails.userId
    pub admin_id: String,
    /// Keycloak's `time` (epoch millis). Useful to discard stale updates.
    pub occurred_at_ms: i64,
}

impl TryFrom<WireEvent> for UserEvent {
    type Error = WebhookRejection;

    fn try_from(w: WireEvent) -> Result<Self, Self::Error> {
        let kind = match (w.event_type.as_str(), w.representation) {
            ("admin.USER-CREATE", Some(u)) => {
                UserEventKind::Created(u.into_snapshot(&w.resource_id))
            }
            ("admin.USER-UPDATE", Some(u)) => {
                UserEventKind::Updated(u.into_snapshot(&w.resource_id))
            }
            ("admin.USER-DELETE", _) => UserEventKind::Deleted,
            ("admin.USER-CREATE" | "admin.USER-UPDATE", None) => {
                return Err(WebhookRejection::BadPayload(
                    "missing representation".into(),
                ));
            }
            _ => return Err(WebhookRejection::Ignored),
        };

        Ok(UserEvent {
            event_id: w.uid,
            occurred_at_ms: w.time,
            realm: w.realm_name,
            user_id: w.resource_id,
            admin_id: w.admin_id,
            kind,
        })
    }
}

#[derive(Debug, Clone)]
pub enum UserEventKind {
    Created(UserSnapshot),
    Updated(UserSnapshot),
    Deleted,
}

#[derive(Debug, Clone)]
pub struct UserSnapshot {
    pub user_id: String,
    pub username: String,
    pub email: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    /// `None` when the admin request did not set it: leave the status unchanged.
    pub enabled: Option<bool>,
    pub email_verified: bool,
    pub attributes: HashMap<String, Vec<String>>,
}

// ---------------------------------------------------------------------------
// Wire types: private, only what we need from the payload
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireEvent {
    /// A JSON document encoded as a string inside the JSON, hence the helper.
    #[serde(default, deserialize_with = "nested_json")]
    representation: Option<WireUser>,
    #[serde(rename = "authDetails", deserialize_with = "extract_admin_id")]
    admin_id: String,
    #[serde(rename = "type")]
    event_type: String,
    uid: Uuid,
    realm_name: String,
    resource_id: String,
    time: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireUser {
    /// Absent from the admin request body; the id is in the event's `resourceId`.
    #[serde(rename = "id", default)]
    user_id: Option<String>,
    #[serde(default)]
    username: String,
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    email_verified: bool,
    #[serde(default)]
    attributes: HashMap<String, Vec<String>>,
}

fn nested_json<'de, D>(d: D) -> Result<Option<WireUser>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw: Option<String> = Option::deserialize(d)?;
    raw.map(|s| serde_json::from_str(&s).map_err(serde::de::Error::custom))
        .transpose()
}

fn extract_admin_id<'de, D>(d: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    // Define a local helper struct for the inner JSON structure
    #[derive(Deserialize)]
    struct AuthDetails {
        #[serde(rename = "userId")]
        user_id: String,
    }
    // Deserialize the nested object and return the inner field
    let details = AuthDetails::deserialize(d)?;
    Ok(details.user_id)
}

impl WireUser {
    fn into_snapshot(self, resource_id: &str) -> UserSnapshot {
        let u = self;
        UserSnapshot {
            user_id: u.user_id.unwrap_or_else(|| resource_id.to_owned()),
            username: u.username,
            email: u.email,
            first_name: u.first_name,
            last_name: u.last_name,
            enabled: u.enabled,
            email_verified: u.email_verified,
            attributes: u.attributes,
        }
    }
}

// ---------------------------------------------------------------------------
// Extractor: verifies the HMAC on the raw bytes, then parses into UserEvent
// ---------------------------------------------------------------------------

pub struct UserWebhook(pub UserEvent);

impl<S> FromRequest<S> for UserWebhook
where
    S: Send + Sync,
    KeyCloakEventsState: FromRef<S>,
{
    type Rejection = WebhookRejection;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let cfg = KeyCloakEventsState::from_ref(state);

        let sig = req
            .headers()
            .get("x-keycloak-signature")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .ok_or(WebhookRejection::Unauthorized)?;

        let body = Bytes::from_request(req, state)
            .await
            .map_err(|e| WebhookRejection::BadPayload(e.to_string()))?;

        if !verify(cfg.secret.as_bytes(), &body, &sig) {
            return Err(WebhookRejection::Unauthorized);
        }

        // Webhooks subscribed to `*` also deliver client, realm and login events whose
        // shape differs from a user event. Decide on the type alone first, so those
        // are acknowledged instead of rejected as malformed.
        #[derive(Deserialize)]
        struct Probe {
            #[serde(rename = "type", default)]
            event_type: String,
        }
        let probe: Probe = serde_json::from_slice(&body)
            .map_err(|e| WebhookRejection::BadPayload(e.to_string()))?;
        if !matches!(
            probe.event_type.as_str(),
            "admin.USER-CREATE" | "admin.USER-UPDATE" | "admin.USER-DELETE"
        ) {
            return Err(WebhookRejection::Ignored);
        }

        let wire: WireEvent = serde_json::from_slice(&body).map_err(|e| {
            eprintln!("keycloak webhook: cannot parse {} event: {e}", probe.event_type);
            WebhookRejection::BadPayload(e.to_string())
        })?;

        UserEvent::try_from(wire).map(UserWebhook)
    }
}

pub enum WebhookRejection {
    Unauthorized,
    BadPayload(String),
    /// Valid, signed, but not an event we act on. Answer 200 so Keycloak doesn't retry.
    Ignored,
}

impl IntoResponse for WebhookRejection {
    fn into_response(self) -> Response {
        match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED.into_response(),
            Self::BadPayload(msg) => (StatusCode::BAD_REQUEST, msg).into_response(),
            Self::Ignored => StatusCode::OK.into_response(),
        }
    }
}

fn verify(secret: &[u8], body: &[u8], sig_hex: &str) -> bool {
    let Ok(sig) = hex::decode(sig_hex) else {
        return false;
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
    mac.update(body);
    mac.verify_slice(&sig).is_ok()
}

#[derive(Clone)]
pub struct KeyCloakEventsState {
    pub secret: Arc<str>,
    pub tx: mpsc::Sender<UserEvent>,
}

impl IamWriter {
    /// Background worker: applies Keycloak events until every sender is dropped.
    /// A failing event is logged and skipped; it never stops the worker.
    pub fn process_user_events(
        self: Arc<Self>,
        mut rx: mpsc::Receiver<UserEvent>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                let event_id = ev.event_id;
                if let Err(e) = self.keycloak_event_respond(ev).await {
                    eprintln!("keycloak event {event_id} failed: {e:?}");
                }
            }
            println!("event worker drained, exiting");
        })
    }

    /// Applies a single Keycloak user event to the IAM database.
    ///
    /// * `Created`  inserts a pending user (placement happens later via `assign_home_node`).
    /// * `Updated`  syncs the email, creating a pending user if the sub is unknown.
    ///   `enabled == false` disables the user; `enabled == true` restores a disabled user
    ///   to `active` (if it has a home node) or `pending`.
    /// * `Deleted`  soft-deletes by disabling the user (the table has no DELETE grant and
    ///   grants reference it); the home node is kept.
    ///
    /// Failures (unknown user, duplicate id, ...) are returned to the caller unchanged.
    pub async fn keycloak_event_respond(&self, ev: UserEvent) -> Result<(), Error> {
        // The Keycloak admin who acted is usually not an IAM user (`audit_log.actor_id`
        // references `users`), so the actor is `system` and the admin is kept in the reason.
        let ctx = AuditContext::system().reason(format!(
            "keycloak event {} by keycloak admin {}",
            ev.event_id, ev.admin_id
        ));
        match ev.kind {
            Created(u) => {
                self.insert_user(
                    &ctx,
                    &NewUser {
                        id: u.user_id,
                        email: u.email.unwrap_or_default(),
                    },
                )
                .await?;
            }
            Updated(u) => {
                let res = self
                    .update_user(
                        &ctx,
                        &UpdateUser {
                            id: u.user_id.clone(),
                            email: u.email.clone(),
                        },
                    )
                    .await;
                match res {
                    Ok(_) => {}
                    // Unknown sub (e.g. created before the webhook existed): adopt it as pending.
                    Err(Error::NotFound) => {
                        self.insert_user(
                            &ctx,
                            &NewUser {
                                id: u.user_id.clone(),
                                email: u.email.unwrap_or_default(),
                            },
                        )
                        .await?;
                    }
                    Err(e) => return Err(e),
                }
                match u.enabled {
                    Some(true) => {
                        self.restore_user(&ctx, &u.user_id).await?;
                    }
                    Some(false) => {
                        self.deactivate_user(&ctx, &u.user_id).await?;
                    }
                    None => {}
                }
            }
            Deleted => {
                self.deactivate_user(&ctx, &ev.user_id.to_string()).await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod wire_tests {
    use super::*;

    fn wire(kind: &str, representation: &str) -> WireEvent {
        serde_json::from_value(serde_json::json!({
            "type": kind,
            "uid": "6f1c1b0e-6c0e-4a43-9d5e-0d6f6a2f4f11",
            "realmName": "DataFarm",
            "resourceId": "kc-user-1",
            "time": 1,
            "authDetails": { "userId": "kc-admin" },
            "representation": representation,
        }))
        .unwrap()
    }

    /// Admin events carry the request body: no `id`, and `enabled` only if it was sent.
    #[test]
    fn admin_request_body_without_id_or_enabled_is_accepted() {
        let w = wire("admin.USER-CREATE", r#"{"username":"tom","email":"t@x.io"}"#);
        let ev = UserEvent::try_from(w).ok().unwrap();
        let UserEventKind::Created(u) = ev.kind else { panic!("not created") };
        assert_eq!(u.user_id, "kc-user-1");
        assert_eq!(u.enabled, None);
    }

    #[test]
    fn explicit_enabled_is_kept() {
        let w = wire("admin.USER-UPDATE", r#"{"enabled":false}"#);
        let ev = UserEvent::try_from(w).ok().unwrap();
        let UserEventKind::Updated(u) = ev.kind else { panic!("not updated") };
        assert_eq!(u.enabled, Some(false));
    }
}
