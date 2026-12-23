use std::collections::{HashMap, HashSet};

use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderValue, Method, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    AppState,
    api::{ApiError, TreeNode},
    error::AppError,
    pages::{Ctx, DeviceView, PendingPage, PlaceRow, GrantRow, NoAccessPage, NodePage, NodeView, PersonView},
    session::{Authed, FlashKind, PendingLogin, SessionHandle},
    util::{ct_eq, path_segment, random_token, safe_return_to},
    web::{User, ctx, render},
};

pub async fn home(State(st): State<AppState>, user: User) -> Result<Html<String>, AppError> {
    node_page(st, user, None).await
}

pub async fn node(State(st): State<AppState>, user: User, Path(id): Path<Uuid>) -> Result<Html<String>, AppError> {
    node_page(st, user, Some(id)).await
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

fn tree_html(nodes: &[TreeNode], at: Uuid, selected: Uuid, open: &HashSet<Uuid>) -> String {
    let Some(n) = nodes.iter().find(|n| n.id == at) else { return String::new() };
    let class = if n.id == selected { " class=\"sel\"" } else { "" };
    let org = if n.kc_org_alias.is_some() { " <span class=\"org\" title=\"Keycloak organization\">org</span>" } else { "" };
    let label = format!("<a href=\"/nodes/{}\"{class}>{}</a>{org}", n.id, esc(&n.name));
    let kids: Vec<&TreeNode> = nodes.iter().filter(|k| k.parent_id == Some(at)).collect();
    if kids.is_empty() {
        return format!("<div class=\"leaf\">{label}</div>");
    }
    let inner: String = kids.iter().map(|k| format!("<li>{}</li>", tree_html(nodes, k.id, selected, open))).collect();
    let o = if open.contains(&at) { " open" } else { "" };
    format!("<details{o}><summary>{label}</summary><ul>{inner}</ul></details>")
}

/// The trees this user administers (one per admin grant, nested ones dropped).
async fn admin_trees(st: &AppState, user: &User) -> Result<Vec<(Uuid, Vec<TreeNode>)>, AppError> {
    let token = user.access_token.as_str();
    let grants = st.api.user_grants(token, &user.sub).await?;
    let mut roots: Vec<Uuid> = Vec::new();
    for g in grants.iter().filter(|g| g.role == "admin") {
        if !roots.contains(&g.node_id) {
            roots.push(g.node_id);
        }
    }
    let mut trees: Vec<(Uuid, Vec<TreeNode>)> = Vec::new();
    for r in roots {
        match st.api.tree(token, r).await {
            Ok(t) => trees.push((r, t)),
            Err(ApiError::Forbidden | ApiError::NotFound) => {}
            Err(e) => return Err(e.into()),
        }
    }
    // An admin grant on a node inside another administered tree adds nothing to the tree pane.
    let nested: Vec<Uuid> = trees
        .iter()
        .filter(|(r, _)| trees.iter().any(|(o, t)| o != r && t.iter().any(|n| n.id == *r)))
        .map(|(r, _)| *r)
        .collect();
    trees.retain(|(r, _)| !nested.contains(r));
    Ok(trees)
}

/// How many users await placement. Only root admins may ask; everyone else gets `None`.
async fn pending_count(st: &AppState, user: &User) -> Result<Option<usize>, AppError> {
    match st.api.pending_users(&user.access_token).await {
        Ok(p) => Ok(Some(p.len())),
        Err(ApiError::Forbidden | ApiError::NotFound) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

async fn node_page(st: AppState, user: User, selected: Option<Uuid>) -> Result<Html<String>, AppError> {
    let token = user.access_token.as_str();
    let trees = admin_trees(&st, &user).await?;
    if trees.is_empty() {
        return render(NoAccessPage { ctx: ctx(&user.handle).await });
    }

    let selected = selected.unwrap_or(trees[0].0);
    let Some((root, nodes)) = trees.iter().find(|(_, t)| t.iter().any(|n| n.id == selected)) else {
        return Err(ApiError::NotFound.into());
    };
    let by_id: HashMap<Uuid, &TreeNode> = nodes.iter().map(|n| (n.id, n)).collect();
    let cur = by_id[&selected];

    let mut open: HashSet<Uuid> = HashSet::new();
    let mut at = Some(selected);
    while let Some(id) = at {
        open.insert(id);
        at = by_id.get(&id).and_then(|n| n.parent_id);
    }
    let tree_html: String = trees
        .iter()
        .map(|(r, t)| {
            let mut o = open.clone();
            o.insert(*r);
            format!("<div class=\"tree-root\">{}</div>", self::tree_html(t, *r, selected, &o))
        })
        .collect();

    let devices = st.api.node_devices(token, selected).await?;
    let users = st.api.node_users(token, selected).await?;
    let node_grants = st.api.node_grants(token, selected).await?;

    // Candidates for a new grant: everyone homed anywhere in this tree.
    let mut candidates: Vec<PersonView> = Vec::new();
    for n in nodes {
        for u in st.api.node_users(token, n.id).await? {
            if !candidates.iter().any(|c| c.id == u.id) {
                candidates.push(PersonView { id: u.id, email: u.email });
            }
        }
    }
    candidates.sort_by(|a, b| a.email.cmp(&b.email));

    let children: Vec<PersonView> = nodes
        .iter()
        .filter(|n| n.parent_id == Some(selected))
        .map(|n| PersonView { id: n.id.to_string(), email: n.name.clone() })
        .collect();
    let can_delete = children.is_empty() && devices.is_empty() && !(cur.id == *root && cur.parent_id.is_none());
    let grant_rows = node_grants
        .into_iter()
        .map(|g| GrantRow {
            id: g.id.to_string(),
            email: g.email,
            role: g.role,
            expires: g.expires_at.map(|e| e.chars().take(10).collect()).unwrap_or_default(),
            expired: g.expired,
            inherited: g.node_id != selected,
            via: by_id.get(&g.node_id).map(|n| n.name.clone()).unwrap_or_else(|| "a parent node".into()),
        })
        .collect();

    render(NodePage {
        ctx: Ctx { pending: pending_count(&st, &user).await?, ..ctx(&user.handle).await },
        tree_html,
        node: NodeView { id: cur.id.to_string(), name: cur.name.clone(), org: cur.kc_org_alias.clone(), can_delete },
        children,
        devices: devices
            .into_iter()
            .map(|d| DeviceView { name: d.name.unwrap_or_default(), id: d.device_id })
            .collect(),
        users: users.into_iter().map(|u| PersonView { id: u.id, email: u.email }).collect(),
        grants: grant_rows,
        candidates,
    })
}

/// Records the outcome of a write as a flash message, then goes back to `to`.
/// Only an expired login (or an API outage) escapes as an error page.
async fn finish_write(
    user: &User,
    res: Result<serde_json::Value, ApiError>,
    ok: &str,
    to: String,
) -> Result<Redirect, AppError> {
    let (kind, text) = match res {
        Ok(_) => (FlashKind::Success, ok.to_string()),
        Err(ApiError::Rejected(m)) => (FlashKind::Error, m),
        Err(ApiError::Forbidden) => (FlashKind::Error, "You don't have permission to do that.".into()),
        Err(ApiError::NotFound) => (FlashKind::Error, "That no longer exists.".into()),
        Err(e) => return Err(e.into()),
    };
    user.handle.lock().await.push_flash(kind, text);
    Ok(Redirect::to(&to))
}

async fn flash_error(user: &User, text: &str, to: String) -> Redirect {
    user.handle.lock().await.push_flash(FlashKind::Error, text);
    Redirect::to(&to)
}

fn blank_none(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

#[derive(Deserialize)]
pub struct ChildForm {
    name: String,
    kc_org_alias: Option<String>,
}

pub async fn create_child(
    State(st): State<AppState>,
    user: User,
    Path(id): Path<Uuid>,
    Form(f): Form<ChildForm>,
) -> Result<Redirect, AppError> {
    let back = format!("/nodes/{id}");
    let name = f.name.trim();
    if name.is_empty() {
        return Ok(flash_error(&user, "A node needs a name.", back).await);
    }
    let body = serde_json::json!({ "parent_id": id, "name": name, "kc_org_alias": blank_none(f.kc_org_alias) });
    let res = st.api.write(Method::POST, &user.access_token, "/v1/nodes", Some(body)).await;
    finish_write(&user, res, &format!("Added “{name}”."), back).await
}

#[derive(Deserialize)]
pub struct RenameForm {
    name: String,
}

pub async fn rename_node(
    State(st): State<AppState>,
    user: User,
    Path(id): Path<Uuid>,
    Form(f): Form<RenameForm>,
) -> Result<Redirect, AppError> {
    let back = format!("/nodes/{id}");
    let name = f.name.trim();
    if name.is_empty() {
        return Ok(flash_error(&user, "A node needs a name.", back).await);
    }
    let res = st
        .api
        .write(Method::PATCH, &user.access_token, &format!("/v1/nodes/{id}"), Some(serde_json::json!({ "name": name })))
        .await;
    finish_write(&user, res, "Node renamed.", back).await
}

pub async fn delete_node(
    State(st): State<AppState>,
    user: User,
    Path(id): Path<Uuid>,
) -> Result<Redirect, AppError> {
    let parent = st.api.node(&user.access_token, id).await.ok().and_then(|n| n.parent_id);
    let res = st.api.write(Method::DELETE, &user.access_token, &format!("/v1/nodes/{id}"), None).await;
    let deleted = res.is_ok();
    let to = match parent {
        Some(p) if deleted => format!("/nodes/{p}"),
        _ if deleted => "/".to_string(),
        _ => format!("/nodes/{id}"),
    };
    finish_write(&user, res, "Node deleted.", to).await
}

#[derive(Deserialize)]
pub struct GrantForm {
    user_id: String,
    role: String,
    expires_at: Option<String>,
}

/// `YYYY-MM-DD` from a date input becomes the end of that day (UTC); blank means never.
fn expiry(s: Option<String>) -> Result<Option<String>, ()> {
    let Some(d) = blank_none(s) else { return Ok(None) };
    let ok = d.len() == 10 && d.chars().enumerate().all(|(i, c)| if i == 4 || i == 7 { c == '-' } else { c.is_ascii_digit() });
    if ok { Ok(Some(format!("{d}T23:59:59Z"))) } else { Err(()) }
}

pub async fn create_grant(
    State(st): State<AppState>,
    user: User,
    Path(id): Path<Uuid>,
    Form(f): Form<GrantForm>,
) -> Result<Redirect, AppError> {
    let back = format!("/nodes/{id}");
    let Ok(expires_at) = expiry(f.expires_at) else {
        return Ok(flash_error(&user, "The expiry date isn't valid.", back).await);
    };
    let body = serde_json::json!({ "user_id": f.user_id, "node_id": id, "role": f.role, "expires_at": expires_at });
    let res = st.api.write(Method::POST, &user.access_token, "/v1/grants", Some(body)).await;
    finish_write(&user, res, "Grant added.", back).await
}

#[derive(Deserialize)]
pub struct ExpiryForm {
    node_id: Uuid,
    expires_at: Option<String>,
}

pub async fn change_expiry(
    State(st): State<AppState>,
    user: User,
    Path(id): Path<Uuid>,
    Form(f): Form<ExpiryForm>,
) -> Result<Redirect, AppError> {
    let back = format!("/nodes/{}", f.node_id);
    let Ok(expires_at) = expiry(f.expires_at) else {
        return Ok(flash_error(&user, "The expiry date isn't valid.", back).await);
    };
    let res = st
        .api
        .write(Method::PATCH, &user.access_token, &format!("/v1/grants/{id}"), Some(serde_json::json!({ "expires_at": expires_at })))
        .await;
    finish_write(&user, res, "Expiry updated.", back).await
}

#[derive(Deserialize)]
pub struct RevokeForm {
    node_id: Uuid,
}

pub async fn revoke_grant(
    State(st): State<AppState>,
    user: User,
    Path(id): Path<Uuid>,
    Form(f): Form<RevokeForm>,
) -> Result<Redirect, AppError> {
    let res = st.api.write(Method::DELETE, &user.access_token, &format!("/v1/grants/{id}"), None).await;
    finish_write(&user, res, "Grant revoked.", format!("/nodes/{}", f.node_id)).await
}

/// Moves the ticked devices from one node to another, one API call each. There
/// is no batch endpoint, so some can succeed while others fail.
pub async fn move_devices(State(st): State<AppState>, user: User, body: String) -> Result<Redirect, AppError> {
    // Parsed by hand: `device_id` repeats, which `Form` can't collect.
    let (mut from, mut to, mut ids) = (None, None, Vec::new());
    for (k, v) in url::form_urlencoded::parse(body.as_bytes()) {
        match k.as_ref() {
            "from" => from = v.parse::<Uuid>().ok(),
            "to" => to = v.parse::<Uuid>().ok(),
            "device_id" => ids.push(v.into_owned()),
            _ => {}
        }
    }
    let from = from.ok_or_else(|| AppError::BadRequest("The node to move from is missing.".into()))?;
    let back = format!("/nodes/{from}");
    if ids.is_empty() {
        return Ok(flash_error(&user, "Tick at least one device.", back).await);
    }
    let Some(to) = to else {
        return Ok(flash_error(&user, "Choose a destination.", back).await);
    };
    if to == from {
        return Ok(flash_error(&user, "Those devices are already on that node.", back).await);
    }

    let token = user.access_token.as_str();
    let destination = match st.api.node(token, to).await {
        Ok(n) => n.name,
        Err(ApiError::Forbidden | ApiError::NotFound) => {
            return Ok(flash_error(&user, "That destination isn't available.", back).await);
        }
        Err(e) => return Err(e.into()),
    };
    // Only what is still on the source node gets moved, so a page left open
    // can't undo a move someone else has made since.
    let present = st.api.node_devices(token, from).await?;

    let mut moved: Vec<&str> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    for id in &ids {
        let Some(device) = present.iter().find(|d| d.device_id == *id) else {
            failed.push(format!("{id} wasn't moved: it's no longer on this node."));
            continue;
        };
        let label = device.name.as_deref().filter(|n| !n.is_empty()).unwrap_or(id);
        let path = format!("/v1/devices/{}/node", path_segment(id));
        match st.api.write(Method::PUT, token, &path, Some(serde_json::json!({ "node_id": to }))).await {
            Ok(_) => moved.push(label),
            Err(e) => {
                let why = match e {
                    ApiError::Rejected(m) => m,
                    ApiError::Forbidden => "you don't have permission.".into(),
                    ApiError::NotFound => "it no longer exists.".into(),
                    ApiError::Unauthorized => "your login expired.".into(),
                    e => {
                        eprintln!("api error: {e}");
                        "the admin API failed.".into()
                    }
                };
                failed.push(format!("{label} wasn't moved: {why}"));
            }
        }
    }

    let mut s = user.handle.lock().await;
    if !moved.is_empty() {
        let what = match moved.as_slice() {
            [one] => one.to_string(),
            many => format!("{} devices", many.len()),
        };
        s.push_flash_with_link(
            FlashKind::Success,
            format!("Moved {what} to {destination}."),
            format!("/nodes/{to}"),
            format!("View {destination}"),
        );
    }
    for text in failed {
        s.push_flash(FlashKind::Error, text);
    }
    Ok(Redirect::to(&back))
}

#[derive(Deserialize)]
pub struct LoginQuery {
    return_to: Option<String>,
}

/// Starts a login: remembers state, nonce and the PKCE verifier in the session,
/// then sends the browser to Keycloak.
pub async fn login(
    State(st): State<AppState>,
    axum::Extension(handle): axum::Extension<SessionHandle>,
    Query(q): Query<LoginQuery>,
) -> Result<Redirect, AppError> {
    let pending = PendingLogin {
        state: random_token(24),
        nonce: random_token(24),
        verifier: random_token(48),
        return_to: q.return_to.as_deref().and_then(safe_return_to),
    };
    let url = st.oidc.authorization_url(&pending.state, &pending.nonce, &pending.verifier).await?;
    handle.lock().await.pending_login = Some(pending);
    Ok(Redirect::to(&url))
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

pub async fn callback(
    State(st): State<AppState>,
    axum::Extension(handle): axum::Extension<SessionHandle>,
    Query(q): Query<CallbackQuery>,
) -> Result<Redirect, AppError> {
    // A login attempt is single use, whatever happens next.
    let pending = handle.lock().await.pending_login.take();
    if let Some(e) = q.error {
        eprintln!("keycloak returned an error to the callback: {e}");
        return Err(AppError::BadRequest("The login was cancelled or refused. Start again from the login page.".into()));
    }
    let pending = pending.ok_or_else(|| AppError::BadRequest("This login link has expired. Start again from the login page.".into()))?;
    let state_ok = q.state.as_deref().is_some_and(|s| ct_eq(s, &pending.state));
    let code = q.code.filter(|_| state_ok).ok_or_else(|| AppError::BadRequest("The login response didn't match this browser session. Start again.".into()))?;

    let (tokens, identity) = st.oidc.exchange_code(&code, &pending.verifier, &pending.nonce).await?;

    let mut s = handle.lock().await;
    s.rotate();
    s.auth = Some(Authed { identity, tokens });
    Ok(Redirect::to(pending.return_to.as_deref().unwrap_or("/")))
}

/// Ends the UI session and the Keycloak session.
pub async fn logout(
    State(st): State<AppState>,
    axum::Extension(handle): axum::Extension<SessionHandle>,
) -> Result<Redirect, AppError> {
    let id_token = {
        let mut s = handle.lock().await;
        let t = s.auth.take().and_then(|a| a.tokens.id_token);
        s.rotate();
        t
    };
    match st.oidc.logout_url(id_token.as_deref()).await {
        Ok(Some(url)) => Ok(Redirect::to(&url)),
        // No end-session endpoint, or Keycloak unreachable: the UI side is already logged out.
        _ => Ok(Redirect::to("/")),
    }
}

const APP_CSS: &str = concat!(include_str!("../styles/brand.css"), "\n", include_str!("../styles/app.css"));
const APP_JS: &str = include_str!("../static/app.js");
const LOGO: &str = include_str!("../static/logo-icon.svg");
const FAVICON: &[u8] = include_bytes!("../static/favicon.ico");

fn cached(content_type: &'static str, body: impl IntoResponse) -> Response {
    let mut r = body.into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=3600"));
    r
}

pub async fn css() -> Response {
    cached("text/css; charset=utf-8", APP_CSS)
}

pub async fn js() -> Response {
    cached("text/javascript; charset=utf-8", APP_JS)
}

pub async fn logo() -> Response {
    cached("image/svg+xml", LOGO)
}

pub async fn favicon() -> Response {
    cached("image/x-icon", FAVICON)
}

pub async fn pending(State(st): State<AppState>, user: User) -> Result<Html<String>, AppError> {
    let token = user.access_token.as_str();
    let users = st.api.pending_users(token).await?;
    let trees = admin_trees(&st, &user).await?;
    let mut nodes: Vec<PersonView> = Vec::new();
    for (root, t) in &trees {
        let by_id: HashMap<Uuid, &TreeNode> = t.iter().map(|n| (n.id, n)).collect();
        for n in t {
            let mut path = vec![n.name.clone()];
            let mut at = n.parent_id;
            while let Some(p) = at.and_then(|p| by_id.get(&p)) {
                path.push(p.name.clone());
                at = p.parent_id;
            }
            path.reverse();
            let _ = root;
            nodes.push(PersonView { id: n.id.to_string(), email: path.join(" / ") });
        }
    }
    let count = users.len();
    render(PendingPage {
        ctx: Ctx { pending: Some(count), ..ctx(&user.handle).await },
        users: users.into_iter().map(|u| PlaceRow { id: u.id, email: u.email }).collect(),
        nodes,
    })
}

#[derive(Deserialize)]
pub struct PlaceForm {
    node_id: String,
    role: Option<String>,
}

pub async fn place_user(
    State(st): State<AppState>,
    user: User,
    Path(id): Path<String>,
    Form(f): Form<PlaceForm>,
) -> Result<Redirect, AppError> {
    let token = user.access_token.as_str();
    let back = "/users/pending".to_string();
    let Ok(node) = f.node_id.parse::<Uuid>() else {
        return Ok(flash_error(&user, "Pick a node to place the user under.", back).await);
    };
    let role = blank_none(f.role);
    if let Some(r) = &role
        && !["admin", "manager", "member"].contains(&r.as_str())
    {
        return Ok(flash_error(&user, "That role isn't valid.", back).await);
    }
    let placed = st.api.write(Method::PUT, token, &format!("/v1/users/{id}/home-node"), Some(serde_json::json!({"node_id": node}))).await;
    if placed.is_err() || role.is_none() {
        return finish_write(&user, placed, "User placed.", back).await;
    }
    let granted = st
        .api
        .write(Method::POST, token, "/v1/grants", Some(serde_json::json!({"user_id": id, "node_id": node, "role": role})))
        .await;
    match granted {
        Ok(_) => finish_write(&user, Ok(serde_json::Value::Null), "User placed and granted a role.", back).await,
        Err(ApiError::Rejected(_) | ApiError::Forbidden | ApiError::NotFound) => {
            user.handle.lock().await.push_flash(FlashKind::Error, "User placed, but the grant was refused. Add it from the node page.");
            Ok(Redirect::to(&back))
        }
        Err(e) => Err(e.into()),
    }
}
