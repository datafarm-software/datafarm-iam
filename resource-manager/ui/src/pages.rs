//! View models for the askama templates in `templates/`.

use askama::Template;

use crate::session::{Flash, FlashKind};

pub struct UserView {
    pub name: String,
    pub email: Option<String>,
}

pub struct FlashView {
    pub class: &'static str,
    pub text: String,
    pub link: Option<(String, String)>,
}

impl From<Flash> for FlashView {
    fn from(f: Flash) -> Self {
        let class = match f.kind {
            FlashKind::Success => "flash-success",
            FlashKind::Error => "flash-error",
        };
        Self { class, text: f.text, link: f.link }
    }
}

/// What the base layout needs on every page.
pub struct Ctx {
    pub user: Option<UserView>,
    pub csrf: String,
    pub flash: Vec<FlashView>,
    /// Users awaiting placement; `Some` only for root admins.
    pub pending: Option<usize>,
}

pub struct NodeView {
    pub id: String,
    pub name: String,
    pub org: Option<String>,
    pub can_delete: bool,
}

pub struct DeviceView {
    pub id: String,
    pub name: String,
}

pub struct PersonView {
    pub id: String,
    pub email: String,
}

pub struct GrantRow {
    pub id: String,
    pub email: String,
    pub role: String,
    /// `YYYY-MM-DD`, empty when the grant never expires.
    pub expires: String,
    pub expired: bool,
    pub inherited: bool,
    /// Name of the ancestor an inherited grant was made on.
    pub via: String,
}

#[derive(Template)]
#[template(path = "node.html")]
pub struct NodePage {
    pub ctx: Ctx,
    pub tree_html: String,
    pub node: NodeView,
    pub children: Vec<PersonView>,
    pub devices: Vec<DeviceView>,
    pub users: Vec<PersonView>,
    pub grants: Vec<GrantRow>,
    pub candidates: Vec<PersonView>,
}

#[derive(Template)]
#[template(path = "no_access.html")]
pub struct NoAccessPage {
    pub ctx: Ctx,
}

#[derive(Template)]
#[template(path = "error.html")]
pub struct ErrorPage {
    pub ctx: Ctx,
    pub title: &'static str,
    pub message: String,
}

pub struct PlaceRow {
    pub id: String,
    pub email: String,
}

#[derive(Template)]
#[template(path = "pending.html")]
pub struct PendingPage {
    pub ctx: Ctx,
    pub users: Vec<PlaceRow>,
    /// `email` holds the node's path, e.g. "DataFarm / Client A".
    pub nodes: Vec<PersonView>,
}
