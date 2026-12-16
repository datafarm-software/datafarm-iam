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
}

impl From<Flash> for FlashView {
    fn from(f: Flash) -> Self {
        let class = match f.kind {
            FlashKind::Success => "flash-success",
            FlashKind::Error => "flash-error",
        };
        Self { class, text: f.text }
    }
}

/// What the base layout needs on every page.
pub struct Ctx {
    pub user: Option<UserView>,
    pub csrf: String,
    pub flash: Vec<FlashView>,
}

#[derive(Template)]
#[template(path = "home.html")]
pub struct HomePage {
    pub ctx: Ctx,
    pub admin_nodes: usize,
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
