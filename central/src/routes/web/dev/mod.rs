use axum::Router;

use crate::{config::AppConfig, db::repository::DevSessionStore, state::AppState, util::SessionStoreAdapter};

mod admin;
mod dashboard;
mod error;
mod session;

pub fn router(state: &AppState, config: &AppConfig) -> Router<AppState> {
    let session_layer = SessionStoreAdapter::new_layer(
        DevSessionStore::new(state.database.conn.clone()),
        config.web.session_expiry,
    )
    .with_name("argon_dev");

    Router::new().merge(dashboard::router(state)).nest("/admin", admin::router()).layer(session_layer)
}
