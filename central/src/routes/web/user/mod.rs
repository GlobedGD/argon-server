use axum::{
    Router,
    response::Redirect,
    routing::{get, post},
};

use crate::{
    config::AppConfig, db::repository::UserSessionStore, routes::util::rate_limited, state::AppState,
    util::SessionStoreAdapter,
};

mod account;
mod error;
mod session;

pub fn router(state: &AppState, config: &AppConfig) -> Router<AppState> {
    let session_layer = SessionStoreAdapter::new_layer(
        UserSessionStore::new(state.database.conn.clone()),
        config.web.session_expiry,
    )
    .with_name("argon_user");

    Router::new()
        .route("/", get(index))
        .route("/account", get(account::get_account))
        .route("/account/advanced-auth/enable", post(account::enable_advanced_auth))
        .route("/account/advanced-auth/rotate", post(account::rotate_advanced_auth))
        .route("/account/discord/link", post(account::link_discord))
        .route("/account/discord/unlink", post(account::unlink_discord))
        .route("/account/discord/sync", post(account::sync_discord))
        // rate limit login
        .merge(rate_limited(Router::new().route("/login", get(account::get_login)), state.clone(), 120, 20))
        .route("/logout", post(account::logout))
        .layer(session_layer)
}

async fn index() -> Redirect {
    Redirect::to("/account")
}
