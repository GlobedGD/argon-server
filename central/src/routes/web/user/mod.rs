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

    let mut router = Router::new()
        .route("/", get(index))
        .route("/account", get(account::get_account))
        .route("/account/advanced-auth/enable", post(account::enable_advanced_auth))
        .route("/account/advanced-auth/rotate", post(account::rotate_advanced_auth))
        .route("/logout", post(account::logout));

    let mut login_router = Router::new().route("/login", get(account::get_login));

    if config.discord.enabled {
        router = router
            .route("/account/discord/link", post(account::link_discord))
            .route("/account/discord/unlink", post(account::unlink_discord))
            .route("/account/discord/sync", post(account::sync_discord))
            .route("/oauth/discord/callback", get(account::discord_link_callback))
            .route("/oauth/discord/success", get(account::discord_link_success));

        login_router = login_router.route("/login/discord", get(account::get_login_discord));
    }

    router
        // rate limit login
        .merge(rate_limited(login_router, state.clone(), 120, 20))
        .layer(session_layer)
}

async fn index() -> Redirect {
    Redirect::to("/account")
}
