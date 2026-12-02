use std::sync::Arc;

use askama::Template;
use axum::{
    Form,
    extract::{Query, State},
    response::{IntoResponse, Redirect, Response},
};
use serde::Deserialize;
use shared::message::GDPartialAccountData;
use tower_sessions::Session;

use crate::{
    db::repository::USER_SESSION_DATA_KEY,
    discord::client::{DiscordClient, DiscordUserData, DiscordView, OauthFlowType, SuccessfulOauthFlow},
    routes::web::{
        Html,
        csrf::{csrf_token, verify_csrf_token},
        flash::{Flash, redirect_with_flash, set_flash, take_flash},
        user::{
            error::{WebError, WebResult},
            session::UserSession,
        },
    },
    user::{User, UserManager},
};

const SESSION_DISCORD_OAUTH_STATE_KEY: &str = "discord_oauth_state";

#[derive(Template)]
#[template(path = "account.html")]
pub struct AccountTemplate {
    me: User,
    csrf_token: String,
    flash: Option<Flash>,
    discord: Option<DiscordView>,
    discord_enabled: bool,
}

pub async fn get_account(
    UserSession { user, session }: UserSession,
    State(user_manager): State<Arc<UserManager>>,
) -> WebResult<Html<AccountTemplate>> {
    let discord_enabled = user_manager.discord_client().is_some();
    let discord = if discord_enabled {
        user_manager.get_discord_data_ext(user.account_id).await?.map(Into::into)
    } else {
        None
    };

    Ok(Html(AccountTemplate {
        me: user,
        csrf_token: csrf_token(&session).await?,
        flash: take_flash(&session).await?,
        discord,
        discord_enabled,
    }))
}

#[derive(Deserialize)]
pub struct ActionData {
    csrf_token: String,
}

pub async fn enable_advanced_auth(
    UserSession { session, user }: UserSession,
    State(user_manager): State<Arc<UserManager>>,
    Form(data): Form<ActionData>,
) -> WebResult<Redirect> {
    verify_csrf_token(&session, &data.csrf_token).await?;

    user_manager.enable_advanced_auth(user.account_id).await?;

    Ok(Redirect::to("/login"))
}

pub async fn rotate_advanced_auth(
    UserSession { session, user }: UserSession,
    State(user_manager): State<Arc<UserManager>>,
    Form(data): Form<ActionData>,
) -> WebResult<Redirect> {
    verify_csrf_token(&session, &data.csrf_token).await?;

    user_manager.reset_tokens_and_sessions_for(user.account_id).await?;

    Ok(Redirect::to("/login"))
}

pub async fn link_discord(
    UserSession { session, user }: UserSession,
    State(discord_client): State<Arc<DiscordClient>>,
    Form(data): Form<ActionData>,
) -> WebResult<Redirect> {
    verify_csrf_token(&session, &data.csrf_token).await?;

    let flow =
        discord_client.begin_oauth_flow(OauthFlowType::Link(user.account_id), Some("/account".to_owned()));

    Ok(Redirect::to(&flow.redirect_url))
}

pub async fn unlink_discord(
    UserSession { session, user }: UserSession,
    State(user_manager): State<Arc<UserManager>>,
    Form(data): Form<ActionData>,
) -> WebResult<Redirect> {
    verify_csrf_token(&session, &data.csrf_token).await?;

    let unlinked = user_manager.unlink_discord_user(user.account_id).await?;
    if unlinked.is_some() {
        Ok(Redirect::to("/account"))
    } else {
        redirect_with_flash(&session, "/account", Flash::error("Not linked to a Discord account")).await
    }
}

pub async fn sync_discord(
    UserSession { session, user }: UserSession,
    State(discord_client): State<Arc<DiscordClient>>,
    Form(data): Form<ActionData>,
) -> WebResult<Redirect> {
    verify_csrf_token(&session, &data.csrf_token).await?;

    let flow =
        discord_client.begin_oauth_flow(OauthFlowType::Sync(user.account_id), Some("/account".to_owned()));

    Ok(Redirect::to(&flow.redirect_url))
}

#[derive(Deserialize)]
pub struct LoginQuery {
    token: Option<String>,
}

#[derive(Template, Default)]
#[template(path = "login.html")]
pub struct LoginTemplate {
    flash: Option<Flash>,
    discord_enabled: bool,
}

pub async fn get_login(
    State(manager): State<Arc<UserManager>>,
    Query(query): Query<LoginQuery>,
    session: Session,
) -> WebResult<Response> {
    // if one-time access code is passed in the query, use it to log in
    if let Some(token) = query.token {
        match manager.verify_web_access_code(&token) {
            Some(account_data) => {
                // successful auth
                session.cycle_id().await?;
                session.insert(USER_SESSION_DATA_KEY, account_data).await?;
                return Ok(Redirect::to("/account").into_response());
            }

            None => return Err(WebError::AccessCodeExpired),
        }
    }

    if session.get::<GDPartialAccountData>(USER_SESSION_DATA_KEY).await?.is_some() {
        return Ok(Redirect::to("/account").into_response());
    }

    // render the login page
    Ok(Html(LoginTemplate {
        flash: take_flash(&session).await?,
        discord_enabled: manager.discord_enabled(),
    })
    .into_response())
}

pub async fn get_login_discord(
    State(discord_client): State<Arc<DiscordClient>>,
    session: Session,
) -> WebResult<Redirect> {
    let flow = discord_client.begin_oauth_flow(OauthFlowType::Login, Some("/account".to_owned()));

    // store state in session
    session.insert(SESSION_DISCORD_OAUTH_STATE_KEY, flow.state).await?;

    Ok(Redirect::to(&flow.redirect_url))
}

#[derive(Deserialize)]
pub struct LogoutData {
    csrf_token: String,
}

pub async fn logout(session: Session, Form(data): Form<LogoutData>) -> WebResult<Redirect> {
    verify_csrf_token(&session, &data.csrf_token).await?;

    session.flush().await?;
    Ok(Redirect::to("/login"))
}

// Discord callback, used for both web and api

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: String,
    state: String,
}

pub async fn discord_link_callback(
    State(user_manager): State<Arc<UserManager>>,
    State(discord_client): State<Arc<DiscordClient>>,
    Query(CallbackQuery { code, state }): Query<CallbackQuery>,
    session: Session,
) -> WebResult<Redirect> {
    let SuccessfulOauthFlow {
        access_token,
        return_to,
        flow_type,
    } = discord_client.try_finish_oauth_flow(&code, &state).await?;

    // verify state if appropriate
    if matches!(flow_type, OauthFlowType::Login) {
        let stored_state = session.remove::<String>(SESSION_DISCORD_OAUTH_STATE_KEY).await?;
        if !stored_state.is_some_and(|s| s == state) {
            return Err(WebError::Forbidden);
        }
    }

    // get user details
    let data = discord_client.get_self_user(&access_token).await?;

    // handle the result
    callback_followup(&user_manager, data, flow_type, &session).await?;

    Ok(if let Some(uri) = return_to {
        Redirect::to(&uri)
    } else {
        Redirect::to("/oauth/discord/success")
    })
}

async fn callback_followup(
    user_manager: &UserManager,
    discord_data: DiscordUserData,
    flow_type: OauthFlowType,
    session: &Session,
) -> WebResult<()> {
    match flow_type {
        OauthFlowType::Link(account_id) => {
            // store in database
            user_manager.link_discord_account(account_id, discord_data).await?;
        }

        OauthFlowType::Sync(account_id) => {
            // refresh some fields using the fetched data
            user_manager.sync_discord_account(account_id, discord_data).await?;
        }

        OauthFlowType::Login => {
            let Some(user) = user_manager.get_user_by_discord_id(discord_data.id as i64).await? else {
                set_flash(session, Flash::error("This Discord account is not linked to a GD account"))
                    .await?;

                return Err(WebError::NotLoggedIn);
            };

            // successful auth
            session.cycle_id().await?;
            session
                .insert(
                    USER_SESSION_DATA_KEY,
                    GDPartialAccountData {
                        account_id: user.account_id,
                        user_id: None,
                        username: None,
                    },
                )
                .await?;

            tracing::info!("Inserted account_data into session for user {}", user.account_id);
        }
    }

    Ok(())
}

#[derive(Template, Default)]
#[template(path = "link_success.html")]
pub struct LinkSuccessTemplate {}

pub async fn discord_link_success() -> WebResult<Html<LinkSuccessTemplate>> {
    Ok(Html(LinkSuccessTemplate {}))
}
