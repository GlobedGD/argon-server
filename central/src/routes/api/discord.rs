use std::sync::Arc;

use axum::{
    Json,
    extract::{Query, State},
};
use serde::{Deserialize, Serialize};

use crate::{
    discord::{
        client::{DiscordClient, DiscordUserDataFull, OauthFlowType},
        error::Error as DiscordError,
    },
    routes::{
        api::{ApiError, ApiResult, error::ErrorBody},
        util::{extractors::ExtractAccManagementToken, responders::NoCache},
    },
    user::UserManager,
};

#[derive(Serialize, utoipa::ToSchema)]
pub struct DiscordLinkStateResponse {
    pub linked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = DiscordUserDataFull)]
    pub discord_user: Option<DiscordUserDataFull>,
}

#[utoipa::path(
    get,
    path = "/v2/account/discord",
    tag = "discord",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, body = DiscordLinkStateResponse),
        (status = "4XX", body = ErrorBody),
        (status = "5XX", body = ErrorBody),
    ),
)]
pub async fn get_link_state(
    State(user_manager): State<Arc<UserManager>>,
    ExtractAccManagementToken { claims }: ExtractAccManagementToken,
) -> ApiResult<Json<DiscordLinkStateResponse>> {
    let user = user_manager.get_discord_data_ext(claims.account_id()).await?;

    Ok(Json(DiscordLinkStateResponse {
        linked: user.is_some(),
        discord_user: user,
    }))
}

#[derive(Deserialize, utoipa::IntoParams)]
pub struct LinkQuery {
    return_to: Option<String>,
}

fn is_safe_redirect(url: &str) -> bool {
    url.starts_with('/') && !url.starts_with("//") && !url.starts_with("/\\")
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct Oauth2RedirectResponse {
    authorize_url: String,
}

#[utoipa::path(
    post,
    path = "/v2/account/discord/link",
    tag = "discord",
    security(("bearer_auth" = [])),
    params(LinkQuery),
    responses(
        (status = 200, body = Oauth2RedirectResponse),
        (status = "4XX", body = ErrorBody),
        (status = "5XX", body = ErrorBody),
    ),
)]
pub async fn link(
    State(discord_client): State<Arc<DiscordClient>>,
    ExtractAccManagementToken { claims }: ExtractAccManagementToken,
    Query(query): Query<LinkQuery>,
) -> ApiResult<NoCache<Json<Oauth2RedirectResponse>>> {
    if query.return_to.as_deref().is_some_and(|url| !is_safe_redirect(url)) {
        return Err(ApiError::BadRedirectUrl);
    }

    let flow = discord_client.begin_oauth_flow(OauthFlowType::Link(claims.account_id()), query.return_to);

    Ok(NoCache(Json(Oauth2RedirectResponse {
        authorize_url: flow.redirect_url,
    })))
}

#[utoipa::path(
    post,
    path = "/v2/account/discord/sync",
    tag = "discord",
    security(("bearer_auth" = [])),
    params(LinkQuery),
    responses(
        (status = 200, body = Oauth2RedirectResponse),
        (status = "4XX", body = ErrorBody),
        (status = "5XX", body = ErrorBody),
    ),
)]
pub async fn sync(
    State(discord_client): State<Arc<DiscordClient>>,
    ExtractAccManagementToken { claims }: ExtractAccManagementToken,
    Query(query): Query<LinkQuery>,
) -> ApiResult<NoCache<Json<Oauth2RedirectResponse>>> {
    if query.return_to.as_deref().is_some_and(|url| !is_safe_redirect(url)) {
        return Err(ApiError::BadRedirectUrl);
    }

    let flow = discord_client.begin_oauth_flow(OauthFlowType::Sync(claims.account_id()), query.return_to);

    Ok(NoCache(Json(Oauth2RedirectResponse {
        authorize_url: flow.redirect_url,
    })))
}

#[utoipa::path(
    delete,
    path = "/v2/account/discord",
    tag = "discord",
    security(("bearer_auth" = [])),
    responses(
        (status = 200),
        (status = "4XX", body = ErrorBody),
        (status = "5XX", body = ErrorBody),
    ),
)]
pub async fn unlink(
    State(user_manager): State<Arc<UserManager>>,
    ExtractAccManagementToken { claims }: ExtractAccManagementToken,
) -> ApiResult<()> {
    let unlinked = user_manager.unlink_discord_user(claims.account_id()).await?;
    if unlinked.is_some() {
        Ok(())
    } else {
        Err(ApiError::Discord(DiscordError::DiscordNotLinked))
    }
}
