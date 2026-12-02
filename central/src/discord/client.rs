use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};

use crate::{
    config::AppConfig,
    db::entity::discord_user,
    discord::{DiscordId, error::Error},
};

type Result<T> = std::result::Result<T, Error>;

pub enum OauthFlowType {
    Link(i32),
    Sync(i32),
    Login,
}

// Link attempt

struct LinkAttempt {
    return_to: Option<String>,
    flow_type: OauthFlowType,
    started_at: Instant,
}

impl LinkAttempt {
    pub fn generate_state(&self) -> (u64, String) {
        let secret = rand::random::<u64>();

        match &self.flow_type {
            OauthFlowType::Link(account_id) | OauthFlowType::Sync(account_id) => {
                (secret, format!("{}-{}", account_id, secret))
            }
            OauthFlowType::Login => (secret, format!("login-{}", secret)),
        }
    }

    /// Accepts the first half, without the dash and secret
    pub fn matches_state(&self, flow_state_str: &str) -> bool {
        match &self.flow_type {
            OauthFlowType::Link(account_id) | OauthFlowType::Sync(account_id) => {
                flow_state_str.parse::<i32>().is_ok_and(|id| id == *account_id)
            }
            OauthFlowType::Login => flow_state_str == "login",
        }
    }
}

pub struct DiscordClient {
    client: reqwest::Client,
    client_id: String,
    client_secret: String,
    redirect_uri: String,

    link_attempts: DashMap<u64, LinkAttempt>,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct DiscordUserData {
    /// Deprecated, use `id_str` or make sure you can handle `id` being both a u64 and a string with a u64
    pub id: u64,
    pub id_str: DiscordId,
    /// Not set for some users that were migrated from the old system
    pub username: Option<String>,
    /// Not set for some users that were migrated from the old system
    pub avatar_url: Option<String>,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct DiscordUserDataFull {
    /// Deprecated, use `id_str` or make sure you can handle `id` being both a u64 and a string with a u64
    pub id: u64,
    pub id_str: DiscordId,
    /// Not set for some users that were migrated from the old system
    pub username: Option<String>,
    /// Not set for some users that were migrated from the old system
    pub avatar_url: Option<String>,
    pub last_sync_time: chrono::NaiveDateTime,
}

pub struct DiscordView {
    pub id: u64,
    pub username: String,
    pub avatar_url: String,
    pub last_sync: String,
}

impl From<discord_user::Model> for DiscordUserDataFull {
    fn from(model: discord_user::Model) -> Self {
        Self {
            id: model.discord_id as u64,
            id_str: DiscordId(model.discord_id as u64),
            username: model.username,
            avatar_url: model.avatar_url,
            last_sync_time: model.last_sync_time,
        }
    }
}

impl From<discord_user::Model> for DiscordUserData {
    fn from(model: discord_user::Model) -> Self {
        Self {
            id: model.discord_id as u64,
            id_str: DiscordId(model.discord_id as u64),
            username: model.username,
            avatar_url: model.avatar_url,
        }
    }
}

impl From<DiscordUserDataFull> for DiscordUserData {
    fn from(full: DiscordUserDataFull) -> Self {
        Self {
            id: full.id,
            id_str: full.id_str,
            username: full.username,
            avatar_url: full.avatar_url,
        }
    }
}

impl From<DiscordUserDataFull> for DiscordView {
    fn from(data: DiscordUserDataFull) -> Self {
        Self {
            id: data.id,
            username: data.username.unwrap_or_else(|| "<unknown>".to_string()),
            avatar_url: data
                .avatar_url
                .unwrap_or_else(|| "https://cdn.discordapp.com/embed/avatars/0.png".to_string()),
            last_sync: data.last_sync_time.format("%Y-%m-%d %H:%M").to_string(),
        }
    }
}

pub struct OauthFlowStarted {
    pub redirect_url: String,
    pub state: String,
}

pub struct SuccessfulOauthFlow {
    pub access_token: String,
    pub return_to: Option<String>,
    pub flow_type: OauthFlowType,
}

#[derive(Deserialize)]
struct ApiUserObject {
    #[serde(deserialize_with = "deserialize_u64_str")]
    id: u64,
    username: String,
    avatar: Option<String>,
}

impl DiscordClient {
    pub fn new(config: &AppConfig) -> Self {
        let client = reqwest::ClientBuilder::new()
            .timeout(Duration::from_secs(3))
            .build()
            .expect("failed to build http client");

        Self {
            client,
            client_id: config.discord.client_id.clone(),
            client_secret: config.discord.client_secret.clone(),
            redirect_uri: config.discord.redirect_uri.clone(),
            link_attempts: DashMap::new(),
        }
    }

    pub fn run_cleanup(&self) {
        self.link_attempts.retain(|_, v| v.started_at.elapsed() < Duration::from_mins(5));
    }

    pub fn begin_oauth_flow(&self, flow_type: OauthFlowType, return_to: Option<String>) -> OauthFlowStarted {
        let attempt = LinkAttempt {
            return_to,
            flow_type,
            started_at: Instant::now(),
        };
        let (secret, state) = attempt.generate_state();

        self.link_attempts.insert(secret, attempt);

        let redirect_url = format!(
            "https://discord.com/api/oauth2/authorize?client_id={}&redirect_uri={}&response_type=code&scope=identify&state={}",
            self.client_id, self.redirect_uri, state
        );

        OauthFlowStarted {
            redirect_url,
            state,
        }
    }

    pub async fn try_finish_oauth_flow(&self, code: &str, state: &str) -> Result<SuccessfulOauthFlow> {
        let (flow_state_str, secret_str) = state.split_once('-').ok_or(Error::MalformedCallback)?;
        let secret = secret_str.parse::<u64>()?;

        let (_, attempt) = self.link_attempts.remove(&secret).ok_or(Error::MismatchedState)?;
        if !attempt.matches_state(flow_state_str) {
            return Err(Error::MismatchedState);
        }

        let token = self.get_oauth2_token(code).await?;
        Ok(SuccessfulOauthFlow {
            access_token: token,
            return_to: attempt.return_to,
            flow_type: attempt.flow_type,
        })
    }

    pub async fn get_oauth2_token(&self, code: &str) -> Result<String> {
        #[derive(Deserialize)]
        struct Response {
            access_token: String,
        }

        let payload = [
            ("client_id", self.client_id.as_str()),
            ("client_secret", self.client_secret.as_str()),
            ("grant_type", "authorization_code"),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("code", code),
        ];

        let r = self.post_form::<Response, _>("oauth2/token", &payload, None).await?;
        Ok(r.access_token)
    }

    pub async fn get_self_user(&self, access_token: &str) -> Result<DiscordUserData> {
        let user = self.get::<ApiUserObject>("users/@me", format!("Bearer {access_token}")).await?;

        Ok(DiscordUserData {
            id: user.id as u64,
            id_str: DiscordId(user.id as u64),
            username: Some(user.username),
            avatar_url: Some(self.avatar_url(user.id, user.avatar.as_deref())),
        })
    }

    fn avatar_url(&self, id: u64, hash: Option<&str>) -> String {
        if let Some(hash) = hash {
            format!("https://cdn.discordapp.com/avatars/{id}/{hash}.webp?size=1024")
        } else {
            // default avatars with discord logo
            let index = (id >> 22) % 6;
            format!("https://cdn.discordapp.com/embed/avatars/{index}.png")
        }
    }

    fn url(&self, suffix: impl AsRef<str>) -> String {
        format!("https://discord.com/api/v10/{}", suffix.as_ref())
    }

    async fn get<T: DeserializeOwned>(
        &self,
        suffix: impl AsRef<str>,
        auth: impl Into<Option<String>>,
    ) -> Result<T> {
        let url = self.url(suffix);
        let auth = auth.into();

        let mut req = self.client.get(url);
        if let Some(auth) = auth {
            req = req.header("Authorization", auth);
        }

        let response = req.send().await?.error_for_status()?;
        Ok(response.json().await?)
    }

    async fn post_form<T: DeserializeOwned, S: Serialize>(
        &self,
        suffix: impl AsRef<str>,
        body: &S,
        auth: impl Into<Option<String>>,
    ) -> Result<T> {
        let url = self.url(suffix);
        let auth = auth.into();

        let mut req = self.client.post(url).form(body);
        if let Some(auth) = auth {
            req = req.header("Authorization", auth);
        }

        let response = req.send().await?.error_for_status()?;
        Ok(response.json().await?)
    }
}

fn deserialize_u64_str<'de, D: Deserializer<'de>>(deserializer: D) -> std::result::Result<u64, D::Error> {
    let s = String::deserialize(deserializer)?;
    s.parse::<u64>().map_err(serde::de::Error::custom)
}
