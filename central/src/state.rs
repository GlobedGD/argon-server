use std::{net::IpAddr, sync::Arc, time::Duration};

use axum::extract::FromRef;
use tokio::time::interval;

use crate::{
    challenge::ChallengeController, config::AppConfig, db::Database, developer::DeveloperManager,
    discord::client::DiscordClient, node_manager::NodeManager, token::TokenIssuer, user::UserManager,
    util::CsrfCookieManager,
};

#[derive(Clone, FromRef)]
pub struct AppState {
    pub challenge_controller: Arc<ChallengeController>,
    pub node_manager: Arc<NodeManager>,
    pub database: Arc<Database>,
    pub user_manager: Arc<UserManager>,
    pub developer_manager: Arc<DeveloperManager>,
    pub trusted_proxies: Arc<[IpAddr]>,
    pub csrf: Arc<CsrfCookieManager>,
    #[cfg(feature = "analytics")]
    pub analytics: Arc<crate::analytics::Analytics>,
}

impl FromRef<AppState> for Arc<DiscordClient> {
    fn from_ref(input: &AppState) -> Self {
        input
            .user_manager
            .discord_client()
            .expect("endpoint tried using DiscordClient state when discord integration is disabled")
            .clone()
    }
}

impl AppState {
    pub async fn new(config: &AppConfig) -> Self {
        let node_manager = Arc::new(NodeManager::new(config));
        let database = Arc::new(Database::new(config).await.expect("failed to create database connection"));

        let token_issuer = TokenIssuer::new(config);
        let discord_client = if config.discord.enabled {
            Some(Arc::new(DiscordClient::new(config)))
        } else {
            None
        };
        let user_manager = Arc::new(UserManager::new(database.clone(), discord_client.clone(), token_issuer));
        let developer_manager = Arc::new(DeveloperManager::new(database.clone(), config).await);
        let trusted_proxies = Arc::from(config.http.trusted_proxies.clone());
        let csrf = Arc::new(CsrfCookieManager::new(Duration::from_hours(1)));

        Self {
            challenge_controller: Arc::new(ChallengeController::new(config, node_manager.clone())),
            node_manager,
            database,
            user_manager,
            developer_manager,
            trusted_proxies,
            csrf,
            #[cfg(feature = "analytics")]
            analytics: Arc::new(crate::analytics::Analytics::new(config).await),
        }
    }

    pub fn token_issuer(&self) -> &TokenIssuer {
        self.user_manager.token_issuer()
    }

    pub async fn run_maintenance_tasks(self) {
        let mut um_cleanup = interval(Duration::from_mins(5));
        let mut cc_cleanup = interval(Duration::from_mins(1));
        let mut dm_cleanup = interval(Duration::from_mins(15));

        loop {
            tokio::select! {
                _ = cc_cleanup.tick() => {
                    self.challenge_controller.run_cleanup();
                }

                _ = um_cleanup.tick() => {
                    self.user_manager.run_cleanup().await;
                }

                _ = dm_cleanup.tick() => {
                    self.developer_manager.run_cleanup().await;
                }
            }
        }
    }
}
