mod client;
mod config;
mod error;
mod migrations;

use client::Client;
pub use config::Config;
pub use error::{Error, Result};

use crate::config::AppConfig;
use tracing::error;

pub struct Analytics {
    client: Option<Client>,
}

impl Analytics {
    pub async fn new(config: &AppConfig) -> Self {
        if config.analytics.url.is_empty() {
            return Self { client: None };
        }

        let client = match Client::new(&config.analytics) {
            Ok(c) => c,
            Err(e) => {
                error!("Failed to create analytics client: {e}");
                std::process::exit(1);
            }
        };

        if let Err(e) = client.test_connection().await {
            error!("Failed to connect to analytics database: {e}");
            std::process::exit(1);
        };

        if let Err(e) = client.run_migrations().await {
            error!("Failed to run analytics migrations: {e}");
            std::process::exit(1);
        };

        Self {
            client: Some(client),
        }
    }
}
