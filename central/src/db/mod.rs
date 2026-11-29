use std::time::Duration;

use sea_orm::{
    ConnectOptions, DatabaseConnection, DatabaseTransaction, SqliteTransactionMode, TransactionOptions,
    TransactionTrait,
    sqlx::sqlite::{SqliteJournalMode, SqliteSynchronous},
};
use tracing::error;

use crate::{
    config::AppConfig,
    db::repository::{
        DevAccountRepository, DevApiKeyRepository, DevSessionRepository, DiscordUserRepository,
        UserRepository, UserSessionRepository,
    },
};
use migration::{Migrator, MigratorTrait};

pub mod entity;
pub mod repository;

pub struct Database {
    pub conn: DatabaseConnection,
    pub user_repository: UserRepository,
    pub discord_user_repository: DiscordUserRepository,
    pub dev_account_repository: DevAccountRepository,
    pub dev_api_key_repository: DevApiKeyRepository,
    pub dev_session_repository: DevSessionRepository,
    pub user_session_repository: UserSessionRepository,
}

pub type Result<T> = std::result::Result<T, sea_orm::DbErr>;

impl Database {
    pub async fn new(config: &AppConfig) -> anyhow::Result<Self> {
        let mut opts = ConnectOptions::new(&config.database.url);
        opts.sqlx_logging_level(log::LevelFilter::Debug);
        opts.max_connections(8);
        opts.map_sqlx_sqlite_opts(|o| {
            o.journal_mode(SqliteJournalMode::Wal)
                .synchronous(SqliteSynchronous::Normal)
                .busy_timeout(Duration::from_secs(10))
        });

        let db = sea_orm::Database::connect(opts).await?;

        // run migrations
        Migrator::up(&db, None).await?;

        Ok(Self {
            conn: db.clone(),
            user_repository: UserRepository,
            discord_user_repository: DiscordUserRepository,
            dev_account_repository: DevAccountRepository,
            dev_api_key_repository: DevApiKeyRepository,
            dev_session_repository: DevSessionRepository,
            user_session_repository: UserSessionRepository,
        })
    }

    /// Runs `f` in a write transaction, committing on `Ok` and rolling back on `Err`.
    pub async fn transaction<T, E, F>(&self, f: F) -> std::result::Result<T, E>
    where
        F: for<'c> AsyncFnOnce(&'c DatabaseTransaction) -> std::result::Result<T, E> + Send,
        E: From<sea_orm::DbErr> + Send,
        T: Send,
    {
        let tx = self
            .conn
            .begin_with_options(TransactionOptions {
                sqlite_transaction_mode: Some(SqliteTransactionMode::Immediate),
                ..Default::default()
            })
            .await?;

        match f(&tx).await {
            Ok(v) => {
                tx.commit().await?;
                Ok(v)
            }

            Err(e) => {
                if let Err(rollback_err) = tx.rollback().await {
                    error!("Failed to rollback transaction: {rollback_err}");
                }

                Err(e)
            }
        }
    }
}
