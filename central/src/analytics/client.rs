use clickhouse::{Row, RowOwned, RowRead, insert::Insert, query::Query};

use crate::analytics::{Config, Error, Result, migrations};

pub struct Client {
    inner: clickhouse::Client,
}

impl Client {
    pub fn new(config: &Config) -> Result<Self> {
        if config.username.is_empty() || config.password.is_empty() || config.database.is_empty() {
            return Err(Error::EmptyConfigField);
        }

        let inner = clickhouse::Client::default()
            .with_url(&config.url)
            .with_user(&config.username)
            .with_password(&config.password)
            .with_database(&config.database)
            .with_compression(clickhouse::Compression::zstd());

        Ok(Self { inner })
    }

    pub async fn insert<T: Row>(&self, table: &str) -> Result<Insert<T>> {
        Ok(self.inner.insert(table).await?)
    }

    pub fn query(&self, query: &str) -> Query {
        self.inner.query(query)
    }

    pub async fn select<T: RowOwned + RowRead>(&self, query: &str) -> Result<Vec<T>> {
        Ok(self.inner.query(query).fetch_all().await?)
    }

    pub async fn test_connection(&self) -> Result<()> {
        Ok(self.inner.query("SELECT 1").execute().await?)
    }

    pub async fn run_migrations(&self) -> Result<()> {
        migrations::run(self).await
    }
}
