use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("Clickhouse error: {0}")]
    Clickhouse(#[from] clickhouse::error::Error),
    #[error(
        "One of the configuration fields was invalid. Ensure that all four are set: url, username, password, database"
    )]
    EmptyConfigField,
    #[error("{0}")]
    Other(#[from] anyhow::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
