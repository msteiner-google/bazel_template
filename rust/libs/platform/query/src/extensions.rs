//! Feature-gated SQL source extensions (`source-postgres`, `source-sqlite`).

use serde::{Deserialize, Serialize};

use crate::{QueryError, QueryParam};

/// Supported optional SQL drivers behind Cargo feature flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SqlDriver {
    Postgres,
    Sqlite,
}

impl SqlDriver {
    /// Cargo feature flag required to enable this driver.
    pub const fn feature_name(self) -> &'static str {
        match self {
            Self::Postgres => "source-postgres",
            Self::Sqlite => "source-sqlite",
        }
    }
}

/// Configuration for connecting a [`SqlQueryClient`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlSourceConfig {
    pub driver: SqlDriver,
    pub dsn_env: String,
}

/// Feature-gated SQL query client stub for Postgres and SQLite sources.
#[derive(Debug, Clone)]
pub struct SqlQueryClient {
    config: SqlSourceConfig,
}

impl SqlQueryClient {
    /// Connects to the configured SQL source.
    ///
    /// Returns [`QueryError::UnsupportedSourceFeature`] when the corresponding Cargo feature
    /// (`source-postgres` or `source-sqlite`) is not enabled at compile time.
    pub async fn connect(config: SqlSourceConfig) -> Result<Self, QueryError> {
        match config.driver {
            SqlDriver::Postgres => {
                #[cfg(not(feature = "source-postgres"))]
                {
                    Err(QueryError::UnsupportedSourceFeature("source-postgres"))
                }
                #[cfg(feature = "source-postgres")]
                {
                    Self::validate_dsn_env(&config.dsn_env)?;
                    Ok(Self { config })
                }
            }
            SqlDriver::Sqlite => {
                #[cfg(not(feature = "source-sqlite"))]
                {
                    Err(QueryError::UnsupportedSourceFeature("source-sqlite"))
                }
                #[cfg(feature = "source-sqlite")]
                {
                    Self::validate_dsn_env(&config.dsn_env)?;
                    Ok(Self { config })
                }
            }
        }
    }

    #[cfg(any(feature = "source-postgres", feature = "source-sqlite"))]
    fn validate_dsn_env(dsn_env: &str) -> Result<String, QueryError> {
        let value = std::env::var(dsn_env).map_err(|_| {
            QueryError::Config(format!("environment variable `{dsn_env}` is not set"))
        })?;
        if value.trim().is_empty() {
            return Err(QueryError::Config(format!(
                "environment variable `{dsn_env}` is empty"
            )));
        }
        Ok(value)
    }

    pub fn config(&self) -> &SqlSourceConfig {
        &self.config
    }

    pub async fn query_values(
        &self,
        _sql: &str,
        _params: &[QueryParam],
    ) -> Result<Vec<serde_json::Value>, QueryError> {
        Err(QueryError::UnsupportedSourceFeature(
            self.config.driver.feature_name(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_postgres_feature_returns_unsupported_error() {
        let cfg = SqlSourceConfig {
            driver: SqlDriver::Postgres,
            dsn_env: "TEST_POSTGRES_DSN".to_string(),
        };
        let err = SqlQueryClient::connect(cfg)
            .await
            .expect_err("postgres feature should be disabled by default");
        assert!(matches!(
            err,
            QueryError::UnsupportedSourceFeature("source-postgres")
        ));
    }

    #[tokio::test]
    async fn disabled_sqlite_feature_returns_unsupported_error() {
        let cfg = SqlSourceConfig {
            driver: SqlDriver::Sqlite,
            dsn_env: "TEST_SQLITE_DSN".to_string(),
        };
        let err = SqlQueryClient::connect(cfg)
            .await
            .expect_err("sqlite feature should be disabled by default");
        assert!(matches!(
            err,
            QueryError::UnsupportedSourceFeature("source-sqlite")
        ));
    }
}
