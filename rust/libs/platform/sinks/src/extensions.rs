use std::sync::Arc;

use crate::{DbDriver, PayloadEncoding, RecordSink, SinkError};

/// Validates database sink configuration fields.
pub fn validate_db_config(dsn_env: &str, table: &str) -> Result<(), SinkError> {
    if dsn_env.trim().is_empty() {
        return Err(SinkError::Config("db sink dsn_env cannot be empty".into()));
    }
    let trimmed_table = table.trim();
    if trimmed_table.is_empty() {
        return Err(SinkError::Config("db sink table cannot be empty".into()));
    }
    let valid_ident = trimmed_table
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        && trimmed_table
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    if !valid_ident {
        return Err(SinkError::Config(format!(
            "db sink table `{trimmed_table}` contains invalid identifier characters"
        )));
    }
    Ok(())
}

/// Validates Kafka sink configuration fields.
pub fn validate_kafka_config(
    brokers: &[String],
    topic: &str,
    sasl_username_env: Option<&str>,
    sasl_password_env: Option<&str>,
) -> Result<(), SinkError> {
    if brokers.is_empty() || brokers.iter().any(|b| b.trim().is_empty()) {
        return Err(SinkError::Config(
            "kafka sink requires at least one non-empty broker address".into(),
        ));
    }
    if topic.trim().is_empty() {
        return Err(SinkError::Config("kafka sink topic cannot be empty".into()));
    }
    if sasl_username_env.is_some() != sasl_password_env.is_some() {
        return Err(SinkError::Config(
            "kafka sink sasl_username_env and sasl_password_env must be set together".into(),
        ));
    }
    if let Some(u) = sasl_username_env {
        if u.trim().is_empty() {
            return Err(SinkError::Config(
                "kafka sink sasl_username_env cannot be empty".into(),
            ));
        }
    }
    if let Some(p) = sasl_password_env {
        if p.trim().is_empty() {
            return Err(SinkError::Config(
                "kafka sink sasl_password_env cannot be empty".into(),
            ));
        }
    }
    Ok(())
}

/// Builds a feature-gated database sink (`sink-postgres` or `sink-sqlite`).
pub fn build_db_sink(
    driver: DbDriver,
    dsn_env: &str,
    table: &str,
) -> Result<Arc<dyn RecordSink>, SinkError> {
    match driver {
        DbDriver::Postgres => build_postgres_sink(dsn_env, table),
        DbDriver::Sqlite => build_sqlite_sink(dsn_env, table),
    }
}

#[cfg(not(feature = "sink-postgres"))]
fn build_postgres_sink(_dsn_env: &str, _table: &str) -> Result<Arc<dyn RecordSink>, SinkError> {
    Err(SinkError::UnsupportedSinkFeature("sink-postgres"))
}

#[cfg(feature = "sink-postgres")]
fn build_postgres_sink(dsn_env: &str, table: &str) -> Result<Arc<dyn RecordSink>, SinkError> {
    validate_db_config(dsn_env, table)?;
    let _dsn = std::env::var(dsn_env).map_err(|_| {
        SinkError::Config(format!(
            "postgres sink DSN env var `{dsn_env}` is not set"
        ))
    })?;
    Err(SinkError::Config(
        "feature `sink-postgres` is enabled, but no Postgres driver crate is wired yet".into(),
    ))
}

#[cfg(not(feature = "sink-sqlite"))]
fn build_sqlite_sink(_dsn_env: &str, _table: &str) -> Result<Arc<dyn RecordSink>, SinkError> {
    Err(SinkError::UnsupportedSinkFeature("sink-sqlite"))
}

#[cfg(feature = "sink-sqlite")]
fn build_sqlite_sink(dsn_env: &str, table: &str) -> Result<Arc<dyn RecordSink>, SinkError> {
    validate_db_config(dsn_env, table)?;
    let _dsn = std::env::var(dsn_env).map_err(|_| {
        SinkError::Config(format!("sqlite sink DSN env var `{dsn_env}` is not set"))
    })?;
    Err(SinkError::Config(
        "feature `sink-sqlite` is enabled, but no SQLite driver crate is wired yet".into(),
    ))
}

/// Builds a feature-gated Kafka sink (`sink-kafka`).
#[cfg(not(feature = "sink-kafka"))]
pub fn build_kafka_sink(
    _brokers: &[String],
    _topic: &str,
    _encoding: PayloadEncoding,
    _sasl_username_env: Option<&str>,
    _sasl_password_env: Option<&str>,
) -> Result<Arc<dyn RecordSink>, SinkError> {
    Err(SinkError::UnsupportedSinkFeature("sink-kafka"))
}

#[cfg(feature = "sink-kafka")]
pub fn build_kafka_sink(
    brokers: &[String],
    topic: &str,
    _encoding: PayloadEncoding,
    sasl_username_env: Option<&str>,
    sasl_password_env: Option<&str>,
) -> Result<Arc<dyn RecordSink>, SinkError> {
    validate_kafka_config(brokers, topic, sasl_username_env, sasl_password_env)?;
    Err(SinkError::Config(
        "feature `sink-kafka` is enabled, but no Kafka driver crate is wired yet".into(),
    ))
}
