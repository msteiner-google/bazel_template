pub mod bigquery_adapter;
pub mod cached_adapter;
pub mod http_adapter;
pub mod jsonl_adapter;
pub mod rollup;

use async_trait::async_trait;
use bigquery_adapter::BigQueryDashboardSource;
use cached_adapter::CachedDashboardSource;
use http_adapter::HttpDashboardSource;
use jsonl_adapter::JsonlDashboardSource;
use platform_query::{QueryError, SqlDriver};
use rollup::{PortfolioResponse, RepoSnapshotView};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SourceError {
    #[error("query error: {0}")]
    Query(#[from] QueryError),
    #[error("decode error: {0}")]
    Decode(String),
    #[error("configuration error: {0}")]
    Config(String),
}

#[async_trait]
pub trait DashboardDataSource: Send + Sync {
    fn kind(&self) -> &'static str;
    async fn get_portfolio(&self, bypass_cache: bool) -> Result<PortfolioResponse, SourceError>;
    async fn get_daily_snapshots(
        &self,
        project_id: &str,
        repo_slot: &str,
        bypass_cache: bool,
    ) -> Result<Vec<RepoSnapshotView>, SourceError>;
    async fn get_my_repos(
        &self,
        caller_user_id: &str,
        bypass_cache: bool,
    ) -> Result<Vec<RepoSnapshotView>, SourceError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CodeHealthSourceConfig {
    Bigquery {
        project_id: String,
        #[serde(default = "default_dataset_prefix")]
        dataset_prefix: String,
        #[serde(default)]
        endpoint_override: Option<String>,
    },
    Jsonl {
        path: String,
    },
    Http {
        url: String,
        #[serde(default)]
        bearer_token_env: Option<String>,
    },
    Db {
        driver: SqlDriver,
        dsn_env: String,
    },
}

fn default_dataset_prefix() -> String {
    "codehealth".to_string()
}

fn unsupported_sql_driver(driver: &SqlDriver) -> SourceError {
    let feat = match driver {
        SqlDriver::Postgres => "source-postgres",
        SqlDriver::Sqlite => "source-sqlite",
    };
    SourceError::Query(QueryError::UnsupportedSourceFeature(feat))
}

fn wrap_with_cache(
    raw: Arc<dyn DashboardDataSource>,
    cache_ttl_seconds: u64,
) -> Arc<dyn DashboardDataSource> {
    if cache_ttl_seconds > 0 {
        Arc::new(CachedDashboardSource::new(raw, cache_ttl_seconds))
    } else {
        raw
    }
}

pub fn build_dashboard_source(
    config: &CodeHealthSourceConfig,
    cache_ttl_seconds: u64,
) -> Result<Arc<dyn DashboardDataSource>, SourceError> {
    let raw: Arc<dyn DashboardDataSource> = match config {
        CodeHealthSourceConfig::Bigquery {
            project_id,
            dataset_prefix,
            endpoint_override,
        } => Arc::new(BigQueryDashboardSource::new(
            project_id.clone(),
            dataset_prefix.clone(),
            endpoint_override.clone(),
        )?),
        CodeHealthSourceConfig::Jsonl { path } => {
            Arc::new(JsonlDashboardSource::new(PathBuf::from(path)))
        }
        CodeHealthSourceConfig::Http {
            url,
            bearer_token_env,
        } => Arc::new(HttpDashboardSource::new(
            url.clone(),
            bearer_token_env.clone(),
        )?),
        CodeHealthSourceConfig::Db { driver, dsn_env: _ } => {
            return Err(unsupported_sql_driver(driver));
        }
    };
    Ok(wrap_with_cache(raw, cache_ttl_seconds))
}

#[cfg(test)]
mod tests {
    use super::*;
    use codehealth_schema::{OrgContributor, sample_valid_metrics, to_wire_json};

    #[tokio::test]
    async fn jsonl_source_dedups_daily_strips_contributors_and_isolates_my_repos() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("snapshots.jsonl");

        let mut m1 = sample_valid_metrics();
        m1.captured_at = "2026-12-10T09:00:00Z".into();
        m1.echs_score = 6.0;
        m1.contributors = vec![OrgContributor {
            user_id: "alice".into(),
            active_weeks: vec!["2026-12-07".into()],
        }];

        // Same day later snapshot replaces m1 in daily & latest
        let mut m2 = sample_valid_metrics();
        m2.captured_at = "2026-12-10T18:00:00Z".into();
        m2.echs_score = 8.4;
        m2.contributors = vec![OrgContributor {
            user_id: "alice".into(),
            active_weeks: vec!["2026-12-07".into()],
        }];

        let mut m3 = sample_valid_metrics();
        m3.project_id = "other_proj".into();
        m3.repo_slot = "svc".into();
        m3.captured_at = "2026-12-13T10:00:00Z".into();
        m3.echs_score = 4.9;
        m3.contributors = vec![OrgContributor {
            user_id: "bob".into(),
            active_weeks: vec!["2026-12-07".into()],
        }];

        let lines = [m1, m2, m3]
            .iter()
            .map(|m| serde_json::to_string(&to_wire_json(m)).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&file, format!("{lines}\n")).unwrap();

        let src = build_dashboard_source(
            &CodeHealthSourceConfig::Jsonl {
                path: file.to_string_lossy().into_owned(),
            },
            30,
        )
        .unwrap();

        let portfolio = src.get_portfolio(false).await.unwrap();
        assert_eq!(portfolio.total_repos, 2);
        // Verify contributors is absent at JSON serialization level (Invariant 4)
        let portfolio_json = serde_json::to_string(&portfolio).unwrap();
        assert!(!portfolio_json.contains("contributors"));

        let daily = src
            .get_daily_snapshots("acme_platform", "core_api", false)
            .await
            .unwrap();
        assert_eq!(daily.len(), 1);
        assert!((daily[0].echs_score - 8.4).abs() < 1e-6);

        let alice_repos = src.get_my_repos("alice", false).await.unwrap();
        assert_eq!(alice_repos.len(), 1);
        assert_eq!(alice_repos[0].project_id, "acme_platform");

        let bob_repos = src.get_my_repos("bob", false).await.unwrap();
        assert_eq!(bob_repos.len(), 1);
        assert_eq!(bob_repos[0].project_id, "other_proj");

        let nobody_repos = src.get_my_repos("charlie", false).await.unwrap();
        assert!(nobody_repos.is_empty());
    }
}
