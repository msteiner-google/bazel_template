use crate::rollup::{
    PortfolioResponse, RepoSnapshotView, build_portfolio_response, daily_dedup_for_repo,
    filter_my_repos,
};
use crate::{DashboardDataSource, SourceError};
use async_trait::async_trait;
use codehealth_schema::{CodeHealthMetrics, from_strict_json};
use platform_query::JsonlReader;
use std::path::PathBuf;

pub struct JsonlDashboardSource {
    path: PathBuf,
}

impl JsonlDashboardSource {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    async fn load_all(&self) -> Result<Vec<CodeHealthMetrics>, SourceError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let reader = JsonlReader::new(self.path.clone());
        let raw_values: Vec<serde_json::Value> = reader.read_lenient()?;
        let mut metrics = Vec::with_capacity(raw_values.len());
        for val in raw_values {
            let bytes = serde_json::to_vec(&val)
                .map_err(|e| SourceError::Decode(e.to_string()))?;
            match from_strict_json(&bytes) {
                Ok(m) => metrics.push(m),
                Err(e) => {
                    tracing::warn!(error = %e, "skipping invalid snapshot row in JSONL source");
                }
            }
        }
        Ok(metrics)
    }
}

#[async_trait]
impl DashboardDataSource for JsonlDashboardSource {
    fn kind(&self) -> &'static str {
        "jsonl"
    }

    async fn get_portfolio(&self, _bypass_cache: bool) -> Result<PortfolioResponse, SourceError> {
        let all = self.load_all().await?;
        Ok(build_portfolio_response(&all))
    }

    async fn get_daily_snapshots(
        &self,
        project_id: &str,
        repo_slot: &str,
        _bypass_cache: bool,
    ) -> Result<Vec<RepoSnapshotView>, SourceError> {
        let all = self.load_all().await?;
        Ok(daily_dedup_for_repo(&all, project_id, repo_slot))
    }

    async fn get_my_repos(
        &self,
        caller_user_id: &str,
        _bypass_cache: bool,
    ) -> Result<Vec<RepoSnapshotView>, SourceError> {
        let all = self.load_all().await?;
        Ok(filter_my_repos(&all, caller_user_id))
    }
}
