use crate::rollup::{
    PortfolioResponse, RepoSnapshotView, build_portfolio_response, daily_dedup_for_repo,
    filter_my_repos,
};
use crate::{DashboardDataSource, SourceError};
use async_trait::async_trait;
use codehealth_schema::{CodeHealthMetrics, from_strict_json};
use platform_query::HttpJsonClient;

pub struct HttpDashboardSource {
    client: HttpJsonClient,
    feed_url: String,
}

impl HttpDashboardSource {
    pub fn new(feed_url: String, bearer_token_env: Option<String>) -> Result<Self, SourceError> {
        let mut client = HttpJsonClient::new(std::time::Duration::from_secs(15))?;
        if let Some(env_name) = bearer_token_env {
            client = client.with_bearer_token_env(env_name);
        }
        Ok(Self { client, feed_url })
    }

    async fn load_all(&self) -> Result<Vec<CodeHealthMetrics>, SourceError> {
        let values: Vec<serde_json::Value> = self.client.get_json(&self.feed_url).await?;
        let mut out = Vec::with_capacity(values.len());
        for val in values {
            let bytes = serde_json::to_vec(&val)
                .map_err(|e| SourceError::Decode(e.to_string()))?;
            if let Ok(m) = from_strict_json(&bytes) {
                out.push(m);
            }
        }
        Ok(out)
    }
}

#[async_trait]
impl DashboardDataSource for HttpDashboardSource {
    fn kind(&self) -> &'static str {
        "http"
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
