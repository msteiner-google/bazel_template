use crate::rollup::{PortfolioResponse, RepoSnapshotView};
use crate::{DashboardDataSource, SourceError};
use async_trait::async_trait;
use platform_query::TtlCache;
use std::sync::Arc;

pub struct CachedDashboardSource {
    inner: Arc<dyn DashboardDataSource>,
    portfolio_cache: TtlCache<String, PortfolioResponse>,
    daily_cache: TtlCache<(String, String), Vec<RepoSnapshotView>>,
    my_repos_cache: TtlCache<String, Vec<RepoSnapshotView>>,
}

impl CachedDashboardSource {
    pub fn new(inner: Arc<dyn DashboardDataSource>, ttl_seconds: u64) -> Self {
        Self {
            inner,
            portfolio_cache: TtlCache::new(ttl_seconds, 4),
            daily_cache: TtlCache::new(ttl_seconds, 256),
            my_repos_cache: TtlCache::new(ttl_seconds, 256),
        }
    }
}

#[async_trait]
impl DashboardDataSource for CachedDashboardSource {
    fn kind(&self) -> &'static str {
        self.inner.kind()
    }

    async fn get_portfolio(&self, bypass_cache: bool) -> Result<PortfolioResponse, SourceError> {
        let inner = self.inner.clone();
        self.portfolio_cache
            .get_or_load("portfolio".to_string(), bypass_cache, || async move {
                inner.get_portfolio(bypass_cache).await
            })
            .await
    }

    async fn get_daily_snapshots(
        &self,
        project_id: &str,
        repo_slot: &str,
        bypass_cache: bool,
    ) -> Result<Vec<RepoSnapshotView>, SourceError> {
        let inner = self.inner.clone();
        let pid = project_id.to_string();
        let slot = repo_slot.to_string();
        self.daily_cache
            .get_or_load((pid.clone(), slot.clone()), bypass_cache, || async move {
                inner.get_daily_snapshots(&pid, &slot, bypass_cache).await
            })
            .await
    }

    async fn get_my_repos(
        &self,
        caller_user_id: &str,
        bypass_cache: bool,
    ) -> Result<Vec<RepoSnapshotView>, SourceError> {
        let inner = self.inner.clone();
        let uid = caller_user_id.to_ascii_lowercase();
        self.my_repos_cache
            .get_or_load(uid.clone(), bypass_cache, || async move {
                inner.get_my_repos(&uid, bypass_cache).await
            })
            .await
    }
}
