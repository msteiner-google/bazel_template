use crate::rollup::{
    PortfolioResponse, RepoSnapshotView, WeeklyPortfolioPoint, health_tier_for,
};
use crate::{DashboardDataSource, SourceError};
use async_trait::async_trait;
use chrono::Utc;
use platform_query::{BigQueryQueryClient, QueryParam};
use serde::Deserialize;

pub struct BigQueryDashboardSource {
    client: BigQueryQueryClient,
    project_id: String,
    dataset_prefix: String,
}

impl BigQueryDashboardSource {
    pub fn new(
        project_id: String,
        dataset_prefix: String,
        endpoint_override: Option<String>,
    ) -> Result<Self, SourceError> {
        let mut client = BigQueryQueryClient::new(project_id.clone())?;
        if let Some(ep) = endpoint_override {
            client = client.with_endpoint_override(ep);
        }
        Ok(Self {
            client,
            project_id,
            dataset_prefix,
        })
    }
}

#[derive(Debug, Deserialize)]
struct BqSnapshotRow {
    snapshot_date: String,
    schema_version: String,
    captured_at: String,
    project_id: String,
    repo_slot: String,
    scope_mode: String,
    analyzer_version: String,
    total_sloc: i64,
    echs_score: f64,
    ai_friendliness_score: f64,
    sqale_tdr_pct: f64,
    remediation_minutes: i64,
    ccog_high_risk_pct: f64,
    ccog_very_high_pct: f64,
    unit_size_high_risk_pct: f64,
    mccabe_high_risk_pct: f64,
    clone_density_pct: f64,
    move_to_add_ratio: f64,
    dead_symbol_pct: f64,
    short_term_churn_14d_pct: f64,
    red_hotspot_count: i64,
    red_hotspot_sloc_pct: f64,
    propagation_cost_pct: f64,
    cyclic_component_count: i64,
    temporal_coupling_pct: f64,
    ai_authored_commit_pct: f64,
    branch_coverage_pct: Option<f64>,
    assertion_density_100loc: f64,
    mutation_score_pct: Option<f64>,
    sast_high_per_kloc: Option<f64>,
    secrets_count: i64,
    satd_per_kloc: f64,
    agent_stub_count: i64,
    hallucinated_pkg_count: i64,
    osv_vuln_count: i64,
    restricted_license_count: i64,
    agent_eval_coverage_pct: Option<f64>,
    type_suppression_per_kloc: Option<f64>,
    silent_failure_count: i64,
    p50_change_size_loc: i64,
    large_change_pct: f64,
    test_cochange_pct: f64,
    top1_author_share_90d_pct: f64,
    short_summary: Option<String>,
    findings_summary: Option<String>,
    handoff_override: bool,
    handoff_override_rationale: Option<String>,
    #[serde(default)]
    agent_claims_proven_count: Option<i64>,
    #[serde(default)]
    agent_claims_violated_count: Option<i64>,
    #[serde(default)]
    agent_tcb_violation_count: Option<i64>,
    #[serde(default)]
    agent_guard_mutation_score_pct: Option<f64>,
    #[serde(default)]
    handoff_ready: Option<bool>,
}

impl From<BqSnapshotRow> for RepoSnapshotView {
    fn from(r: BqSnapshotRow) -> Self {
        let ready = r.handoff_ready.unwrap_or_else(|| {
            r.handoff_override
                || (r.echs_score >= 6.5
                    && r.sqale_tdr_pct <= 10.0
                    && r.secrets_count == 0
                    && r.hallucinated_pkg_count == 0
                    && r.osv_vuln_count == 0
                    && r.agent_stub_count == 0
                    && r.agent_claims_violated_count.unwrap_or(0) == 0
                    && r.agent_tcb_violation_count.unwrap_or(0) == 0)
        });
        let tier = health_tier_for(r.echs_score).to_string();
        Self {
            snapshot_date: r.snapshot_date,
            schema_version: r.schema_version,
            captured_at: r.captured_at,
            project_id: r.project_id,
            repo_slot: r.repo_slot,
            scope_mode: r.scope_mode,
            analyzer_version: r.analyzer_version,
            total_sloc: r.total_sloc,
            echs_score: r.echs_score,
            ai_friendliness_score: r.ai_friendliness_score,
            sqale_tdr_pct: r.sqale_tdr_pct,
            remediation_minutes: r.remediation_minutes,
            ccog_high_risk_pct: r.ccog_high_risk_pct,
            ccog_very_high_pct: r.ccog_very_high_pct,
            unit_size_high_risk_pct: r.unit_size_high_risk_pct,
            mccabe_high_risk_pct: r.mccabe_high_risk_pct,
            clone_density_pct: r.clone_density_pct,
            move_to_add_ratio: r.move_to_add_ratio,
            dead_symbol_pct: r.dead_symbol_pct,
            short_term_churn_14d_pct: r.short_term_churn_14d_pct,
            red_hotspot_count: r.red_hotspot_count,
            red_hotspot_sloc_pct: r.red_hotspot_sloc_pct,
            propagation_cost_pct: r.propagation_cost_pct,
            cyclic_component_count: r.cyclic_component_count,
            temporal_coupling_pct: r.temporal_coupling_pct,
            ai_authored_commit_pct: r.ai_authored_commit_pct,
            branch_coverage_pct: r.branch_coverage_pct,
            assertion_density_100loc: r.assertion_density_100loc,
            mutation_score_pct: r.mutation_score_pct,
            sast_high_per_kloc: r.sast_high_per_kloc,
            secrets_count: r.secrets_count,
            satd_per_kloc: r.satd_per_kloc,
            agent_stub_count: r.agent_stub_count,
            hallucinated_pkg_count: r.hallucinated_pkg_count,
            osv_vuln_count: r.osv_vuln_count,
            restricted_license_count: r.restricted_license_count,
            agent_eval_coverage_pct: r.agent_eval_coverage_pct,
            type_suppression_per_kloc: r.type_suppression_per_kloc,
            silent_failure_count: r.silent_failure_count,
            p50_change_size_loc: r.p50_change_size_loc,
            large_change_pct: r.large_change_pct,
            test_cochange_pct: r.test_cochange_pct,
            top1_author_share_90d_pct: r.top1_author_share_90d_pct,
            short_summary: r.short_summary,
            findings_summary: r.findings_summary,
            handoff_override: r.handoff_override,
            handoff_override_rationale: r.handoff_override_rationale,
            agent_claims_proven_count: r.agent_claims_proven_count,
            agent_claims_violated_count: r.agent_claims_violated_count,
            agent_tcb_violation_count: r.agent_tcb_violation_count,
            agent_guard_mutation_score_pct: r.agent_guard_mutation_score_pct,
            handoff_ready: ready,
            health_tier: tier,
        }
    }
}

#[async_trait]
impl DashboardDataSource for BigQueryDashboardSource {
    fn kind(&self) -> &'static str {
        "bigquery"
    }

    async fn get_portfolio(&self, _bypass_cache: bool) -> Result<PortfolioResponse, SourceError> {
        let latest_sql = format!(
            "SELECT * FROM `{}.{}.v_project_latest` ORDER BY project_id, repo_slot",
            self.project_id, self.dataset_prefix
        );
        let weekly_sql = format!(
            "SELECT * FROM `{}.{}.v_weekly_portfolio_trends` ORDER BY week_start ASC",
            self.project_id, self.dataset_prefix
        );
        let rows: Vec<BqSnapshotRow> = self.client.query_as(&latest_sql, &[]).await?;
        let weekly_trends: Vec<WeeklyPortfolioPoint> =
            self.client.query_as(&weekly_sql, &[]).await?;
        let repos: Vec<RepoSnapshotView> = rows.into_iter().map(RepoSnapshotView::from).collect();

        let total_repos = repos.len();
        let handoff_ready_repos = repos.iter().filter(|r| r.handoff_ready).count();
        let avg_echs = if total_repos == 0 {
            0.0
        } else {
            repos.iter().map(|r| r.echs_score).sum::<f64>() / total_repos as f64
        };
        let avg_ai_friendliness = if total_repos == 0 {
            0.0
        } else {
            repos.iter().map(|r| r.ai_friendliness_score).sum::<f64>() / total_repos as f64
        };

        Ok(PortfolioResponse {
            generated_at: Utc::now().to_rfc3339(),
            total_repos,
            handoff_ready_repos,
            avg_echs: (avg_echs * 100.0).round() / 100.0,
            avg_ai_friendliness: (avg_ai_friendliness * 100.0).round() / 100.0,
            repos,
            weekly_trends,
        })
    }

    async fn get_daily_snapshots(
        &self,
        project_id: &str,
        repo_slot: &str,
        _bypass_cache: bool,
    ) -> Result<Vec<RepoSnapshotView>, SourceError> {
        let sql = format!(
            "SELECT * FROM `{}.{}.v_project_daily` WHERE project_id = @project_id AND repo_slot = @repo_slot ORDER BY snapshot_date ASC",
            self.project_id, self.dataset_prefix
        );
        let params = [
            QueryParam::string("project_id", project_id),
            QueryParam::string("repo_slot", repo_slot),
        ];
        let rows: Vec<BqSnapshotRow> = self.client.query_as(&sql, &params).await?;
        Ok(rows.into_iter().map(RepoSnapshotView::from).collect())
    }

    async fn get_my_repos(
        &self,
        caller_user_id: &str,
        _bypass_cache: bool,
    ) -> Result<Vec<RepoSnapshotView>, SourceError> {
        // Query parameterized strictly on caller_user_id and omit contributors from SELECT!
        let sql = format!(
            "WITH latest AS (SELECT *, ROW_NUMBER() OVER (PARTITION BY project_id, repo_slot ORDER BY captured_at DESC, ingested_at DESC) AS rn FROM `{}.{}_raw.repo_snapshots`) SELECT * EXCEPT(contributors, rn, ingested_at) FROM latest WHERE rn = 1 AND EXISTS (SELECT 1 FROM UNNEST(contributors) AS c WHERE LOWER(c.user_id) = LOWER(@user_id)) ORDER BY project_id, repo_slot",
            self.project_id, self.dataset_prefix
        );
        let params = [QueryParam::string("user_id", caller_user_id)];
        let rows: Vec<BqSnapshotRow> = self.client.query_as(&sql, &params).await?;
        Ok(rows.into_iter().map(RepoSnapshotView::from).collect())
    }
}
