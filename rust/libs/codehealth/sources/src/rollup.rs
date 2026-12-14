use chrono::{DateTime, Datelike, Duration, NaiveDate, Utc};
use codehealth_schema::{CodeHealthMetrics, evaluate_handoff_gate};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Contributor-free view of a `CodeHealthMetrics` snapshot.
/// Deliberately omits `contributors` at the Rust type level to enforce Invariant 4.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RepoSnapshotView {
    pub snapshot_date: String,
    pub schema_version: String,
    pub captured_at: String,
    pub project_id: String,
    pub repo_slot: String,
    pub scope_mode: String,
    pub analyzer_version: String,

    pub total_sloc: i64,
    pub echs_score: f64,
    pub ai_friendliness_score: f64,
    pub sqale_tdr_pct: f64,
    pub remediation_minutes: i64,

    pub ccog_high_risk_pct: f64,
    pub ccog_very_high_pct: f64,
    pub unit_size_high_risk_pct: f64,
    pub mccabe_high_risk_pct: f64,
    pub clone_density_pct: f64,
    pub move_to_add_ratio: f64,
    pub dead_symbol_pct: f64,
    pub short_term_churn_14d_pct: f64,
    pub red_hotspot_count: i64,
    pub red_hotspot_sloc_pct: f64,
    pub propagation_cost_pct: f64,
    pub cyclic_component_count: i64,
    pub temporal_coupling_pct: f64,
    pub ai_authored_commit_pct: f64,
    pub branch_coverage_pct: Option<f64>,
    pub assertion_density_100loc: f64,
    pub mutation_score_pct: Option<f64>,
    pub sast_high_per_kloc: Option<f64>,
    pub secrets_count: i64,
    pub satd_per_kloc: f64,
    pub agent_stub_count: i64,
    pub hallucinated_pkg_count: i64,
    pub osv_vuln_count: i64,
    pub restricted_license_count: i64,
    pub agent_eval_coverage_pct: Option<f64>,
    pub type_suppression_per_kloc: Option<f64>,
    pub silent_failure_count: i64,
    pub p50_change_size_loc: i64,
    pub large_change_pct: f64,
    pub test_cochange_pct: f64,
    pub top1_author_share_90d_pct: f64,

    pub short_summary: Option<String>,
    pub findings_summary: Option<String>,
    pub handoff_override: bool,
    pub handoff_override_rationale: Option<String>,

    pub agent_claims_proven_count: Option<i64>,
    pub agent_claims_violated_count: Option<i64>,
    pub agent_tcb_violation_count: Option<i64>,
    pub agent_guard_mutation_score_pct: Option<f64>,

    pub handoff_ready: bool,
    pub health_tier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WeeklyPortfolioPoint {
    pub week_start: String,
    pub total_repos: usize,
    pub healthy_repos: usize,
    pub watch_repos: usize,
    pub at_risk_repos: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PortfolioResponse {
    pub generated_at: String,
    pub total_repos: usize,
    pub handoff_ready_repos: usize,
    pub avg_echs: f64,
    pub avg_ai_friendliness: f64,
    pub repos: Vec<RepoSnapshotView>,
    pub weekly_trends: Vec<WeeklyPortfolioPoint>,
}

pub fn health_tier_for(echs_score: f64) -> &'static str {
    if echs_score >= 7.5 {
        "healthy"
    } else if echs_score >= 5.5 {
        "watch"
    } else {
        "at_risk"
    }
}

pub fn snapshot_date_from_captured(captured_at: &str) -> String {
    DateTime::parse_from_rfc3339(captured_at)
        .map(|dt| dt.with_timezone(&Utc).format("%Y-%m-%d").to_string())
        .unwrap_or_else(|_| captured_at.chars().take(10).collect())
}

pub fn iso_monday_for(date_str: &str) -> String {
    if let Ok(d) = NaiveDate::parse_from_str(date_str, "%Y-%m-%d") {
        let offset = d.weekday().num_days_from_monday() as i64;
        return (d - Duration::days(offset)).format("%Y-%m-%d").to_string();
    }
    date_str.to_string()
}

impl From<&CodeHealthMetrics> for RepoSnapshotView {
    fn from(m: &CodeHealthMetrics) -> Self {
        let gate = evaluate_handoff_gate(m);
        Self {
            snapshot_date: snapshot_date_from_captured(&m.captured_at),
            schema_version: m.schema_version.clone(),
            captured_at: m.captured_at.clone(),
            project_id: m.project_id.clone(),
            repo_slot: m.repo_slot.clone(),
            scope_mode: m.scope_mode.clone(),
            analyzer_version: m.analyzer_version.clone(),
            total_sloc: m.total_sloc,
            echs_score: m.echs_score,
            ai_friendliness_score: m.ai_friendliness_score,
            sqale_tdr_pct: m.sqale_tdr_pct,
            remediation_minutes: m.remediation_minutes,
            ccog_high_risk_pct: m.ccog_high_risk_pct,
            ccog_very_high_pct: m.ccog_very_high_pct,
            unit_size_high_risk_pct: m.unit_size_high_risk_pct,
            mccabe_high_risk_pct: m.mccabe_high_risk_pct,
            clone_density_pct: m.clone_density_pct,
            move_to_add_ratio: m.move_to_add_ratio,
            dead_symbol_pct: m.dead_symbol_pct,
            short_term_churn_14d_pct: m.short_term_churn_14d_pct,
            red_hotspot_count: m.red_hotspot_count,
            red_hotspot_sloc_pct: m.red_hotspot_sloc_pct,
            propagation_cost_pct: m.propagation_cost_pct,
            cyclic_component_count: m.cyclic_component_count,
            temporal_coupling_pct: m.temporal_coupling_pct,
            ai_authored_commit_pct: m.ai_authored_commit_pct,
            branch_coverage_pct: m.branch_coverage_pct,
            assertion_density_100loc: m.assertion_density_100loc,
            mutation_score_pct: m.mutation_score_pct,
            sast_high_per_kloc: m.sast_high_per_kloc,
            secrets_count: m.secrets_count,
            satd_per_kloc: m.satd_per_kloc,
            agent_stub_count: m.agent_stub_count,
            hallucinated_pkg_count: m.hallucinated_pkg_count,
            osv_vuln_count: m.osv_vuln_count,
            restricted_license_count: m.restricted_license_count,
            agent_eval_coverage_pct: m.agent_eval_coverage_pct,
            type_suppression_per_kloc: m.type_suppression_per_kloc,
            silent_failure_count: m.silent_failure_count,
            p50_change_size_loc: m.p50_change_size_loc,
            large_change_pct: m.large_change_pct,
            test_cochange_pct: m.test_cochange_pct,
            top1_author_share_90d_pct: m.top1_author_share_90d_pct,
            short_summary: m.short_summary.clone(),
            findings_summary: m.findings_summary.clone(),
            handoff_override: m.handoff_override,
            handoff_override_rationale: m.handoff_override_rationale.clone(),
            agent_claims_proven_count: m.agent_claims_proven_count,
            agent_claims_violated_count: m.agent_claims_violated_count,
            agent_tcb_violation_count: m.agent_tcb_violation_count,
            agent_guard_mutation_score_pct: m.agent_guard_mutation_score_pct,
            handoff_ready: gate.ready,
            health_tier: health_tier_for(m.echs_score).to_string(),
        }
    }
}

/// Deduplicates raw snapshots keeping the latest `captured_at` per `(project_id, repo_slot)`.
pub fn latest_per_repo(raw: &[CodeHealthMetrics]) -> Vec<&CodeHealthMetrics> {
    let mut map: BTreeMap<(&str, &str), &CodeHealthMetrics> = BTreeMap::new();
    for m in raw {
        let key = (m.project_id.as_str(), m.repo_slot.as_str());
        let replace = match map.get(&key) {
            None => true,
            Some(prev) => m.captured_at >= prev.captured_at,
        };
        if replace {
            map.insert(key, m);
        }
    }
    map.into_values().collect()
}

/// Deduplicates snapshots for one `(project_id, repo_slot)` keeping the latest per UTC `snapshot_date`.
pub fn daily_dedup_for_repo(
    raw: &[CodeHealthMetrics],
    project_id: &str,
    repo_slot: &str,
) -> Vec<RepoSnapshotView> {
    let mut by_day: BTreeMap<String, &CodeHealthMetrics> = BTreeMap::new();
    for m in raw {
        if m.project_id != project_id || m.repo_slot != repo_slot {
            continue;
        }
        let day = snapshot_date_from_captured(&m.captured_at);
        let replace = match by_day.get(&day) {
            None => true,
            Some(prev) => m.captured_at >= prev.captured_at,
        };
        if replace {
            by_day.insert(day, m);
        }
    }
    by_day.into_values().map(RepoSnapshotView::from).collect()
}

/// Computes weekly portfolio health tier trends (latest snapshot per repo per ISO Monday week).
pub fn weekly_portfolio_trends(raw: &[CodeHealthMetrics]) -> Vec<WeeklyPortfolioPoint> {
    let mut by_week_repo: BTreeMap<(String, String, String), &CodeHealthMetrics> = BTreeMap::new();
    for m in raw {
        let day = snapshot_date_from_captured(&m.captured_at);
        let week = iso_monday_for(&day);
        let key = (week, m.project_id.clone(), m.repo_slot.clone());
        let replace = match by_week_repo.get(&key) {
            None => true,
            Some(prev) => m.captured_at >= prev.captured_at,
        };
        if replace {
            by_week_repo.insert(key, m);
        }
    }

    let mut per_week: BTreeMap<String, WeeklyPortfolioPoint> = BTreeMap::new();
    for ((week, _, _), m) in by_week_repo {
        let entry = per_week
            .entry(week.clone())
            .or_insert_with(|| WeeklyPortfolioPoint {
                week_start: week,
                total_repos: 0,
                healthy_repos: 0,
                watch_repos: 0,
                at_risk_repos: 0,
            });
        entry.total_repos += 1;
        match health_tier_for(m.echs_score) {
            "healthy" => entry.healthy_repos += 1,
            "watch" => entry.watch_repos += 1,
            _ => entry.at_risk_repos += 1,
        }
    }
    per_week.into_values().collect()
}

/// Builds a complete contributor-free `PortfolioResponse` from raw snapshots.
pub fn build_portfolio_response(raw: &[CodeHealthMetrics]) -> PortfolioResponse {
    let latest = latest_per_repo(raw);
    let repos: Vec<RepoSnapshotView> = latest.into_iter().map(RepoSnapshotView::from).collect();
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

    PortfolioResponse {
        generated_at: Utc::now().to_rfc3339(),
        total_repos,
        handoff_ready_repos,
        avg_echs: (avg_echs * 100.0).round() / 100.0,
        avg_ai_friendliness: (avg_ai_friendliness * 100.0).round() / 100.0,
        repos,
        weekly_trends: weekly_portfolio_trends(raw),
    }
}

/// Strictly filters latest snapshots to those where `caller_user_id` is in `contributors`,
/// then strips `contributors` by converting to `RepoSnapshotView`.
pub fn filter_my_repos(raw: &[CodeHealthMetrics], caller_user_id: &str) -> Vec<RepoSnapshotView> {
    let needle = caller_user_id.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return Vec::new();
    }
    latest_per_repo(raw)
        .into_iter()
        .filter(|m| {
            m.contributors
                .iter()
                .any(|c| c.user_id.eq_ignore_ascii_case(&needle))
        })
        .map(RepoSnapshotView::from)
        .collect()
}
