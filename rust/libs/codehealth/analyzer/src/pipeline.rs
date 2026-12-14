use crate::agent_verify::{resolve_spec_path, run_agent_verification};
use crate::ast_engine::{AstAggregateMetrics, FileAnalysis, aggregate_ast_metrics, analyze_files};
use crate::clones::{CloneResult, compute_clones};
use crate::config::{self, CodeHealthConfig};
use crate::discovery::{discover_files, ensure_git_info_exclude};
use crate::dsm::{DsmResult, compute_dsm};
use crate::git_mining::{GitMiningResult, mine_git_history};
use crate::report::{ReportContext, write_reports};
use crate::sast::{SastAndSupplyChainResult, run_stage4};
use crate::scoring::{ScoreInputs, compute_scores, round2};
use crate::summary::{load_handoff_override, load_summary_for_head};
use anyhow::{Context, Result, bail};
use chrono::{DateTime, Datelike, Duration, Utc};
use codehealth_schema::{
    CodeHealthMetrics, HandoffGateResult, evaluate_handoff_gate, to_outbound_record, validate,
};
use platform_sinks::RecordSink;
use platform_verify::receipt::VerificationReceipt;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const ANALYZER_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone)]
pub struct AnalyzeOptions {
    pub repo_root: PathBuf,
    pub no_sast: bool,
    pub spec_override: Option<PathBuf>,
    pub captured_at_override: Option<String>,
}

impl AnalyzeOptions {
    pub fn for_repo(repo_root: impl Into<PathBuf>) -> Self {
        Self {
            repo_root: repo_root.into(),
            no_sast: false,
            spec_override: None,
            captured_at_override: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AnalyzeOutput {
    pub metrics: CodeHealthMetrics,
    pub handoff_gate: HandoffGateResult,
    pub agent_proof_blocker: Option<String>,
    pub verification_receipt: Option<VerificationReceipt>,
    pub local_audit_path: PathBuf,
    pub markdown_path: PathBuf,
    pub metrics_path: PathBuf,
}

struct CollectedStages {
    analyses: Vec<FileAnalysis>,
    ast_agg: AstAggregateMetrics,
    clones: CloneResult,
    dsm: DsmResult,
    git_res: GitMiningResult,
    s4: SastAndSupplyChainResult,
    receipt: Option<VerificationReceipt>,
    blocker: Option<String>,
}

/// Runs the full 5-stage offline CodeHealth analysis pipeline and writes local artifacts.
pub fn run_analyze(opts: &AnalyzeOptions) -> Result<AnalyzeOutput> {
    let repo_root = &opts.repo_root;
    let cfg = config::load_or_default(repo_root)?;
    let _ = ensure_git_info_exclude(repo_root);

    let mut stages = collect_pipeline_stages(opts, &cfg)?;
    let metrics = assemble_scored_metrics(opts, &cfg, &mut stages)?;
    let handoff_gate = evaluate_handoff_gate(&metrics);

    let paths = write_reports(
        repo_root,
        &ReportContext {
            metrics: &metrics,
            handoff_gate: &handoff_gate,
            agent_proof_blocker: stages.blocker.as_deref(),
            analyses: &stages.analyses,
            hotspots: &stages.git_res.hotspots,
            clone_pairs: &stages.clones.pairs,
            architecture_cycles: &stages.dsm.cycles,
            secret_findings: &stages.s4.secret_findings,
            receipt: stages.receipt.as_ref(),
        },
    )?;

    Ok(AnalyzeOutput {
        metrics,
        handoff_gate,
        agent_proof_blocker: stages.blocker,
        verification_receipt: stages.receipt,
        local_audit_path: paths.local_audit_path,
        markdown_path: paths.markdown_path,
        metrics_path: paths.metrics_path,
    })
}

fn collect_pipeline_stages(
    opts: &AnalyzeOptions,
    cfg: &CodeHealthConfig,
) -> Result<CollectedStages> {
    let repo_root = &opts.repo_root;
    // Stage 1: Discovery
    let files = discover_files(repo_root, &cfg.scope);

    // Stage 2: Parallel tree-sitter AST engine + clones + DSM
    let analyses = analyze_files(repo_root, &files);
    let ast_agg = aggregate_ast_metrics(&analyses);
    let clones = compute_clones(&analyses);
    let dsm = compute_dsm(&analyses);

    // Stage 3: Git mining & full-history org contributor active_weeks
    let git_res = mine_git_history(repo_root, &analyses, &cfg.identity);

    // Stage 4: Supply chain, coverage, SAST, secrets
    let s4 = run_stage4(repo_root, &files, ast_agg.total_sloc, opts.no_sast);

    // Stage 4a: Agent control-flow verification & unscoped TCB boundary audit
    let (receipt, blocker) = run_stage4a_verification(opts, cfg)?;

    Ok(CollectedStages {
        analyses,
        ast_agg,
        clones,
        dsm,
        git_res,
        s4,
        receipt,
        blocker,
    })
}

fn run_stage4a_verification(
    opts: &AnalyzeOptions,
    cfg: &CodeHealthConfig,
) -> Result<(Option<VerificationReceipt>, Option<String>)> {
    let resolved_spec = resolve_spec_path(&opts.repo_root, opts.spec_override.as_deref(), cfg);
    let receipt = if let Some(spec_path) = resolved_spec.as_ref() {
        Some(run_agent_verification(&opts.repo_root, spec_path, None)?)
    } else {
        None
    };
    let blocker = evaluate_agent_proof_blocker(cfg, receipt.as_ref());
    Ok((receipt, blocker))
}

fn evaluate_agent_proof_blocker(
    cfg: &CodeHealthConfig,
    receipt: Option<&VerificationReceipt>,
) -> Option<String> {
    if !cfg.agent_stack.require_agent_proofs {
        return None;
    }
    let Some(r) = receipt else {
        return Some(
            "require_agent_proofs is enabled but no invariant spec (.codehealth/invariants.yaml) was found."
                .to_string(),
        );
    };
    if r.is_passing(true) {
        return None;
    }
    Some(format!(
        "Agent verification receipt '{}' is not strictly passing (status={:?}, tainted={}, violated={}, boundary_violations={}).",
        r.policy_name,
        r.status,
        r.tainted,
        r.violated.len(),
        r.boundary_violations.len()
    ))
}

fn assemble_scored_metrics(
    opts: &AnalyzeOptions,
    cfg: &CodeHealthConfig,
    stages: &mut CollectedStages,
) -> Result<CodeHealthMetrics> {
    let mut metrics = build_base_metrics(opts, cfg, stages.ast_agg.total_sloc);
    apply_ast_and_arch_metrics(
        &mut metrics,
        &stages.ast_agg,
        stages.clones.clone_density_pct,
        &stages.dsm,
    );
    apply_git_and_sast_metrics(&mut metrics, &mut stages.git_res, &stages.s4);
    apply_summary_and_receipt_metrics(&mut metrics, &opts.repo_root, stages.receipt.as_ref());
    apply_computed_scores(&mut metrics, &stages.ast_agg)?;
    Ok(metrics)
}

fn build_base_metrics(
    opts: &AnalyzeOptions,
    cfg: &CodeHealthConfig,
    total_sloc: usize,
) -> CodeHealthMetrics {
    let captured_at = opts
        .captured_at_override
        .clone()
        .unwrap_or_else(|| Utc::now().to_rfc3339());
    CodeHealthMetrics {
        schema_version: "1.0".to_string(),
        captured_at,
        project_id: cfg.project_id.clone(),
        repo_slot: cfg.repo_slot.clone(),
        scope_mode: cfg.scope.mode.clone(),
        analyzer_version: ANALYZER_VERSION.to_string(),
        total_sloc: total_sloc as i64,
        echs_score: 10.0,
        ai_friendliness_score: 10.0,
        sqale_tdr_pct: 0.0,
        remediation_minutes: 0,
        // M10 mutation_score_pct is strictly reserved for Red-hotspot test-suite mutation testing (v1.1)
        mutation_score_pct: None,
        ..Default::default()
    }
}

fn apply_ast_and_arch_metrics(
    metrics: &mut CodeHealthMetrics,
    ast_agg: &AstAggregateMetrics,
    clone_density_pct: f64,
    dsm: &DsmResult,
) {
    metrics.ccog_high_risk_pct = round2(ast_agg.ccog_high_risk_pct);
    metrics.ccog_very_high_pct = round2(ast_agg.ccog_very_high_pct);
    metrics.unit_size_high_risk_pct = round2(ast_agg.unit_size_high_risk_pct);
    metrics.mccabe_high_risk_pct = round2(ast_agg.mccabe_high_risk_pct);
    metrics.clone_density_pct = round2(clone_density_pct);
    metrics.dead_symbol_pct = round2(ast_agg.dead_symbol_pct);
    metrics.propagation_cost_pct = round2(dsm.propagation_cost_pct);
    metrics.cyclic_component_count = dsm.cyclic_component_count as i64;
    metrics.assertion_density_100loc = round2(ast_agg.assertion_density_100loc);
    metrics.satd_per_kloc = round2(ast_agg.satd_per_kloc);
    metrics.agent_stub_count = ast_agg.agent_stub_count;
    metrics.agent_eval_coverage_pct = ast_agg.agent_eval_coverage_pct.map(round2);
    metrics.type_suppression_per_kloc = ast_agg.type_suppression_per_kloc.map(round2);
    metrics.silent_failure_count = ast_agg.silent_failure_count;
}

fn apply_git_and_sast_metrics(
    metrics: &mut CodeHealthMetrics,
    git_res: &mut GitMiningResult,
    s4: &SastAndSupplyChainResult,
) {
    metrics.move_to_add_ratio = round2(git_res.move_to_add_ratio);
    metrics.short_term_churn_14d_pct = round2(git_res.short_term_churn_14d_pct);
    metrics.red_hotspot_count = git_res.red_hotspot_count as i64;
    metrics.red_hotspot_sloc_pct = round2(git_res.red_hotspot_sloc_pct);
    metrics.temporal_coupling_pct = round2(git_res.temporal_coupling_pct);
    metrics.ai_authored_commit_pct = round2(git_res.ai_authored_commit_pct);
    metrics.p50_change_size_loc = git_res.p50_change_size_loc;
    metrics.large_change_pct = round2(git_res.large_change_pct);
    metrics.test_cochange_pct = round2(git_res.test_cochange_pct);
    metrics.top1_author_share_90d_pct = round2(git_res.top1_author_share_90d_pct);
    metrics.contributors = std::mem::take(&mut git_res.contributors);
    metrics.branch_coverage_pct = s4.branch_coverage_pct.map(round2);
    metrics.sast_high_per_kloc = s4.sast_high_per_kloc.map(round2);
    metrics.secrets_count = s4.secrets_count;
    metrics.hallucinated_pkg_count = s4.hallucinated_pkg_count;
    metrics.osv_vuln_count = s4.osv_vuln_count;
    metrics.restricted_license_count = s4.restricted_license_count;
}

fn apply_summary_and_receipt_metrics(
    metrics: &mut CodeHealthMetrics,
    repo_root: &Path,
    receipt: Option<&VerificationReceipt>,
) {
    // Load HEAD-stamped AI summary & handoff override if matching current HEAD
    let head_summary = load_summary_for_head(repo_root);
    let head_override = load_handoff_override(repo_root);
    metrics.short_summary = head_summary.as_ref().and_then(|s| s.short_summary.clone());
    metrics.findings_summary = head_summary
        .as_ref()
        .and_then(|s| s.findings_summary.clone());
    metrics.handoff_override = head_override.is_some();
    metrics.handoff_override_rationale = head_override.map(|o| o.rationale);
    metrics.agent_claims_proven_count = receipt.map(|r| r.proven.len() as i64);
    metrics.agent_claims_violated_count = receipt.map(|r| r.violated.len() as i64);
    metrics.agent_tcb_violation_count = receipt.map(|r| r.boundary_violations.len() as i64);
    metrics.agent_guard_mutation_score_pct = receipt
        .and_then(|r| r.guard_mutation_score_pct)
        .map(round2);
}

fn apply_computed_scores(
    metrics: &mut CodeHealthMetrics,
    ast_agg: &AstAggregateMetrics,
) -> Result<()> {
    let scores = compute_scores(&ScoreInputs {
        metrics,
        high_ccog_fn_count: ast_agg.high_ccog_fn_count,
        high_size_fn_count: ast_agg.high_size_fn_count,
        total_satd: ast_agg.total_satd,
    });
    metrics.echs_score = scores.echs_score;
    metrics.ai_friendliness_score = scores.ai_friendliness_score;
    metrics.sqale_tdr_pct = scores.sqale_tdr_pct;
    metrics.remediation_minutes = scores.remediation_minutes;
    validate(metrics).context("generated CodeHealthMetrics failed schema validation")?;
    Ok(())
}

/// Standalone agent verification entrypoint (Stage 4a only).
pub fn run_verify(
    repo_root: &Path,
    spec_override: Option<&Path>,
    emit_receipt_path: Option<&Path>,
) -> Result<VerificationReceipt> {
    let cfg = config::load_or_default(repo_root)?;
    let Some(spec_path) = resolve_spec_path(repo_root, spec_override, &cfg) else {
        bail!(
            "no invariant spec found (pass --spec, set agent_stack.spec_path, or create .codehealth/invariants.yaml)"
        );
    };
    run_agent_verification(repo_root, &spec_path, emit_receipt_path)
}

/// Latest-only weekly backfill: selects the latest first-parent commit in each ISO week
/// over the past `weeks` weeks, runs offline analysis in a detached temporary git worktree,
/// and publishes each snapshot to `sink` (or skips publishing when `dry_run` is true).
pub async fn run_backfill(
    repo_root: &Path,
    weeks: usize,
    sink: &dyn RecordSink,
    dry_run: bool,
) -> Result<usize> {
    if weeks == 0 {
        return Ok(0);
    }

    let weekly_commits = select_latest_weekly_commits(repo_root, weeks)?;
    if weekly_commits.is_empty() {
        return Ok(0);
    }

    let cfg = config::load_or_default(repo_root)?;
    let mut emitted = 0usize;
    for (week_monday, (commit_sha, commit_ts)) in weekly_commits {
        process_backfill_week(
            repo_root,
            &cfg,
            &week_monday,
            &commit_sha,
            &commit_ts,
            sink,
            dry_run,
        )
        .await?;
        emitted += 1;
    }

    Ok(emitted)
}

async fn process_backfill_week(
    repo_root: &Path,
    cfg: &CodeHealthConfig,
    week_monday: &str,
    commit_sha: &str,
    commit_ts: &str,
    sink: &dyn RecordSink,
    dry_run: bool,
) -> Result<()> {
    let output = analyze_commit_in_worktree(repo_root, cfg, commit_sha, commit_ts)?;
    if !dry_run {
        publish_backfill_snapshot(sink, &output.metrics, week_monday, commit_sha).await?;
    }
    Ok(())
}

fn analyze_commit_in_worktree(
    repo_root: &Path,
    cfg: &CodeHealthConfig,
    commit_sha: &str,
    commit_ts: &str,
) -> Result<AnalyzeOutput> {
    let wt_dir = std::env::temp_dir().join(format!(
        "codehealth-backfill-{}-{}",
        std::process::id(),
        &commit_sha[..commit_sha.len().min(12)]
    ));
    add_detached_worktree(repo_root, &wt_dir, commit_sha)?;

    // Copy current config into the detached worktree so project_id/repo_slot/scope match
    let _ = config::save(&wt_dir, cfg);

    let analysis_res = run_analyze(&AnalyzeOptions {
        repo_root: wt_dir.clone(),
        no_sast: true,
        spec_override: None,
        captured_at_override: Some(commit_ts.to_string()),
    });

    cleanup_worktree(repo_root, &wt_dir);
    analysis_res
}

fn add_detached_worktree(repo_root: &Path, wt_dir: &Path, commit_sha: &str) -> Result<()> {
    let _ = std::fs::remove_dir_all(wt_dir);
    let add_status = Command::new("git")
        .args([
            "worktree",
            "add",
            "--detach",
            wt_dir.to_string_lossy().as_ref(),
            commit_sha,
        ])
        .current_dir(repo_root)
        .output()
        .context("failed to spawn git worktree add")?;
    if !add_status.status.success() {
        bail!(
            "git worktree add failed for {commit_sha}: {}",
            String::from_utf8_lossy(&add_status.stderr)
        );
    }
    Ok(())
}

fn cleanup_worktree(repo_root: &Path, wt_dir: &Path) {
    let _ = Command::new("git")
        .args([
            "worktree",
            "remove",
            "--force",
            wt_dir.to_string_lossy().as_ref(),
        ])
        .current_dir(repo_root)
        .output();
    let _ = std::fs::remove_dir_all(wt_dir);
}

async fn publish_backfill_snapshot(
    sink: &dyn RecordSink,
    metrics: &CodeHealthMetrics,
    week_monday: &str,
    commit_sha: &str,
) -> Result<()> {
    let idem_key = format!(
        "{}:{}:{}:{}",
        metrics.project_id, metrics.repo_slot, week_monday, commit_sha
    );
    let record =
        to_outbound_record(metrics, idem_key).context("failed to build OutboundRecord")?;
    sink.publish(&record)
        .await
        .with_context(|| format!("failed to publish backfill snapshot for week {week_monday}"))?;
    Ok(())
}

fn select_latest_weekly_commits(
    repo_root: &Path,
    weeks: usize,
) -> Result<BTreeMap<String, (String, String)>> {
    let cutoff = Utc::now() - Duration::weeks(weeks as i64);
    let output = Command::new("git")
        .args(["log", "--first-parent", "--format=%H%x00%aI"])
        .current_dir(repo_root)
        .output()
        .context("failed to run git log for backfill")?;
    if !output.status.success() {
        return Ok(BTreeMap::new());
    }

    let mut by_week: BTreeMap<String, (DateTime<Utc>, String, String)> = BTreeMap::new();
    let raw = String::from_utf8_lossy(&output.stdout);
    for line in raw.lines() {
        if let Some((week_key, dt, sha)) = parse_commit_if_recent(line, cutoff) {
            upsert_latest_week_commit(&mut by_week, week_key, dt, sha);
        }
    }

    Ok(by_week
        .into_iter()
        .map(|(k, (_, sha, ts))| (k, (sha, ts)))
        .collect())
}

fn parse_commit_if_recent(
    line: &str,
    cutoff: DateTime<Utc>,
) -> Option<(String, DateTime<Utc>, String)> {
    let (sha, ts_str) = line.split_once('\0')?;
    let dt = DateTime::parse_from_rfc3339(ts_str.trim())
        .ok()?
        .with_timezone(&Utc);
    if dt < cutoff {
        return None;
    }
    let date = dt.date_naive();
    let monday = date - Duration::days(date.weekday().num_days_from_monday() as i64);
    Some((
        monday.format("%Y-%m-%d").to_string(),
        dt,
        sha.trim().to_string(),
    ))
}

fn upsert_latest_week_commit(
    by_week: &mut BTreeMap<String, (DateTime<Utc>, String, String)>,
    week_key: String,
    dt: DateTime<Utc>,
    sha: String,
) {
    let is_newer = by_week
        .get(&week_key)
        .map(|(existing_dt, _, _)| dt > *existing_dt)
        .unwrap_or(true);
    if is_newer {
        by_week.insert(week_key, (dt, sha, dt.to_rfc3339()));
    }
}
