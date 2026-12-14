use crate::ast_engine::{FileAnalysis, FunctionMetric};
use crate::clones::ClonePair;
use crate::git_mining::HotspotEntry;
use crate::sast::SecretFinding;
use anyhow::{Context, Result};
use codehealth_schema::{CodeHealthMetrics, HandoffGateResult, to_wire_json};
use platform_verify::receipt::VerificationReceipt;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt::Write;
use std::path::{Path, PathBuf};

const SQALE_GRADES: &[(f64, &str)] = &[(5.0, "A"), (10.0, "B"), (20.0, "C"), (50.0, "D")];

const TIER_RANKS: &[(&str, usize)] = &[("▲ Red", 0), ("◆ Yellow", 1)];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionOffender {
    pub path: String,
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
    pub ccog: usize,
    pub mccabe: usize,
    pub sloc: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PriorityHotspotRow {
    pub path: String,
    pub code_health: f64,
    pub commits_90d: usize,
    pub max_ccog: usize,
    pub sloc: usize,
    pub tier: String,
    pub top_offenders: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAuditReport {
    pub metrics: serde_json::Value,
    pub handoff_gate: HandoffGateResult,
    pub agent_proof_blocker: Option<String>,
    pub hotspots: Vec<HotspotEntry>,
    pub priority_hotspots: Vec<PriorityHotspotRow>,
    pub high_complexity_functions: Vec<FunctionOffender>,
    pub oversized_functions: Vec<FunctionOffender>,
    pub clone_pairs: Vec<ClonePair>,
    pub architecture_cycles: Vec<Vec<String>>,
    pub secret_findings: Vec<SecretFinding>,
    pub agent_verification: Option<VerificationReceipt>,
}

#[derive(Debug, Clone)]
pub struct ReportPaths {
    pub local_audit_path: PathBuf,
    pub metrics_path: PathBuf,
    pub markdown_path: PathBuf,
}

pub struct ReportContext<'a> {
    pub metrics: &'a CodeHealthMetrics,
    pub handoff_gate: &'a HandoffGateResult,
    pub agent_proof_blocker: Option<&'a str>,
    pub analyses: &'a [FileAnalysis],
    pub hotspots: &'a [HotspotEntry],
    pub clone_pairs: &'a [ClonePair],
    pub architecture_cycles: &'a [Vec<String>],
    pub secret_findings: &'a [SecretFinding],
    pub receipt: Option<&'a VerificationReceipt>,
}

/// Stage 5: Writes `.codehealth/local-audit.json`, `.codehealth/metrics.json` (strict wire JSON),
/// and comprehensive `.codehealth/CODEHEALTH_LOCAL.md`.
pub fn write_reports(repo_root: &Path, ctx: &ReportContext<'_>) -> Result<ReportPaths> {
    let dir = repo_root.join(".codehealth");
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("failed to create {}", dir.display()))?;

    let wire_json = to_wire_json(ctx.metrics);
    let metrics_path = dir.join("metrics.json");
    write_json_file(&metrics_path, &wire_json, "wire metrics.json")?;

    let priority_hotspots = build_priority_hotspots(ctx.analyses, ctx.hotspots);
    let high_complexity = collect_high_complexity_functions(ctx.analyses);
    let oversized = collect_oversized_functions(ctx.analyses);

    let local_audit = build_local_audit_report(
        ctx,
        wire_json,
        &priority_hotspots,
        &high_complexity,
        &oversized,
    );
    let local_audit_path = dir.join("local-audit.json");
    write_json_file(&local_audit_path, &local_audit, "local-audit.json")?;

    let markdown = render_local_markdown(ctx, &priority_hotspots, &high_complexity, &oversized);
    let markdown_path = dir.join("CODEHEALTH_LOCAL.md");
    std::fs::write(&markdown_path, markdown)
        .with_context(|| format!("write {}", markdown_path.display()))?;

    Ok(ReportPaths {
        local_audit_path,
        metrics_path,
        markdown_path,
    })
}

fn write_json_file<T: Serialize>(path: &Path, value: &T, label: &str) -> Result<()> {
    let pretty =
        serde_json::to_string_pretty(value).with_context(|| format!("serialize {label}"))?;
    std::fs::write(path, pretty).with_context(|| format!("write {}", path.display()))
}

fn build_local_audit_report(
    ctx: &ReportContext<'_>,
    wire_json: serde_json::Value,
    priority_hotspots: &[PriorityHotspotRow],
    high_complexity: &[FunctionOffender],
    oversized: &[FunctionOffender],
) -> LocalAuditReport {
    LocalAuditReport {
        metrics: wire_json,
        handoff_gate: ctx.handoff_gate.clone(),
        agent_proof_blocker: ctx.agent_proof_blocker.map(str::to_string),
        hotspots: ctx.hotspots.to_vec(),
        priority_hotspots: priority_hotspots.to_vec(),
        high_complexity_functions: high_complexity.to_vec(),
        oversized_functions: oversized.to_vec(),
        clone_pairs: ctx.clone_pairs.to_vec(),
        architecture_cycles: ctx.architecture_cycles.to_vec(),
        secret_findings: ctx.secret_findings.to_vec(),
        agent_verification: ctx.receipt.cloned(),
    }
}

fn sqale_grade(tdr_pct: f64) -> &'static str {
    SQALE_GRADES
        .iter()
        .find(|(limit, _)| tdr_pct <= *limit)
        .map_or("E", |(_, grade)| *grade)
}

fn status_badge(echs: f64) -> &'static str {
    if echs >= 7.5 {
        return "● Healthy (Green)";
    }
    if echs >= 5.5 {
        return "◆ Watch (Yellow)";
    }
    "▲ At Risk (Red)"
}

fn format_commas(n: i64) -> String {
    let s = n.abs().to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    if n < 0 {
        out.push('-');
    }
    out.chars().rev().collect()
}

fn file_code_health(file: &FileAnalysis) -> f64 {
    let max_ccog = file.functions.iter().map(|f| f.ccog).max().unwrap_or(0);
    let high_ccog_fns = file.functions.iter().filter(|f| f.ccog >= 15).count();
    let big_fns = file.functions.iter().filter(|f| f.sloc > 50).count();
    let mut score = 10.0;
    if max_ccog > 10 {
        score -= ((max_ccog - 10) as f64 * 0.14).min(6.5);
    }
    score -= (high_ccog_fns as f64 * 0.6).min(2.5);
    score -= (big_fns as f64 * 0.35).min(1.5);
    if file.sloc > 400 {
        score -= (((file.sloc - 400) as f64 / 200.0) * 0.5).min(1.5);
    }
    score -= (file.silent_failures as f64 * 0.5).min(1.5);
    score -= (file.secrets_count as f64 * 3.0).min(6.0);
    ((score.clamp(1.0, 10.0)) * 100.0).round() / 100.0
}

fn classify_hotspot_tier(code_health: f64, commits_90d: usize, max_ccog: usize) -> &'static str {
    if code_health < 4.5 && commits_90d >= 3 {
        return "▲ Red";
    }
    if code_health < 7.5 || max_ccog >= 15 {
        return "◆ Yellow";
    }
    "● Green"
}

fn tier_rank(tier: &str) -> usize {
    TIER_RANKS
        .iter()
        .find(|(label, _)| *label == tier)
        .map_or(2, |(_, rank)| *rank)
}

fn format_top_offenders(file: &FileAnalysis) -> Vec<String> {
    let mut fns = file.functions.clone();
    fns.sort_by(|a, b| b.ccog.cmp(&a.ccog).then_with(|| b.sloc.cmp(&a.sloc)));
    fns.into_iter()
        .filter(|f| f.ccog >= 10 || f.sloc > 50)
        .take(3)
        .map(|f| format!("`{}`:{} (CCog {}, {} SLOC)", f.name, f.start_line, f.ccog, f.sloc))
        .collect()
}

fn build_hotspot_row(
    file: &FileAnalysis,
    commits_by_path: &HashMap<&str, usize>,
) -> Option<PriorityHotspotRow> {
    if file.is_test || !file.language.is_imperative() {
        return None;
    }
    let max_ccog = file.functions.iter().map(|f| f.ccog).max().unwrap_or(0);
    let commits_90d = *commits_by_path.get(file.path.as_str()).unwrap_or(&0);
    let ch = file_code_health(file);
    // Include files that are genuinely complex/large or have churn + complexity
    if ch >= 8.0 && commits_90d < 3 && max_ccog < 15 {
        return None;
    }
    Some(PriorityHotspotRow {
        path: file.path.clone(),
        code_health: ch,
        commits_90d,
        max_ccog,
        sloc: file.sloc,
        tier: classify_hotspot_tier(ch, commits_90d, max_ccog).to_string(),
        top_offenders: format_top_offenders(file),
    })
}

fn compare_hotspot_rows(a: &PriorityHotspotRow, b: &PriorityHotspotRow) -> Ordering {
    tier_rank(&a.tier)
        .cmp(&tier_rank(&b.tier))
        .then_with(|| a.code_health.partial_cmp(&b.code_health).unwrap_or(Ordering::Equal))
        .then_with(|| b.max_ccog.cmp(&a.max_ccog))
}

fn build_priority_hotspots(
    analyses: &[FileAnalysis],
    hotspots: &[HotspotEntry],
) -> Vec<PriorityHotspotRow> {
    let commits_by_path: HashMap<&str, usize> = hotspots
        .iter()
        .map(|h| (h.path.as_str(), h.commits_90d))
        .collect();
    let mut rows: Vec<PriorityHotspotRow> = analyses
        .iter()
        .filter_map(|file| build_hotspot_row(file, &commits_by_path))
        .collect();
    rows.sort_by(compare_hotspot_rows);
    rows.truncate(20);
    rows
}

fn collect_matching_functions(
    analyses: &[FileAnalysis],
    predicate: impl Fn(&FunctionMetric) -> bool,
) -> Vec<FunctionOffender> {
    let mut out = Vec::new();
    for file in analyses {
        if file.is_test || !file.language.is_imperative() {
            continue;
        }
        append_matching_file_functions(file, &predicate, &mut out);
    }
    out
}

fn append_matching_file_functions(
    file: &FileAnalysis,
    predicate: &impl Fn(&FunctionMetric) -> bool,
    out: &mut Vec<FunctionOffender>,
) {
    for f in &file.functions {
        if predicate(f) {
            out.push(FunctionOffender {
                path: file.path.clone(),
                name: f.name.clone(),
                start_line: f.start_line,
                end_line: f.end_line,
                ccog: f.ccog,
                mccabe: f.mccabe,
                sloc: f.sloc,
            });
        }
    }
}

fn collect_high_complexity_functions(analyses: &[FileAnalysis]) -> Vec<FunctionOffender> {
    let mut out = collect_matching_functions(analyses, |f| f.ccog > 15 || f.mccabe > 10);
    out.sort_by(|a, b| {
        b.ccog
            .cmp(&a.ccog)
            .then_with(|| b.mccabe.cmp(&a.mccabe))
            .then_with(|| b.sloc.cmp(&a.sloc))
    });
    out
}

fn collect_oversized_functions(analyses: &[FileAnalysis]) -> Vec<FunctionOffender> {
    let mut out = collect_matching_functions(analyses, |f| f.sloc > 50);
    out.sort_by(|a, b| b.sloc.cmp(&a.sloc).then_with(|| b.ccog.cmp(&a.ccog)));
    out
}

pub fn render_local_markdown(
    ctx: &ReportContext<'_>,
    priority_hotspots: &[PriorityHotspotRow],
    high_complexity: &[FunctionOffender],
    oversized: &[FunctionOffender],
) -> String {
    let mut out = String::new();
    render_header_section(&mut out, ctx);
    render_handoff_gate_section(&mut out, ctx.handoff_gate);
    render_scorecard_section(&mut out, ctx.metrics);
    render_priority_hotspots_section(&mut out, priority_hotspots);
    render_function_offenders_section(
        &mut out,
        "High-Complexity Functions (M1 CCog > 15 / M2 McCabe > 10)",
        "| Location | Function | CCog | McCabe | SLOC |",
        "high-complexity functions",
        high_complexity,
        |f| (f.ccog, f.mccabe, f.sloc),
    );
    render_function_offenders_section(
        &mut out,
        "Oversized Functions (M2 > 50 SLOC)",
        "| Location | Function | SLOC | CCog | McCabe |",
        "oversized functions",
        oversized,
        |f| (f.sloc, f.ccog, f.mccabe),
    );
    render_clones_section(&mut out, ctx.clone_pairs);
    render_cycles_section(&mut out, ctx.architecture_cycles);
    render_secrets_section(&mut out, ctx.secret_findings);
    if let Some(r) = ctx.receipt {
        let _ = writeln!(out, "\n{}", r.render_markdown());
    }
    out
}

fn render_header_section(out: &mut String, ctx: &ReportContext<'_>) {
    let m = ctx.metrics;
    let eng_days = (m.remediation_minutes as f64) / 480.0;
    let _ = writeln!(
        out,
        "# Local CodeHealth Audit — `{}` (`{}`)\n",
        m.project_id, m.repo_slot
    );
    let _ = writeln!(
        out,
        "- **Status:** {} — **ECHS:** `{:.2}/10.0` | **AI-Friendliness:** `{:.2}/10.0` | **SQALE Grade {}** (`{:.2}%` TDR, ~`{:.1}` eng-days)",
        status_badge(m.echs_score),
        m.echs_score,
        m.ai_friendliness_score,
        sqale_grade(m.sqale_tdr_pct),
        m.sqale_tdr_pct,
        eng_days
    );
    let _ = writeln!(
        out,
        "- **Scope:** `{}` | **Scoped SLOC:** `{}` | **Analyzer:** `v{}` | **Captured:** `{}`",
        m.scope_mode,
        format_commas(m.total_sloc),
        m.analyzer_version,
        m.captured_at
    );
    let _ = writeln!(
        out,
        "- **Privacy Boundary:** Local-only report (`.codehealth/` is excluded via `.git/info/exclude`). Only flat metrics, org-scoped bare contributor slugs, and bounded prescriptive summaries (never raw source code, secrets, or commit hashes) leave this workstation on `codehealth publish`.\n"
    );
    if let Some(blocker) = ctx.agent_proof_blocker {
        let _ = writeln!(
            out,
            "> **LOCAL BLOCKER (`require_agent_proofs: true`):** {blocker}\n"
        );
    }
}

fn render_handoff_gate_section(out: &mut String, gate: &HandoffGateResult) {
    let _ = writeln!(out, "## Handoff Readiness Gate\n");
    if gate.ready && !gate.overridden {
        let _ = writeln!(out, "● **All Handoff Readiness Gate checks pass.**\n");
        return;
    }
    let label = if gate.ready && gate.overridden {
        "◆ **READY (OVERRIDDEN)**"
    } else {
        "▲ **BLOCKED**"
    };
    let _ = writeln!(out, "{label}");
    if let Some(rat) = &gate.rationale {
        let _ = writeln!(out, "- **Override Rationale:** {rat}");
    }
    let _ = writeln!(out, "\n| Check | Status | Detail |");
    let _ = writeln!(out, "| :--- | :--- | :--- |");
    for c in &gate.checks {
        let badge = if c.passed { "● PASS" } else { "▲ FAIL" };
        let _ = writeln!(out, "| {} | {} | {} |", c.label, badge, c.detail);
    }
    let _ = writeln!(out);
}

fn fmt_opt_f64(val: Option<f64>, precision: usize, suffix: &str, fallback: &str) -> String {
    val.map(|v| format!("`{v:.precision$}{suffix}`"))
        .unwrap_or_else(|| fallback.to_string())
}

fn render_scorecard_section(out: &mut String, m: &CodeHealthMetrics) {
    let _ = writeln!(out, "## Metric Scorecard (M1-M14)\n");
    let _ = writeln!(out, "| Metric | Value | Target / Signal |");
    let _ = writeln!(out, "| :--- | ---: | :--- |");
    render_scorecard_code_rows(out, m);
    render_scorecard_arch_rows(out, m);
    render_scorecard_hygiene_rows(out, m);
    render_scorecard_verify_row(out, m);
}

fn render_scorecard_code_rows(out: &mut String, m: &CodeHealthMetrics) {
    let _ = writeln!(
        out,
        "| M1 Cognitive Complexity (>=15 / >=25) | `{:.2}%` / `{:.2}%` | < 10% / < 2% |",
        m.ccog_high_risk_pct, m.ccog_very_high_pct
    );
    let _ = writeln!(
        out,
        "| M2 Unit Size (>50 SLOC) / McCabe (>10) | `{:.2}%` / `{:.2}%` | < 10% / < 10% |",
        m.unit_size_high_risk_pct, m.mccabe_high_risk_pct
    );
    let _ = writeln!(
        out,
        "| M3 Type 1-3 Clone Density | `{:.2}%` | < 5% (Alert > 10%) |",
        m.clone_density_pct
    );
    let _ = writeln!(
        out,
        "| M4 Move-to-Add Ratio / Dead Symbols | `{:.3}` / `{:.2}%` | Higher refactoring, < 5% dead |",
        m.move_to_add_ratio, m.dead_symbol_pct
    );
    let _ = writeln!(
        out,
        "| M5 14-Day Short-Term Churn | `{:.2}%` | < 4% (Critical > 7%) |",
        m.short_term_churn_14d_pct
    );
}

fn render_scorecard_arch_rows(out: &mut String, m: &CodeHealthMetrics) {
    let _ = writeln!(
        out,
        "| M6 Red Hotspots (count / SLOC %) | `{}` / `{:.2}%` | 0 Red hotspots |",
        m.red_hotspot_count, m.red_hotspot_sloc_pct
    );
    let _ = writeln!(
        out,
        "| M7 Propagation Cost / Cycles | `{:.2}%` / `{}` | < 15% / 0 cycles |",
        m.propagation_cost_pct, m.cyclic_component_count
    );
    let _ = writeln!(
        out,
        "| M8 Temporal Change Coupling | `{:.2}%` | < 5% hidden co-change |",
        m.temporal_coupling_pct
    );
    let _ = writeln!(
        out,
        "| M9 Hallucinated / OSV / Restricted Lic | `{}` / `{}` / `{}` | 0 / 0 / 0 |",
        m.hallucinated_pkg_count, m.osv_vuln_count, m.restricted_license_count
    );
    let _ = writeln!(
        out,
        "| M10 Branch Coverage / Assertion Density | {} / `{:.2}` per 100 LOC | >= 80% / >= 5.0 |",
        fmt_opt_f64(m.branch_coverage_pct, 2, "%", "N/A"),
        m.assertion_density_100loc
    );
}

fn render_scorecard_hygiene_rows(out: &mut String, m: &CodeHealthMetrics) {
    let _ = writeln!(
        out,
        "| M11 SAST High/KLOC / Secrets | {} / `{}` | 0.0 / 0 |",
        fmt_opt_f64(m.sast_high_per_kloc, 2, "", "N/A (not collected)"),
        m.secrets_count
    );
    let _ = writeln!(
        out,
        "| M12 SATD/KLOC / Stubs / Agent Eval Cov | `{:.2}` / `{}` / {} | Low / 0 / >= 70% |",
        m.satd_per_kloc,
        m.agent_stub_count,
        fmt_opt_f64(m.agent_eval_coverage_pct, 1, "%", "N/A")
    );
    let _ = writeln!(
        out,
        "| M13 Type Suppressions/KLOC / Silent Fails | {} / `{}` | Low / 0 |",
        fmt_opt_f64(m.type_suppression_per_kloc, 2, "", "N/A"),
        m.silent_failure_count
    );
    let _ = writeln!(
        out,
        "| M14 P50 Prod Diff / >800 LOC / Test Co-Change / Top-1 | `{}` / `{:.2}%` / `{:.1}%` / `{:.1}%` | Small PRs + co-tested |",
        m.p50_change_size_loc,
        m.large_change_pct,
        m.test_cochange_pct,
        m.top1_author_share_90d_pct
    );
}

fn render_scorecard_verify_row(out: &mut String, m: &CodeHealthMetrics) {
    if m.agent_claims_proven_count.is_none()
        && m.agent_claims_violated_count.is_none()
        && m.agent_tcb_violation_count.is_none()
    {
        return;
    }
    let _ = writeln!(
        out,
        "| VERIFY Agent Claims (Proven / Violated) / TCB / Guard Mutants | `{}` / `{}` / `{}` / {} | 0 violations / 100% mutants rejected |",
        m.agent_claims_proven_count.unwrap_or(0),
        m.agent_claims_violated_count.unwrap_or(0),
        m.agent_tcb_violation_count.unwrap_or(0),
        fmt_opt_f64(m.agent_guard_mutation_score_pct, 1, "%", "N/A")
    );
}

fn render_priority_hotspots_section(out: &mut String, priority_hotspots: &[PriorityHotspotRow]) {
    if priority_hotspots.is_empty() {
        return;
    }
    let _ = writeln!(out, "\n## Priority Hotspots (Refactor First)\n");
    let _ = writeln!(
        out,
        "| File | CodeHealth | 90d Revisions | Max CCog | SLOC | Tier | Top Offenders |"
    );
    let _ = writeln!(out, "| :--- | ---: | ---: | ---: | ---: | :--- | :--- |");
    for h in priority_hotspots {
        let offenders = if h.top_offenders.is_empty() {
            "-".to_string()
        } else {
            h.top_offenders.join(", ")
        };
        let _ = writeln!(
            out,
            "| `{}` | `{:.2}` | `{}` | `{}` | `{}` | {} | {} |",
            h.path, h.code_health, h.commits_90d, h.max_ccog, h.sloc, h.tier, offenders
        );
    }
}

fn render_function_offenders_section(
    out: &mut String,
    heading: &str,
    columns: &str,
    kind_label: &str,
    items: &[FunctionOffender],
    metrics_order: fn(&FunctionOffender) -> (usize, usize, usize),
) {
    if items.is_empty() {
        return;
    }
    let _ = writeln!(out, "\n## {heading}\n");
    let _ = writeln!(out, "{columns}");
    let _ = writeln!(out, "| :--- | :--- | ---: | ---: | ---: |");
    for f in items.iter().take(40) {
        let (c1, c2, c3) = metrics_order(f);
        let _ = writeln!(
            out,
            "| `{}:{}-{}` | `{}` | `{}` | `{}` | `{}` |",
            f.path, f.start_line, f.end_line, f.name, c1, c2, c3
        );
    }
    if items.len() > 40 {
        let _ = writeln!(
            out,
            "\n*Showing top 40 of {} {kind_label} (see `.codehealth/local-audit.json` for full list).*",
            items.len()
        );
    }
}

fn render_clones_section(out: &mut String, clone_pairs: &[ClonePair]) {
    if clone_pairs.is_empty() {
        return;
    }
    let _ = writeln!(out, "\n## Duplicated Code Blocks (M3)\n");
    for pair in clone_pairs.iter().take(25) {
        let _ = writeln!(
            out,
            "- **Type-1/2** (~{} SLOC): `{}:{}-{}` <-> `{}:{}-{}`",
            pair.sloc,
            pair.file_a,
            pair.start_a,
            pair.end_a,
            pair.file_b,
            pair.start_b,
            pair.end_b
        );
    }
    if clone_pairs.len() > 25 {
        let _ = writeln!(
            out,
            "\n*Showing top 25 of {} duplicated block pairs.*",
            clone_pairs.len()
        );
    }
}

fn render_cycles_section(out: &mut String, cycles: &[Vec<String>]) {
    if cycles.is_empty() {
        return;
    }
    let _ = writeln!(
        out,
        "\n## Architecture Cycles (M7: {} Cyclic SCCs)\n",
        cycles.len()
    );
    for (idx, cycle) in cycles.iter().enumerate() {
        let joined = cycle
            .iter()
            .map(|p| format!("`{p}`"))
            .collect::<Vec<_>>()
            .join(" <-> ");
        let _ = writeln!(
            out,
            "- **Cycle {} ({} files):** {}",
            idx + 1,
            cycle.len(),
            joined
        );
    }
}

fn render_secrets_section(out: &mut String, findings: &[SecretFinding]) {
    if findings.is_empty() {
        return;
    }
    let _ = writeln!(
        out,
        "\n## Hardcoded Secret Findings ({})\n",
        findings.len()
    );
    for s in findings {
        let _ = writeln!(out, "- `{}:{}` (`{}`)", s.path, s.line, s.rule);
    }
}
