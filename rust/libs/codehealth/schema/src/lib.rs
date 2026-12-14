use chrono::{DateTime, Datelike, NaiveDate, Utc, Weekday};
use platform_sinks::OutboundRecord;
use prost::Message;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use thiserror::Error;

pub use receipt_proto::codehealth::v1 as receipt_pb;
pub use report_proto::codehealth::v1::{CodeHealthMetrics, OrgContributor};

#[derive(Debug, Error)]
pub enum SchemaError {
    #[error("invalid JSON payload: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid Protobuf payload: {0}")]
    Proto(#[from] prost::DecodeError),
    #[error("validation failed: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct WireContributor {
    user_id: String,
    #[serde(default)]
    active_weeks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct WireMetrics {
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
    #[serde(default)]
    branch_coverage_pct: Option<f64>,
    assertion_density_100loc: f64,
    #[serde(default)]
    mutation_score_pct: Option<f64>,
    #[serde(default)]
    sast_high_per_kloc: Option<f64>,
    secrets_count: i64,
    satd_per_kloc: f64,
    agent_stub_count: i64,
    hallucinated_pkg_count: i64,
    osv_vuln_count: i64,
    restricted_license_count: i64,
    #[serde(default)]
    agent_eval_coverage_pct: Option<f64>,
    #[serde(default)]
    type_suppression_per_kloc: Option<f64>,
    silent_failure_count: i64,
    p50_change_size_loc: i64,
    large_change_pct: f64,
    test_cochange_pct: f64,
    top1_author_share_90d_pct: f64,

    #[serde(default)]
    contributors: Vec<WireContributor>,
    #[serde(default)]
    short_summary: Option<String>,
    #[serde(default)]
    findings_summary: Option<String>,
    #[serde(default)]
    handoff_override: bool,
    #[serde(default)]
    handoff_override_rationale: Option<String>,

    #[serde(default)]
    agent_claims_proven_count: Option<i64>,
    #[serde(default)]
    agent_claims_violated_count: Option<i64>,
    #[serde(default)]
    agent_tcb_violation_count: Option<i64>,
    #[serde(default)]
    agent_guard_mutation_score_pct: Option<f64>,
}

impl From<WireMetrics> for CodeHealthMetrics {
    fn from(w: WireMetrics) -> Self {
        Self {
            schema_version: w.schema_version,
            captured_at: w.captured_at,
            project_id: w.project_id,
            repo_slot: w.repo_slot,
            scope_mode: w.scope_mode,
            analyzer_version: w.analyzer_version,
            total_sloc: w.total_sloc,
            echs_score: w.echs_score,
            ai_friendliness_score: w.ai_friendliness_score,
            sqale_tdr_pct: w.sqale_tdr_pct,
            remediation_minutes: w.remediation_minutes,
            ccog_high_risk_pct: w.ccog_high_risk_pct,
            ccog_very_high_pct: w.ccog_very_high_pct,
            unit_size_high_risk_pct: w.unit_size_high_risk_pct,
            mccabe_high_risk_pct: w.mccabe_high_risk_pct,
            clone_density_pct: w.clone_density_pct,
            move_to_add_ratio: w.move_to_add_ratio,
            dead_symbol_pct: w.dead_symbol_pct,
            short_term_churn_14d_pct: w.short_term_churn_14d_pct,
            red_hotspot_count: w.red_hotspot_count,
            red_hotspot_sloc_pct: w.red_hotspot_sloc_pct,
            propagation_cost_pct: w.propagation_cost_pct,
            cyclic_component_count: w.cyclic_component_count,
            temporal_coupling_pct: w.temporal_coupling_pct,
            ai_authored_commit_pct: w.ai_authored_commit_pct,
            branch_coverage_pct: w.branch_coverage_pct,
            assertion_density_100loc: w.assertion_density_100loc,
            mutation_score_pct: w.mutation_score_pct,
            sast_high_per_kloc: w.sast_high_per_kloc,
            secrets_count: w.secrets_count,
            satd_per_kloc: w.satd_per_kloc,
            agent_stub_count: w.agent_stub_count,
            hallucinated_pkg_count: w.hallucinated_pkg_count,
            osv_vuln_count: w.osv_vuln_count,
            restricted_license_count: w.restricted_license_count,
            agent_eval_coverage_pct: w.agent_eval_coverage_pct,
            type_suppression_per_kloc: w.type_suppression_per_kloc,
            silent_failure_count: w.silent_failure_count,
            p50_change_size_loc: w.p50_change_size_loc,
            large_change_pct: w.large_change_pct,
            test_cochange_pct: w.test_cochange_pct,
            top1_author_share_90d_pct: w.top1_author_share_90d_pct,
            contributors: w
                .contributors
                .into_iter()
                .map(|c| OrgContributor {
                    user_id: c.user_id,
                    active_weeks: c.active_weeks,
                })
                .collect(),
            short_summary: w.short_summary.map(normalize_summary_ws),
            findings_summary: w.findings_summary.map(normalize_multiline_ws),
            handoff_override: w.handoff_override,
            handoff_override_rationale: w.handoff_override_rationale.map(normalize_summary_ws),
            agent_claims_proven_count: w.agent_claims_proven_count,
            agent_claims_violated_count: w.agent_claims_violated_count,
            agent_tcb_violation_count: w.agent_tcb_violation_count,
            agent_guard_mutation_score_pct: w.agent_guard_mutation_score_pct,
        }
    }
}

impl From<&CodeHealthMetrics> for WireMetrics {
    fn from(m: &CodeHealthMetrics) -> Self {
        Self {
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
            contributors: m
                .contributors
                .iter()
                .map(|c| WireContributor {
                    user_id: c.user_id.clone(),
                    active_weeks: c.active_weeks.clone(),
                })
                .collect(),
            short_summary: m.short_summary.clone(),
            findings_summary: m.findings_summary.clone(),
            handoff_override: m.handoff_override,
            handoff_override_rationale: m.handoff_override_rationale.clone(),
            agent_claims_proven_count: m.agent_claims_proven_count,
            agent_claims_violated_count: m.agent_claims_violated_count,
            agent_tcb_violation_count: m.agent_tcb_violation_count,
            agent_guard_mutation_score_pct: m.agent_guard_mutation_score_pct,
        }
    }
}

fn normalize_summary_ws(s: String) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn normalize_multiline_ws(s: String) -> String {
    s.replace("\r\n", "\n")
        .lines()
        .map(|l| l.trim_end())
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

fn slug_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9_-]{0,127}$").unwrap())
}

fn user_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9._-]{0,127}$").unwrap())
}

fn semver_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$").unwrap()
    })
}

fn check_range(name: &str, v: f64, min: f64, max: f64) -> Result<(), SchemaError> {
    if !v.is_finite() || v < min || v > max {
        return Err(SchemaError::Validation(format!(
            "{name} must be in [{min}, {max}], got {v}"
        )));
    }
    Ok(())
}

fn check_non_neg_f64(name: &str, v: f64) -> Result<(), SchemaError> {
    if !v.is_finite() || v < 0.0 {
        return Err(SchemaError::Validation(format!(
            "{name} must be finite and >= 0, got {v}"
        )));
    }
    Ok(())
}

fn check_non_neg_i64(name: &str, v: i64) -> Result<(), SchemaError> {
    if v < 0 {
        return Err(SchemaError::Validation(format!(
            "{name} must be >= 0, got {v}"
        )));
    }
    Ok(())
}

/// Validates all IP, PII, range, format, and domain invariants on `CodeHealthMetrics`.
pub fn validate(m: &CodeHealthMetrics) -> Result<(), SchemaError> {
    if m.schema_version != "1.0" {
        return Err(SchemaError::Validation(format!(
            "schema_version must be '1.0', got '{}'",
            m.schema_version
        )));
    }
    DateTime::parse_from_rfc3339(&m.captured_at).map_err(|e| {
        SchemaError::Validation(format!(
            "captured_at '{}' invalid RFC3339: {e}",
            m.captured_at
        ))
    })?;
    if !slug_re().is_match(&m.project_id) {
        return Err(SchemaError::Validation(format!(
            "project_id '{}' violates ^[a-z0-9][a-z0-9_-]{{0,127}}$",
            m.project_id
        )));
    }
    if !slug_re().is_match(&m.repo_slot) {
        return Err(SchemaError::Validation(format!(
            "repo_slot '{}' violates ^[a-z0-9][a-z0-9_-]{{0,127}}$",
            m.repo_slot
        )));
    }
    if !matches!(m.scope_mode.as_str(), "scoped_paths_only" | "full_repo_agg") {
        return Err(SchemaError::Validation(format!(
            "scope_mode '{}' must be 'scoped_paths_only' or 'full_repo_agg'",
            m.scope_mode
        )));
    }
    if !semver_re().is_match(&m.analyzer_version) {
        return Err(SchemaError::Validation(format!(
            "analyzer_version '{}' must be valid semver",
            m.analyzer_version
        )));
    }

    check_non_neg_i64("total_sloc", m.total_sloc)?;
    check_range("echs_score", m.echs_score, 1.0, 10.0)?;
    check_range("ai_friendliness_score", m.ai_friendliness_score, 1.0, 10.0)?;
    check_range("sqale_tdr_pct", m.sqale_tdr_pct, 0.0, 100.0)?;
    check_non_neg_i64("remediation_minutes", m.remediation_minutes)?;

    for (name, v) in [
        ("ccog_high_risk_pct", m.ccog_high_risk_pct),
        ("ccog_very_high_pct", m.ccog_very_high_pct),
        ("unit_size_high_risk_pct", m.unit_size_high_risk_pct),
        ("mccabe_high_risk_pct", m.mccabe_high_risk_pct),
        ("clone_density_pct", m.clone_density_pct),
        ("dead_symbol_pct", m.dead_symbol_pct),
        ("short_term_churn_14d_pct", m.short_term_churn_14d_pct),
        ("red_hotspot_sloc_pct", m.red_hotspot_sloc_pct),
        ("propagation_cost_pct", m.propagation_cost_pct),
        ("temporal_coupling_pct", m.temporal_coupling_pct),
        ("ai_authored_commit_pct", m.ai_authored_commit_pct),
        ("large_change_pct", m.large_change_pct),
        ("test_cochange_pct", m.test_cochange_pct),
        ("top1_author_share_90d_pct", m.top1_author_share_90d_pct),
    ] {
        check_range(name, v, 0.0, 100.0)?;
    }
    for (name, opt) in [
        ("branch_coverage_pct", m.branch_coverage_pct),
        ("mutation_score_pct", m.mutation_score_pct),
        ("agent_eval_coverage_pct", m.agent_eval_coverage_pct),
        ("agent_guard_mutation_score_pct", m.agent_guard_mutation_score_pct),
    ] {
        if let Some(v) = opt {
            check_range(name, v, 0.0, 100.0)?;
        }
    }

    for (name, v) in [
        ("move_to_add_ratio", m.move_to_add_ratio),
        ("assertion_density_100loc", m.assertion_density_100loc),
        ("satd_per_kloc", m.satd_per_kloc),
    ] {
        check_non_neg_f64(name, v)?;
    }
    for (name, opt) in [
        ("sast_high_per_kloc", m.sast_high_per_kloc),
        ("type_suppression_per_kloc", m.type_suppression_per_kloc),
    ] {
        if let Some(v) = opt {
            check_non_neg_f64(name, v)?;
        }
    }

    for (name, v) in [
        ("red_hotspot_count", m.red_hotspot_count),
        ("cyclic_component_count", m.cyclic_component_count),
        ("secrets_count", m.secrets_count),
        ("agent_stub_count", m.agent_stub_count),
        ("hallucinated_pkg_count", m.hallucinated_pkg_count),
        ("osv_vuln_count", m.osv_vuln_count),
        ("restricted_license_count", m.restricted_license_count),
        ("silent_failure_count", m.silent_failure_count),
        ("p50_change_size_loc", m.p50_change_size_loc),
    ] {
        check_non_neg_i64(name, v)?;
    }
    for (name, opt) in [
        ("agent_claims_proven_count", m.agent_claims_proven_count),
        ("agent_claims_violated_count", m.agent_claims_violated_count),
        ("agent_tcb_violation_count", m.agent_tcb_violation_count),
    ] {
        if let Some(v) = opt {
            check_non_neg_i64(name, v)?;
        }
    }

    let mut seen_users = BTreeSet::new();
    for c in &m.contributors {
        if c.user_id.contains('@') || !user_id_re().is_match(&c.user_id) {
            return Err(SchemaError::Validation(format!(
                "contributor user_id '{}' must be a bare slug matching ^[a-z0-9][a-z0-9._-]{{0,127}}$ (never raw email)",
                c.user_id
            )));
        }
        if !seen_users.insert(c.user_id.as_str()) {
            return Err(SchemaError::Validation(format!(
                "duplicate contributor user_id '{}'",
                c.user_id
            )));
        }
        let mut prev: Option<NaiveDate> = None;
        for w in &c.active_weeks {
            let d = NaiveDate::parse_from_str(w, "%Y-%m-%d").map_err(|e| {
                SchemaError::Validation(format!("active_week '{w}' invalid YYYY-MM-DD: {e}"))
            })?;
            if d.weekday() != Weekday::Mon {
                return Err(SchemaError::Validation(format!(
                    "active_week '{w}' must be an ISO Monday, got {:?}",
                    d.weekday()
                )));
            }
            if let Some(p) = prev {
                if d <= p {
                    return Err(SchemaError::Validation(format!(
                        "active_weeks for '{}' must be strictly sorted & deduplicated",
                        c.user_id
                    )));
                }
            }
            prev = Some(d);
        }
    }

    if let Some(s) = &m.short_summary {
        if s.chars().count() > 280 {
            return Err(SchemaError::Validation(
                "short_summary exceeds 280 chars".to_string(),
            ));
        }
    }
    if let Some(s) = &m.findings_summary {
        if s.chars().count() > 8192 {
            return Err(SchemaError::Validation(
                "findings_summary exceeds 8192 chars".to_string(),
            ));
        }
    }

    match (m.handoff_override, &m.handoff_override_rationale) {
        (true, None) => {
            return Err(SchemaError::Validation(
                "handoff_override=true requires handoff_override_rationale".to_string(),
            ));
        }
        (true, Some(r)) if r.trim().is_empty() => {
            return Err(SchemaError::Validation(
                "handoff_override_rationale must not be empty when handoff_override=true"
                    .to_string(),
            ));
        }
        (true, Some(r)) if r.chars().count() > 1024 => {
            return Err(SchemaError::Validation(
                "handoff_override_rationale exceeds 1024 chars".to_string(),
            ));
        }
        (false, Some(_)) => {
            return Err(SchemaError::Validation(
                "handoff_override_rationale must be omitted when handoff_override=false"
                    .to_string(),
            ));
        }
        _ => {}
    }

    Ok(())
}

/// Strictly decodes JSON bytes (`deny_unknown_fields`), normalizes summary whitespace, and validates.
pub fn from_strict_json(bytes: &[u8]) -> Result<CodeHealthMetrics, SchemaError> {
    let wire: WireMetrics = serde_json::from_slice(bytes)?;
    let metrics: CodeHealthMetrics = wire.into();
    validate(&metrics)?;
    Ok(metrics)
}

/// Decodes Protobuf wire bytes and validates domain invariants.
pub fn from_proto_bytes(bytes: &[u8]) -> Result<CodeHealthMetrics, SchemaError> {
    let mut metrics = CodeHealthMetrics::decode(bytes)?;
    metrics.short_summary = metrics.short_summary.map(normalize_summary_ws);
    metrics.findings_summary = metrics.findings_summary.map(normalize_multiline_ws);
    metrics.handoff_override_rationale =
        metrics.handoff_override_rationale.map(normalize_summary_ws);
    validate(&metrics)?;
    Ok(metrics)
}

/// Serializes `CodeHealthMetrics` into canonical `snake_case` JSON with numeric `int64` values.
pub fn to_wire_json(m: &CodeHealthMetrics) -> serde_json::Value {
    let wire = WireMetrics::from(m);
    serde_json::to_value(wire).expect("WireMetrics serialization cannot fail")
}

/// Serializes `CodeHealthMetrics` into a BigQuery `repo_snapshots` row (adds `snapshot_date` + `ingested_at`).
pub fn to_bigquery_row(
    m: &CodeHealthMetrics,
    ingested_at: DateTime<Utc>,
) -> Result<serde_json::Value, SchemaError> {
    validate(m)?;
    let captured = DateTime::parse_from_rfc3339(&m.captured_at)
        .map_err(|e| SchemaError::Validation(format!("invalid captured_at: {e}")))?
        .with_timezone(&Utc);
    let mut val = to_wire_json(m);
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "snapshot_date".to_string(),
            serde_json::Value::String(captured.format("%Y-%m-%d").to_string()),
        );
        obj.insert(
            "ingested_at".to_string(),
            serde_json::Value::String(ingested_at.to_rfc3339()),
        );
    }
    Ok(val)
}

/// Convenience wrapper for `to_bigquery_row` stamped with `Utc::now()`.
pub fn to_bigquery_row_now(m: &CodeHealthMetrics) -> Result<serde_json::Value, SchemaError> {
    to_bigquery_row(m, Utc::now())
}

/// Converts a validated `CodeHealthMetrics` into a reusable `platform_sinks::OutboundRecord`.
pub fn to_outbound_record(
    m: &CodeHealthMetrics,
    idempotency_key: impl Into<String>,
) -> Result<OutboundRecord, SchemaError> {
    validate(m)?;
    let mut attributes = BTreeMap::new();
    attributes.insert("schema_version".to_string(), m.schema_version.clone());
    attributes.insert("project_id".to_string(), m.project_id.clone());
    attributes.insert("repo_slot".to_string(), m.repo_slot.clone());
    Ok(OutboundRecord {
        idempotency_key: idempotency_key.into(),
        partition_key: Some(format!("{}:{}", m.project_id, m.repo_slot)),
        json: Some(to_wire_json(m)),
        proto_bytes: Some(m.encode_to_vec()),
        attributes,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HandoffCheck {
    pub id: String,
    pub label: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HandoffGateResult {
    pub ready: bool,
    pub overridden: bool,
    pub rationale: Option<String>,
    pub checks: Vec<HandoffCheck>,
}

/// Evaluates the canonical 6-check Handoff Readiness Gate.
pub fn evaluate_handoff_gate(m: &CodeHealthMetrics) -> HandoffGateResult {
    let checks = vec![
        HandoffCheck {
            id: "echs_score".into(),
            label: "ECHS Score >= 6.5".into(),
            passed: m.echs_score >= 6.5,
            detail: format!("{:.2} / 10.0", m.echs_score),
        },
        HandoffCheck {
            id: "sqale_tdr_pct".into(),
            label: "SQALE Tech Debt Ratio <= 10.0%".into(),
            passed: m.sqale_tdr_pct <= 10.0,
            detail: format!("{:.2}%", m.sqale_tdr_pct),
        },
        HandoffCheck {
            id: "secrets_count".into(),
            label: "Zero Hardcoded Secrets".into(),
            passed: m.secrets_count == 0,
            detail: format!("{} secret(s)", m.secrets_count),
        },
        HandoffCheck {
            id: "hallucinated_pkg_count".into(),
            label: "Zero Hallucinated Packages".into(),
            passed: m.hallucinated_pkg_count == 0,
            detail: format!("{} package(s)", m.hallucinated_pkg_count),
        },
        HandoffCheck {
            id: "osv_vuln_count".into(),
            label: "Zero Known OSV Vulnerabilities".into(),
            passed: m.osv_vuln_count == 0,
            detail: format!("{} vuln(s)", m.osv_vuln_count),
        },
        HandoffCheck {
            id: "agent_stub_count".into(),
            label: "Zero Unfinished Agent Stubs".into(),
            passed: m.agent_stub_count == 0,
            detail: format!("{} stub(s)", m.agent_stub_count),
        },
    ];
    let mut checks = checks;
    if m.agent_claims_violated_count.is_some() || m.agent_tcb_violation_count.is_some() {
        let violated = m.agent_claims_violated_count.unwrap_or(0);
        let tcb = m.agent_tcb_violation_count.unwrap_or(0);
        checks.push(HandoffCheck {
            id: "agent_verification".into(),
            label: "Zero Agent Control-Flow / TCB Violations".into(),
            passed: violated == 0 && tcb == 0,
            detail: format!("{violated} violated claim(s), {tcb} TCB violation(s)"),
        });
    }
    let all_passed = checks.iter().all(|c| c.passed);
    HandoffGateResult {
        ready: all_passed || m.handoff_override,
        overridden: m.handoff_override,
        rationale: m.handoff_override_rationale.clone(),
        checks,
    }
}

/// Helper returning a valid sample `CodeHealthMetrics` for tests and fixtures.
pub fn sample_valid_metrics() -> CodeHealthMetrics {
    CodeHealthMetrics {
        schema_version: "1.0".into(),
        captured_at: "2026-12-13T12:00:00Z".into(),
        project_id: "acme_platform".into(),
        repo_slot: "core_api".into(),
        scope_mode: "full_repo_agg".into(),
        analyzer_version: "0.1.0".into(),
        total_sloc: 12_400,
        echs_score: 8.1,
        ai_friendliness_score: 7.8,
        sqale_tdr_pct: 4.2,
        remediation_minutes: 95,
        ccog_high_risk_pct: 3.1,
        ccog_very_high_pct: 0.4,
        unit_size_high_risk_pct: 2.5,
        mccabe_high_risk_pct: 1.8,
        clone_density_pct: 1.2,
        move_to_add_ratio: 0.25,
        dead_symbol_pct: 2.0,
        short_term_churn_14d_pct: 4.5,
        red_hotspot_count: 1,
        red_hotspot_sloc_pct: 1.1,
        propagation_cost_pct: 12.0,
        cyclic_component_count: 0,
        temporal_coupling_pct: 6.0,
        ai_authored_commit_pct: 22.0,
        branch_coverage_pct: Some(81.5),
        assertion_density_100loc: 4.2,
        mutation_score_pct: None,
        sast_high_per_kloc: Some(0.0),
        secrets_count: 0,
        satd_per_kloc: 0.8,
        agent_stub_count: 0,
        hallucinated_pkg_count: 0,
        osv_vuln_count: 0,
        restricted_license_count: 0,
        agent_eval_coverage_pct: Some(75.0),
        type_suppression_per_kloc: Some(0.3),
        silent_failure_count: 0,
        p50_change_size_loc: 84,
        large_change_pct: 5.0,
        test_cochange_pct: 68.0,
        top1_author_share_90d_pct: 42.0,
        contributors: vec![OrgContributor {
            user_id: "alice".into(),
            active_weeks: vec!["2026-12-07".into(), "2026-12-14".into()],
        }],
        short_summary: Some("Healthy baseline with zero security blockers.".into()),
        findings_summary: Some("- No critical findings.".into()),
        handoff_override: false,
        handoff_override_rationale: None,
        agent_claims_proven_count: Some(4),
        agent_claims_violated_count: Some(0),
        agent_tcb_violation_count: Some(0),
        agent_guard_mutation_score_pct: Some(100.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_json_and_proto_and_outbound_record() {
        let m = sample_valid_metrics();
        validate(&m).expect("sample should be valid");

        let json_val = to_wire_json(&m);
        let bytes = serde_json::to_vec(&json_val).unwrap();
        let decoded_json = from_strict_json(&bytes).expect("strict json decode");
        assert_eq!(decoded_json.project_id, m.project_id);
        assert_eq!(decoded_json.total_sloc, 12_400);

        let rec = to_outbound_record(&m, "key-1").expect("outbound record");
        assert_eq!(rec.partition_key.as_deref(), Some("acme_platform:core_api"));
        let decoded_proto =
            from_proto_bytes(rec.proto_bytes.as_ref().unwrap()).expect("proto decode");
        assert_eq!(decoded_proto.echs_score, m.echs_score);

        let bq = to_bigquery_row(&m, Utc::now()).expect("bq row");
        assert_eq!(bq["snapshot_date"], "2026-12-13");
        assert!(bq["ingested_at"].is_string());
    }

    #[test]
    fn rejects_unknown_json_fields_and_raw_emails_and_non_monday() {
        let m = sample_valid_metrics();
        let mut json_val = to_wire_json(&m);
        json_val
            .as_object_mut()
            .unwrap()
            .insert("raw_source_code".into(), serde_json::json!("fn secret() {}"));
        let err = from_strict_json(&serde_json::to_vec(&json_val).unwrap()).unwrap_err();
        assert!(err.to_string().contains("unknown field"));

        let mut bad_email = sample_valid_metrics();
        bad_email.contributors[0].user_id = "alice@acme.io".into();
        assert!(validate(&bad_email).is_err());

        let mut bad_day = sample_valid_metrics();
        bad_day.contributors[0].active_weeks = vec!["2026-12-13".into()];
        assert!(validate(&bad_day).is_err());

        let mut bad_override = sample_valid_metrics();
        bad_override.handoff_override = true;
        bad_override.handoff_override_rationale = None;
        assert!(validate(&bad_override).is_err());
    }

    #[test]
    fn validates_phase_b_agent_verification_fields_and_handoff_gate() {
        let mut m = sample_valid_metrics();
        assert!(evaluate_handoff_gate(&m).ready);

        m.agent_claims_violated_count = Some(1);
        assert!(validate(&m).is_ok());
        assert!(!evaluate_handoff_gate(&m).ready);

        m.handoff_override = true;
        m.handoff_override_rationale = Some("Accepted pending trace capture".into());
        assert!(evaluate_handoff_gate(&m).ready);

        let mut neg = sample_valid_metrics();
        neg.agent_tcb_violation_count = Some(-1);
        assert!(validate(&neg).is_err());

        let mut bad_pct = sample_valid_metrics();
        bad_pct.agent_guard_mutation_score_pct = Some(105.0);
        assert!(validate(&bad_pct).is_err());
    }
}
