use codehealth_schema::CodeHealthMetrics;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScoreSummary {
    pub echs_score: f64,
    pub ai_friendliness_score: f64,
    pub sqale_tdr_pct: f64,
    pub remediation_minutes: i64,
}

pub struct ScoreInputs<'a> {
    pub metrics: &'a CodeHealthMetrics,
    pub high_ccog_fn_count: usize,
    pub high_size_fn_count: usize,
    pub total_satd: usize,
}

/// Computes ECHS (1.0..10.0), AI-Friendliness (1.0..10.0), SQALE TDR % (0..100),
/// and `remediation_minutes`.
pub fn compute_scores(inp: &ScoreInputs<'_>) -> ScoreSummary {
    let m = inp.metrics;
    let total_sloc = m.total_sloc.max(0) as f64;
    let remediation_minutes = compute_remediation_minutes(inp, total_sloc);

    // Development cost = 30 min / SLOC (standard SQALE constant)
    let dev_cost_minutes = total_sloc.max(1.0) * 30.0;
    let sqale_tdr_pct =
        round2(((remediation_minutes as f64 / dev_cost_minutes) * 100.0).clamp(0.0, 100.0));
    let echs_score = compute_echs_score(m, sqale_tdr_pct);
    let ai_friendliness_score = compute_ai_friendliness_score(m);

    ScoreSummary {
        echs_score,
        ai_friendliness_score,
        sqale_tdr_pct,
        remediation_minutes,
    }
}

fn compute_remediation_minutes(inp: &ScoreInputs<'_>, total_sloc: f64) -> i64 {
    let m = inp.metrics;
    let mut minutes = 0.0;
    minutes += inp.high_ccog_fn_count as f64 * 35.0;
    minutes += inp.high_size_fn_count as f64 * 25.0;
    minutes += inp.total_satd as f64 * 15.0;
    minutes += (m.clone_density_pct / 100.0) * total_sloc * 0.5;
    minutes += m.cyclic_component_count as f64 * 60.0;
    minutes += m.secrets_count as f64 * 45.0;
    minutes += m.osv_vuln_count as f64 * 30.0;
    minutes += m.hallucinated_pkg_count as f64 * 30.0;
    minutes += m.agent_stub_count as f64 * 40.0;
    minutes += m.silent_failure_count as f64 * 20.0;
    minutes += m.restricted_license_count as f64 * 60.0;
    minutes.round().max(0.0) as i64
}

fn compute_echs_score(m: &CodeHealthMetrics, sqale_tdr_pct: f64) -> f64 {
    let mut echs = 10.0;
    echs -= (m.ccog_high_risk_pct * 0.06).min(2.0);
    echs -= (m.ccog_very_high_pct * 0.10).min(1.5);
    echs -= (m.unit_size_high_risk_pct * 0.04).min(1.2);
    echs -= (m.clone_density_pct * 0.06).min(1.2);
    echs -= (m.dead_symbol_pct * 0.02).min(0.6);
    echs -= (m.propagation_cost_pct * 0.02).min(1.0);
    echs -= (m.cyclic_component_count as f64 * 0.3).min(1.2);
    echs -= (m.red_hotspot_sloc_pct * 0.06).min(1.2);
    echs -= (m.secrets_count as f64 * 1.5).min(3.0);
    echs -= (m.osv_vuln_count as f64 * 0.5).min(1.5);
    echs -= (m.agent_stub_count as f64 * 0.4).min(1.2);
    echs -= (m.silent_failure_count as f64 * 0.2).min(1.0);
    echs -= (sqale_tdr_pct * 0.08).min(1.5);
    round2(echs.clamp(1.0, 10.0))
}

fn compute_ai_friendliness_score(m: &CodeHealthMetrics) -> f64 {
    let mut ai = 10.0;
    ai -= (m.unit_size_high_risk_pct * 0.07).min(2.0);
    ai -= (m.ccog_high_risk_pct * 0.07).min(2.0);
    ai -= (m.propagation_cost_pct * 0.03).min(1.5);
    ai -= (m.dead_symbol_pct * 0.03).min(1.0);
    ai -= (m.clone_density_pct * 0.05).min(1.0);
    ai -= (m.agent_stub_count as f64 * 0.5).min(1.5);
    if let Some(ts_supp) = m.type_suppression_per_kloc {
        ai -= (ts_supp * 0.15).min(1.5);
    }
    if m.assertion_density_100loc < 1.0 && m.total_sloc > 200 {
        ai -= 0.5;
    }
    round2(ai.clamp(1.0, 10.0))
}

pub fn round2(v: f64) -> f64 {
    if !v.is_finite() {
        0.0
    } else {
        (v * 100.0).round() / 100.0
    }
}
