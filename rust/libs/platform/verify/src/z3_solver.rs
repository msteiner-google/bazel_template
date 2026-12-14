use crate::petri_ir::{PetriNetIr, Transition, sanitize_ident};
use crate::receipt::{ProvenClaim, ViolatedClaim};
use crate::spec::{ControlFlowSpec, LoopBoundSpec, SideEffectSpec};
use crate::z3_ffi::{SmtOutcome, check_smt2, z3_version_string};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

const DEFAULT_BMC_DEPTH: usize = 16;
const DEFAULT_TIMEOUT_MS: u32 = 5_000;

#[derive(Debug, Default)]
pub struct SolverReport {
    pub proven: Vec<ProvenClaim>,
    pub violated: Vec<ViolatedClaim>,
    pub unverified: Vec<String>,
    pub assumed: Vec<String>,
}

struct BmcClaimMeta<'a> {
    claim: String,
    solver: &'a str,
    depth: usize,
    proven_scope: String,
    violation_reason: String,
}

/// Runs embedded Z3 verification (P-invariants + k-bounded model checking) over a `PetriNetIr`.
pub fn verify_petri_net(ir: &PetriNetIr, spec: &ControlFlowSpec) -> SolverReport {
    let solver_ver = z3_version_string();
    let mut report = SolverReport::default();

    record_static_violations(ir, &mut report);
    if ir.places.is_empty() || ir.transitions.is_empty() {
        return report;
    }

    check_single_turn_in_flight(ir, spec, &solver_ver, &mut report);
    check_router_fallbacks(ir, spec, &solver_ver, &mut report);
    check_bounded_loops(ir, spec, &solver_ver, &mut report);
    check_side_effects(ir, spec, &solver_ver, &mut report);
    check_shared_state_races(ir, spec, &solver_ver, &mut report);
    check_deadlock_freedom(ir, spec, &solver_ver, &mut report);

    report
}

fn record_static_violations(ir: &PetriNetIr, report: &mut SolverReport) {
    for (claim, reason) in &ir.static_violations {
        report.violated.push(ViolatedClaim {
            claim: claim.clone(),
            reason: reason.clone(),
            counterexample_trace: Vec::new(),
        });
    }
}

fn record_bmc_outcome(
    meta: BmcClaimMeta<'_>,
    outcome: Result<Option<Vec<String>>, String>,
    report: &mut SolverReport,
) {
    match outcome {
        Ok(None) => report.proven.push(ProvenClaim {
            claim: meta.claim,
            solver: meta.solver.to_string(),
            method: format!("bmc(k={})", meta.depth),
            scope: meta.proven_scope,
        }),
        Ok(Some(trace)) => report.violated.push(ViolatedClaim {
            claim: meta.claim,
            reason: meta.violation_reason,
            counterexample_trace: trace,
        }),
        Err(err) => report.unverified.push(format!("{}: {err}", meta.claim)),
    }
}

fn check_single_turn_in_flight(
    ir: &PetriNetIr,
    spec: &ControlFlowSpec,
    solver_ver: &str,
    report: &mut SolverReport,
) {
    if !spec.defaults.single_turn_in_flight || !ir.places.iter().any(|p| p.id == "active_turns") {
        return;
    }
    let claim = "single_turn_in_flight";
    if try_prove_place_bound_p_invariant(ir, "active_turns", 1) {
        report.proven.push(ProvenClaim {
            claim: claim.to_string(),
            solver: solver_ver.to_string(),
            method: "p_invariant".to_string(),
            scope: "unbounded reachable markings".to_string(),
        });
        return;
    }
    let outcome = bmc_check_place_exceeds(ir, "active_turns", 1, DEFAULT_BMC_DEPTH);
    record_bmc_outcome(
        BmcClaimMeta {
            claim: claim.to_string(),
            solver: solver_ver,
            depth: DEFAULT_BMC_DEPTH,
            proven_scope: format!("bounded depth k={DEFAULT_BMC_DEPTH}"),
            violation_reason: "active_turns exceeds 1 concurrently".to_string(),
        },
        outcome,
        report,
    );
}

fn check_router_fallbacks(
    ir: &PetriNetIr,
    spec: &ControlFlowSpec,
    solver_ver: &str,
    report: &mut SolverReport,
) {
    if !spec.defaults.require_unknown_route_fallback {
        return;
    }
    for router in &ir.routers {
        let claim = format!("unknown_route_fallback:{}", router.name);
        if router.has_unknown_fallback {
            report.proven.push(ProvenClaim {
                claim,
                solver: solver_ver.to_string(),
                method: "static_dsm".to_string(),
                scope: format!("router {} ({} routes + _unknown)", router.name, router.routes.len()),
            });
        } else {
            report.violated.push(ViolatedClaim {
                claim,
                reason: format!(
                    "router '{}' does not handle unknown LLM route values",
                    router.name
                ),
                counterexample_trace: vec![format!("route:{} -> _unknown (unhandled)", router.name)],
            });
        }
    }
}

fn check_bounded_loops(
    ir: &PetriNetIr,
    spec: &ControlFlowSpec,
    solver_ver: &str,
    report: &mut SolverReport,
) {
    for loop_spec in &spec.loops {
        check_single_loop(ir, loop_spec, solver_ver, report);
    }
}

fn check_single_loop(
    ir: &PetriNetIr,
    loop_spec: &LoopBoundSpec,
    solver_ver: &str,
    report: &mut SolverReport,
) {
    let matching = find_loop_transitions(ir, &loop_spec.target);
    if matching.is_empty() {
        report.unverified.push(format!(
            "loop '{}' target '{}' not found in extracted Petri IR",
            loop_spec.name, loop_spec.target
        ));
        return;
    }

    let scope = format!("target={}, max_iterations={}", loop_spec.target, loop_spec.max_iterations);
    if try_prove_firing_count_p_invariant(ir, &matching, loop_spec.max_iterations) {
        report.proven.push(ProvenClaim {
            claim: loop_spec.name.clone(),
            solver: solver_ver.to_string(),
            method: "p_invariant".to_string(),
            scope: format!("{scope} (unbounded)"),
        });
        return;
    }

    let depth = (loop_spec.max_iterations as usize * 3 + 6).max(DEFAULT_BMC_DEPTH);
    let outcome = bmc_check_firing_count_exceeds(ir, &matching, loop_spec.max_iterations, depth);
    record_bmc_outcome(
        BmcClaimMeta {
            claim: loop_spec.name.clone(),
            solver: solver_ver,
            depth,
            proven_scope: scope,
            violation_reason: format!(
                "loop '{}' can exceed max_iterations={}",
                loop_spec.target, loop_spec.max_iterations
            ),
        },
        outcome,
        report,
    );
}

fn find_loop_transitions(ir: &PetriNetIr, target: &str) -> Vec<usize> {
    ir.transitions
        .iter()
        .enumerate()
        .filter(|(_, t)| {
            t.loop_target.as_deref() == Some(target) || t.id == target || t.label == target
        })
        .map(|(i, _)| i)
        .collect()
}

fn find_tool_transitions(ir: &PetriNetIr, name: &str) -> Vec<usize> {
    ir.transitions
        .iter()
        .enumerate()
        .filter(|(_, t)| t.tool.as_deref() == Some(name) || t.id == name || t.label == name)
        .map(|(i, _)| i)
        .collect()
}

fn check_side_effects(
    ir: &PetriNetIr,
    spec: &ControlFlowSpec,
    solver_ver: &str,
    report: &mut SolverReport,
) {
    for se in &spec.side_effects {
        check_single_side_effect(ir, se, solver_ver, report);
    }
}

fn check_single_side_effect(
    ir: &PetriNetIr,
    se: &SideEffectSpec,
    solver_ver: &str,
    report: &mut SolverReport,
) {
    let matching = find_tool_transitions(ir, &se.tool);
    if matching.is_empty() {
        report.unverified.push(format!(
            "side_effect '{}' tool '{}' not found in extracted Petri IR",
            se.name, se.tool
        ));
        return;
    }

    check_side_effect_bound(ir, se, &matching, solver_ver, report);
    for prereq in &se.preceded_by {
        check_side_effect_precedence(ir, se, prereq, &matching, solver_ver, report);
    }
}

fn check_side_effect_bound(
    ir: &PetriNetIr,
    se: &SideEffectSpec,
    matching: &[usize],
    solver_ver: &str,
    report: &mut SolverReport,
) {
    if try_prove_firing_count_p_invariant(ir, matching, se.max_executions_per_turn) {
        record_side_effect_p_invariant(ir, se, matching, solver_ver, report);
        return;
    }
    let outcome =
        bmc_check_firing_count_exceeds(ir, matching, se.max_executions_per_turn, DEFAULT_BMC_DEPTH);
    record_bmc_outcome(
        BmcClaimMeta {
            claim: se.name.clone(),
            solver: solver_ver,
            depth: DEFAULT_BMC_DEPTH,
            proven_scope: format!("tool={}, max={}", se.tool, se.max_executions_per_turn),
            violation_reason: format!(
                "irreversible tool '{}' can fire more than {} time(s) per turn",
                se.tool, se.max_executions_per_turn
            ),
        },
        outcome,
        report,
    );
}

fn record_side_effect_p_invariant(
    ir: &PetriNetIr,
    se: &SideEffectSpec,
    matching: &[usize],
    solver_ver: &str,
    report: &mut SolverReport,
) {
    let has_assumed_guard = matching
        .iter()
        .any(|&idx| ir.transitions[idx].is_assumed_guard);
    let qualifier = if has_assumed_guard {
        "via assumed guard/axiom"
    } else {
        "structural permit/DAG"
    };
    if has_assumed_guard {
        report.assumed.push(format!(
            "{}: bounded <= {} relying on assumed guard",
            se.name, se.max_executions_per_turn
        ));
    }
    report.proven.push(ProvenClaim {
        claim: se.name.clone(),
        solver: solver_ver.to_string(),
        method: "p_invariant".to_string(),
        scope: format!(
            "tool={}, max={} ({qualifier})",
            se.tool, se.max_executions_per_turn
        ),
    });
}

fn check_side_effect_precedence(
    ir: &PetriNetIr,
    se: &SideEffectSpec,
    prereq: &str,
    matching: &[usize],
    solver_ver: &str,
    report: &mut SolverReport,
) {
    let prereq_indices = find_tool_transitions(ir, prereq);
    let ord_claim = format!("{}:preceded_by:{}", se.name, prereq);
    if prereq_indices.is_empty() {
        report.violated.push(ViolatedClaim {
            claim: ord_claim,
            reason: format!(
                "required prerequisite '{}' for tool '{}' is absent from workflow graph",
                prereq, se.tool
            ),
            counterexample_trace: vec![format!("missing prerequisite: {prereq}")],
        });
        return;
    }

    let outcome =
        bmc_check_precedence_violated(ir, matching, &prereq_indices, DEFAULT_BMC_DEPTH);
    record_bmc_outcome(
        BmcClaimMeta {
            claim: ord_claim,
            solver: solver_ver,
            depth: DEFAULT_BMC_DEPTH,
            proven_scope: format!("{} precedes {}", prereq, se.tool),
            violation_reason: format!(
                "tool '{}' can execute without prerequisite '{}' firing first",
                se.tool, prereq
            ),
        },
        outcome,
        report,
    );
}

fn check_shared_state_races(
    ir: &PetriNetIr,
    spec: &ControlFlowSpec,
    solver_ver: &str,
    report: &mut SolverReport,
) {
    if !spec.defaults.forbid_shared_state_races {
        return;
    }
    let writers_by_key = collect_non_commutative_writers(ir);
    let mut checked_any = false;
    let mut race_found = false;
    for (key, writers) in writers_by_key {
        if writers.len() < 2 {
            continue;
        }
        checked_any = true;
        if check_key_writer_pairs(ir, &key, &writers, report) {
            race_found = true;
        }
    }
    if checked_any && !race_found {
        report.proven.push(ProvenClaim {
            claim: "forbid_shared_state_races".to_string(),
            solver: solver_ver.to_string(),
            method: format!("bmc(k={DEFAULT_BMC_DEPTH})"),
            scope: "all parallel non-commutative state key writes".to_string(),
        });
    }
}

fn collect_non_commutative_writers(ir: &PetriNetIr) -> BTreeMap<String, Vec<usize>> {
    let mut writers_by_key: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (ti, t) in ir.transitions.iter().enumerate() {
        for w in &t.state_writes {
            if !w.commutative_reducer {
                writers_by_key.entry(w.key.clone()).or_default().push(ti);
            }
        }
    }
    writers_by_key
}

fn check_key_writer_pairs(
    ir: &PetriNetIr,
    key: &str,
    writers: &[usize],
    report: &mut SolverReport,
) -> bool {
    let mut race_found = false;
    for i in 0..writers.len() {
        for &b in &writers[(i + 1)..] {
            if check_writer_pair(ir, key, writers[i], b, report) {
                race_found = true;
            }
        }
    }
    race_found
}

fn check_writer_pair(
    ir: &PetriNetIr,
    key: &str,
    a: usize,
    b: usize,
    report: &mut SolverReport,
) -> bool {
    match bmc_check_concurrently_enabled(ir, a, b, DEFAULT_BMC_DEPTH) {
        Ok(Some(trace)) => {
            report.violated.push(ViolatedClaim {
                claim: format!("shared_state_race:{key}"),
                reason: format!(
                    "parallel transitions '{}' and '{}' both write non-commutative state key '{}'",
                    ir.transitions[a].id, ir.transitions[b].id, key
                ),
                counterexample_trace: trace,
            });
            true
        }
        Ok(None) => false,
        Err(err) => {
            report
                .unverified
                .push(format!("shared_state_race:{key}: {err}"));
            false
        }
    }
}

fn check_deadlock_freedom(
    ir: &PetriNetIr,
    spec: &ControlFlowSpec,
    solver_ver: &str,
    report: &mut SolverReport,
) {
    if !spec.defaults.deadlock_free || !ir.places.iter().any(|p| p.is_terminal) {
        return;
    }
    let outcome = bmc_check_deadlock(ir, DEFAULT_BMC_DEPTH);
    record_bmc_outcome(
        BmcClaimMeta {
            claim: "deadlock_free".to_string(),
            solver: solver_ver,
            depth: DEFAULT_BMC_DEPTH,
            proven_scope: "no non-terminal deadlocked marking reachable".to_string(),
            violation_reason: "reachable non-terminal marking has no enabled transition".to_string(),
        },
        outcome,
        report,
    );
}

fn declare_weight_vars(smt: &mut String, place_count: usize) {
    for i in 0..place_count {
        let _ = writeln!(smt, "(declare-const w_{i} Int)");
        let _ = writeln!(smt, "(assert (>= w_{i} 0))");
    }
}

fn transition_delta_terms(t: &Transition, p_idx: &BTreeMap<String, usize>) -> Vec<String> {
    let mut delta: BTreeMap<usize, i64> = BTreeMap::new();
    for (p, w) in &t.inputs {
        if let Some(&i) = p_idx.get(p) {
            *delta.entry(i).or_default() -= *w as i64;
        }
    }
    for (p, w) in &t.outputs {
        if let Some(&i) = p_idx.get(p) {
            *delta.entry(i).or_default() += *w as i64;
        }
    }
    delta
        .into_iter()
        .filter(|(_, d)| *d != 0)
        .map(|(i, d)| format!("(* {} w_{i})", fmt_int(d)))
        .collect()
}

fn assert_initial_marking_bound(smt: &mut String, ir: &PetriNetIr, max_bound: u32) {
    let m0_terms: Vec<String> = ir
        .places
        .iter()
        .enumerate()
        .filter(|(_, p)| p.initial_tokens > 0)
        .map(|(i, p)| format!("(* {} w_{i})", p.initial_tokens))
        .collect();
    let _ = writeln!(
        smt,
        "(assert (<= (+ 0 {}) {}))",
        m0_terms.join(" "),
        max_bound
    );
}

/// Unbounded P-invariant proof via Z3:
/// Finds integer place weights `w_p >= 0` such that `w(target_place) >= 1`,
/// for every transition `t`, `sum_p w_p * (out(p,t) - in(p,t)) <= 0`,
/// and `sum_p w_p * M0(p) <= max_bound`.
/// If SAT, then for ALL reachable markings `M`, `M(target_place) <= w · M <= w · M0 <= max_bound`!
fn try_prove_place_bound_p_invariant(ir: &PetriNetIr, target_place: &str, max_bound: u32) -> bool {
    let p_idx = ir.place_index();
    let Some(&target_i) = p_idx.get(target_place) else {
        return false;
    };

    let mut smt = String::from("(set-logic QF_LIA)\n");
    declare_weight_vars(&mut smt, ir.places.len());
    let _ = writeln!(smt, "(assert (>= w_{target_i} 1))");

    for t in &ir.transitions {
        let terms = transition_delta_terms(t, &p_idx);
        if !terms.is_empty() {
            let _ = writeln!(smt, "(assert (<= (+ 0 {}) 0))", terms.join(" "));
        }
    }
    assert_initial_marking_bound(&mut smt, ir, max_bound);

    matches!(check_smt2(&smt, DEFAULT_TIMEOUT_MS), Ok(SmtOutcome::Sat { .. }))
}

/// Unbounded P-invariant proof that total firings of `target_transitions` never exceed `max_bound`.
/// Adds a virtual accumulator place `acc` incremented by 1 on each target transition and searches for
/// a non-negative P-invariant `w` with `w(acc) = 1`, `C^T w <= 0`, and `M0 · w <= max_bound`.
fn try_prove_firing_count_p_invariant(
    ir: &PetriNetIr,
    target_transitions: &[usize],
    max_bound: u32,
) -> bool {
    let target_set: BTreeSet<usize> = target_transitions.iter().copied().collect();
    let p_idx = ir.place_index();
    let mut smt = String::from("(set-logic QF_LIA)\n");
    declare_weight_vars(&mut smt, ir.places.len());

    for (ti, t) in ir.transitions.iter().enumerate() {
        let mut terms = transition_delta_terms(t, &p_idx);
        if target_set.contains(&ti) {
            terms.push("1".to_string());
        }
        if !terms.is_empty() {
            let _ = writeln!(smt, "(assert (<= (+ 0 {}) 0))", terms.join(" "));
        }
    }
    assert_initial_marking_bound(&mut smt, ir, max_bound);

    matches!(check_smt2(&smt, DEFAULT_TIMEOUT_MS), Ok(SmtOutcome::Sat { .. }))
}

/// Emits standard k-step Petri-net BMC transition relation into `smt`.
/// Variables:
/// - `m_{step}_{p_idx}`: Int >= 0 (marking of place `p_idx` at step `step` in 0..=depth)
/// - `f_{step}_{t_idx}`: Int in {0, 1} (whether transition `t_idx` fired at step `step` in 0..depth)
/// Note: supports interleaving (at most one transition fires per step, or 0 for stutter).
fn emit_bmc_prefix(smt: &mut String, ir: &PetriNetIr, depth: usize) {
    let p_idx = ir.place_index();
    let _ = writeln!(smt, "(set-logic QF_LIA)");
    emit_marking_decls_and_init(smt, ir, depth);
    for step in 0..depth {
        emit_step_fire_vars(smt, ir.transitions.len(), step);
        emit_step_enabledness(smt, ir, &p_idx, step);
        emit_step_state_updates(smt, ir, &p_idx, step);
    }
}

fn emit_marking_decls_and_init(smt: &mut String, ir: &PetriNetIr, depth: usize) {
    for step in 0..=depth {
        for pi in 0..ir.places.len() {
            let _ = writeln!(smt, "(declare-const m_{step}_{pi} Int)");
            let _ = writeln!(smt, "(assert (>= m_{step}_{pi} 0))");
        }
    }
    for (pi, p) in ir.places.iter().enumerate() {
        let _ = writeln!(smt, "(assert (= m_0_{pi} {}))", p.initial_tokens);
    }
}

fn emit_step_fire_vars(smt: &mut String, transition_count: usize, step: usize) {
    let mut fire_vars = Vec::with_capacity(transition_count);
    for ti in 0..transition_count {
        let v = format!("f_{step}_{ti}");
        let _ = writeln!(smt, "(declare-const {v} Int)");
        let _ = writeln!(smt, "(assert (or (= {v} 0) (= {v} 1)))");
        fire_vars.push(v);
    }
    let _ = writeln!(smt, "(assert (<= (+ 0 {}) 1))", fire_vars.join(" "));
}

fn emit_step_enabledness(
    smt: &mut String,
    ir: &PetriNetIr,
    p_idx: &BTreeMap<String, usize>,
    step: usize,
) {
    for (ti, t) in ir.transitions.iter().enumerate() {
        let conds = transition_enabled_conds(t, p_idx, step);
        if !conds.is_empty() {
            let _ = writeln!(
                smt,
                "(assert (=> (= f_{step}_{ti} 1) (and {})))",
                conds.join(" ")
            );
        }
    }
}

fn transition_enabled_conds(
    t: &Transition,
    p_idx: &BTreeMap<String, usize>,
    step: usize,
) -> Vec<String> {
    let mut conds = Vec::new();
    for (p, w) in &t.inputs {
        if let Some(&pi) = p_idx.get(p) {
            conds.push(format!("(>= m_{step}_{pi} {w})"));
        }
    }
    for p in &t.inhibitors {
        if let Some(&pi) = p_idx.get(p) {
            conds.push(format!("(= m_{step}_{pi} 0)"));
        }
    }
    conds
}

fn emit_step_state_updates(
    smt: &mut String,
    ir: &PetriNetIr,
    p_idx: &BTreeMap<String, usize>,
    step: usize,
) {
    let next = step + 1;
    for pi in 0..ir.places.len() {
        let terms = place_update_terms(ir, p_idx, pi, step);
        let _ = writeln!(smt, "(assert (= m_{next}_{pi} (+ {})))", terms.join(" "));
    }
}

fn place_update_terms(
    ir: &PetriNetIr,
    p_idx: &BTreeMap<String, usize>,
    pi: usize,
    step: usize,
) -> Vec<String> {
    let mut terms = vec![format!("m_{step}_{pi}")];
    for (ti, t) in ir.transitions.iter().enumerate() {
        let delta = transition_place_delta(t, p_idx, pi);
        if delta != 0 {
            terms.push(format!("(* {} f_{step}_{ti})", fmt_int(delta)));
        }
    }
    terms
}

fn transition_place_delta(t: &Transition, p_idx: &BTreeMap<String, usize>, pi: usize) -> i64 {
    let mut delta: i64 = 0;
    for (p, w) in &t.inputs {
        if p_idx.get(p) == Some(&pi) {
            delta -= *w as i64;
        }
    }
    for (p, w) in &t.outputs {
        if p_idx.get(p) == Some(&pi) {
            delta += *w as i64;
        }
    }
    delta
}

fn solve_bmc_trace(
    smt: &str,
    ir: &PetriNetIr,
    depth: usize,
) -> Result<Option<Vec<String>>, String> {
    match check_smt2(smt, DEFAULT_TIMEOUT_MS)? {
        SmtOutcome::Unsat => Ok(None),
        SmtOutcome::Sat { ints, .. } => Ok(Some(extract_trace(ir, &ints, depth))),
        SmtOutcome::Unknown(msg) => Err(msg),
    }
}

fn extract_trace(ir: &PetriNetIr, ints: &BTreeMap<String, i64>, depth: usize) -> Vec<String> {
    let mut trace = Vec::new();
    for step in 0..depth {
        for (ti, t) in ir.transitions.iter().enumerate() {
            let key = format!("f_{step}_{ti}");
            if ints.get(&key) == Some(&1) {
                trace.push(format!("step {step}: {}", t.id));
            }
        }
    }
    trace
}

fn bmc_check_place_exceeds(
    ir: &PetriNetIr,
    place: &str,
    max_bound: u32,
    depth: usize,
) -> Result<Option<Vec<String>>, String> {
    let p_idx = ir.place_index();
    let Some(&pi) = p_idx.get(place) else {
        return Ok(None);
    };
    let mut smt = String::new();
    emit_bmc_prefix(&mut smt, ir, depth);
    let clauses: Vec<String> = (0..=depth)
        .map(|s| format!("(> m_{s}_{pi} {max_bound})"))
        .collect();
    let _ = writeln!(smt, "(assert (or {}))", clauses.join(" "));
    solve_bmc_trace(&smt, ir, depth)
}

fn bmc_check_firing_count_exceeds(
    ir: &PetriNetIr,
    target_transitions: &[usize],
    max_bound: u32,
    depth: usize,
) -> Result<Option<Vec<String>>, String> {
    let mut smt = String::new();
    emit_bmc_prefix(&mut smt, ir, depth);
    let mut sum_terms = Vec::new();
    for step in 0..depth {
        for &ti in target_transitions {
            sum_terms.push(format!("f_{step}_{ti}"));
        }
    }
    let _ = writeln!(smt, "(assert (> (+ 0 {}) {max_bound}))", sum_terms.join(" "));
    solve_bmc_trace(&smt, ir, depth)
}

fn bmc_check_precedence_violated(
    ir: &PetriNetIr,
    target_transitions: &[usize],
    prereq_transitions: &[usize],
    depth: usize,
) -> Result<Option<Vec<String>>, String> {
    let mut smt = String::new();
    emit_bmc_prefix(&mut smt, ir, depth);
    let bad_steps: Vec<String> = (0..depth)
        .map(|s| step_precedence_violation(target_transitions, prereq_transitions, s))
        .collect();
    let _ = writeln!(smt, "(assert (or {}))", bad_steps.join(" "));
    solve_bmc_trace(&smt, ir, depth)
}

fn step_precedence_violation(
    target_transitions: &[usize],
    prereq_transitions: &[usize],
    s: usize,
) -> String {
    let target_fired: Vec<String> = target_transitions
        .iter()
        .map(|&ti| format!("(= f_{s}_{ti} 1)"))
        .collect();
    let target_expr = format!("(or {})", target_fired.join(" "));

    let mut no_prereq = Vec::new();
    for prev in 0..s {
        for &pi in prereq_transitions {
            no_prereq.push(format!("(= f_{prev}_{pi} 0)"));
        }
    }
    if no_prereq.is_empty() {
        target_expr
    } else {
        format!("(and {target_expr} {})", no_prereq.join(" "))
    }
}

fn bmc_check_concurrently_enabled(
    ir: &PetriNetIr,
    ti_a: usize,
    ti_b: usize,
    depth: usize,
) -> Result<Option<Vec<String>>, String> {
    let p_idx = ir.place_index();
    let ta = &ir.transitions[ti_a];
    let tb = &ir.transitions[ti_b];
    let combined_in = combined_input_demands(ta, tb, &p_idx);

    let race_steps: Vec<String> = (0..=depth)
        .filter_map(|s| step_race_clause(s, &combined_in, ta, tb, &p_idx))
        .collect();
    if race_steps.is_empty() {
        return Ok(None);
    }

    let mut smt = String::new();
    emit_bmc_prefix(&mut smt, ir, depth);
    let _ = writeln!(smt, "(assert (or {}))", race_steps.join(" "));

    let mut outcome = solve_bmc_trace(&smt, ir, depth)?;
    if let Some(ref mut trace) = outcome {
        trace.push(format!(
            "concurrently enabled: {} || {}",
            sanitize_ident(&ta.id),
            sanitize_ident(&tb.id)
        ));
    }
    Ok(outcome)
}

fn combined_input_demands(
    ta: &Transition,
    tb: &Transition,
    p_idx: &BTreeMap<String, usize>,
) -> BTreeMap<usize, u32> {
    let mut combined: BTreeMap<usize, u32> = BTreeMap::new();
    for (p, w) in ta.inputs.iter().chain(tb.inputs.iter()) {
        if let Some(&pi) = p_idx.get(p) {
            *combined.entry(pi).or_default() += *w;
        }
    }
    combined
}

fn step_race_clause(
    s: usize,
    combined_in: &BTreeMap<usize, u32>,
    ta: &Transition,
    tb: &Transition,
    p_idx: &BTreeMap<String, usize>,
) -> Option<String> {
    let mut conds = Vec::new();
    for (&pi, &w) in combined_in {
        conds.push(format!("(>= m_{s}_{pi} {w})"));
    }
    for p in ta.inhibitors.iter().chain(tb.inhibitors.iter()) {
        if let Some(&pi) = p_idx.get(p) {
            conds.push(format!("(= m_{s}_{pi} 0)"));
        }
    }
    (!conds.is_empty()).then(|| format!("(and {})", conds.join(" ")))
}

fn bmc_check_deadlock(ir: &PetriNetIr, depth: usize) -> Result<Option<Vec<String>>, String> {
    let p_idx = ir.place_index();
    let terminal_indices: Vec<usize> = ir
        .places
        .iter()
        .enumerate()
        .filter(|(_, p)| p.is_terminal)
        .map(|(i, _)| i)
        .collect();
    if terminal_indices.is_empty() {
        return Ok(None);
    }

    let mut smt = String::new();
    emit_bmc_prefix(&mut smt, ir, depth);
    let dead_steps: Vec<String> = (0..=depth)
        .map(|s| step_deadlock_clause(ir, &p_idx, &terminal_indices, s))
        .collect();
    let _ = writeln!(smt, "(assert (or {}))", dead_steps.join(" "));
    solve_bmc_trace(&smt, ir, depth)
}

fn step_deadlock_clause(
    ir: &PetriNetIr,
    p_idx: &BTreeMap<String, usize>,
    terminal_indices: &[usize],
    s: usize,
) -> String {
    let non_terminal: Vec<String> = terminal_indices
        .iter()
        .map(|&pi| format!("(= m_{s}_{pi} 0)"))
        .collect();
    let all_disabled: Vec<String> = ir
        .transitions
        .iter()
        .map(|t| transition_disabled_expr(t, p_idx, s))
        .collect();
    format!("(and {} {})", non_terminal.join(" "), all_disabled.join(" "))
}

fn transition_disabled_expr(
    t: &Transition,
    p_idx: &BTreeMap<String, usize>,
    s: usize,
) -> String {
    let mut dis_reasons = Vec::new();
    for (p, w) in &t.inputs {
        if let Some(&pi) = p_idx.get(p) {
            dis_reasons.push(format!("(< m_{s}_{pi} {w})"));
        }
    }
    for p in &t.inhibitors {
        if let Some(&pi) = p_idx.get(p) {
            dis_reasons.push(format!("(> m_{s}_{pi} 0)"));
        }
    }
    if dis_reasons.is_empty() {
        "false".to_string()
    } else {
        format!("(or {})", dis_reasons.join(" "))
    }
}

fn fmt_int(v: i64) -> String {
    if v < 0 {
        format!("(- {})", -v)
    } else {
        v.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::petri_ir::{StateWrite, Transition};
    use crate::spec::{ControlFlowDefaults, LoopBoundSpec, SideEffectSpec};

    #[test]
    fn proves_permit_guarded_commit_unbounded() {
        let mut ir = PetriNetIr::new("permit_net", "adk_python");
        ir.add_place("start", 1);
        ir.add_permit_place("refund_permit", 1);
        ir.add_terminal_place("done");

        // Fan-out to two concurrent branches
        ir.add_transition(Transition {
            id: "fan_out".into(),
            label: "fan_out".into(),
            inputs: vec![("start".into(), 1)],
            outputs: vec![("branch_a".into(), 1), ("branch_b".into(), 1)],
            inhibitors: vec![],
            tool: None,
            loop_target: None,
            state_writes: vec![],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });
        // Both branches consume the single-use permit token
        ir.add_transition(Transition {
            id: "commit_a".into(),
            label: "issue_refund".into(),
            inputs: vec![("branch_a".into(), 1), ("refund_permit".into(), 1)],
            outputs: vec![("done".into(), 1)],
            inhibitors: vec![],
            tool: Some("issue_refund".into()),
            loop_target: None,
            state_writes: vec![],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });
        ir.add_transition(Transition {
            id: "commit_b".into(),
            label: "issue_refund".into(),
            inputs: vec![("branch_b".into(), 1), ("refund_permit".into(), 1)],
            outputs: vec![("done".into(), 1)],
            inhibitors: vec![],
            tool: Some("issue_refund".into()),
            loop_target: None,
            state_writes: vec![],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });

        let cf = ControlFlowSpec {
            defaults: ControlFlowDefaults {
                deadlock_free: false,
                ..Default::default()
            },
            loops: vec![],
            side_effects: vec![SideEffectSpec {
                name: "at_most_one_refund".into(),
                tool: "issue_refund".into(),
                max_executions_per_turn: 1,
                preceded_by: vec![],
            }],
            allow_approximated_nodes: vec![],
        };

        let rep = verify_petri_net(&ir, &cf);
        assert!(rep.violated.is_empty(), "violations: {:?}", rep.violated);
        assert_eq!(rep.proven.len(), 1);
        assert_eq!(rep.proven[0].method, "p_invariant");
    }

    #[test]
    fn catches_unprotected_parallel_double_commit_with_trace() {
        let mut ir = PetriNetIr::new("racy_net", "langgraph_py");
        ir.add_place("start", 1);
        ir.add_terminal_place("done");

        ir.add_transition(Transition {
            id: "fan_out".into(),
            label: "fan_out".into(),
            inputs: vec![("start".into(), 1)],
            outputs: vec![("branch_a".into(), 1), ("branch_b".into(), 1)],
            inhibitors: vec![],
            tool: None,
            loop_target: None,
            state_writes: vec![],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });
        // Check-then-act race: both check inhibitor `committed == 0` separately before writing, or no permit!
        ir.add_transition(Transition {
            id: "commit_a".into(),
            label: "issue_refund".into(),
            inputs: vec![("branch_a".into(), 1)],
            outputs: vec![("done".into(), 1)],
            inhibitors: vec![],
            tool: Some("issue_refund".into()),
            loop_target: None,
            state_writes: vec![StateWrite {
                key: "refund_status".into(),
                commutative_reducer: false,
            }],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });
        ir.add_transition(Transition {
            id: "commit_b".into(),
            label: "issue_refund".into(),
            inputs: vec![("branch_b".into(), 1)],
            outputs: vec![("done".into(), 1)],
            inhibitors: vec![],
            tool: Some("issue_refund".into()),
            loop_target: None,
            state_writes: vec![StateWrite {
                key: "refund_status".into(),
                commutative_reducer: false,
            }],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });

        let cf = ControlFlowSpec {
            defaults: ControlFlowDefaults {
                deadlock_free: false,
                ..Default::default()
            },
            loops: vec![],
            side_effects: vec![SideEffectSpec {
                name: "at_most_one_refund".into(),
                tool: "issue_refund".into(),
                max_executions_per_turn: 1,
                preceded_by: vec![],
            }],
            allow_approximated_nodes: vec![],
        };

        let rep = verify_petri_net(&ir, &cf);
        assert!(
            rep.violated.iter().any(|v| v.claim == "at_most_one_refund" && !v.counterexample_trace.is_empty()),
            "expected counterexample for double commit: {:?}",
            rep.violated
        );
        assert!(
            rep.violated
                .iter()
                .any(|v| v.claim == "shared_state_race:refund_status"),
            "expected shared state race violation: {:?}",
            rep.violated
        );
    }

    #[test]
    fn proves_bounded_loop_and_rejects_unbounded_loop() {
        let mut bounded = PetriNetIr::new("bounded_loop", "adk_python");
        bounded.add_place("in_loop", 1);
        bounded.add_permit_place("loop_budget", 3);
        bounded.add_terminal_place("done");
        bounded.add_transition(Transition {
            id: "clarify".into(),
            label: "clarify".into(),
            inputs: vec![("in_loop".into(), 1), ("loop_budget".into(), 1)],
            outputs: vec![("in_loop".into(), 1)],
            inhibitors: vec![],
            tool: None,
            loop_target: Some("clarify".into()),
            state_writes: vec![],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });
        bounded.add_transition(Transition {
            id: "exit_loop".into(),
            label: "exit".into(),
            inputs: vec![("in_loop".into(), 1)],
            outputs: vec![("done".into(), 1)],
            inhibitors: vec![],
            tool: None,
            loop_target: None,
            state_writes: vec![],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });

        let cf = ControlFlowSpec {
            defaults: ControlFlowDefaults {
                deadlock_free: false,
                ..Default::default()
            },
            loops: vec![LoopBoundSpec {
                name: "bounded_clarify".into(),
                target: "clarify".into(),
                max_iterations: 3,
            }],
            side_effects: vec![],
            allow_approximated_nodes: vec![],
        };

        let rep = verify_petri_net(&bounded, &cf);
        assert!(rep.violated.is_empty());
        assert_eq!(rep.proven[0].claim, "bounded_clarify");
        assert_eq!(rep.proven[0].method, "p_invariant");

        // Now remove budget token -> unbounded loop must fail with counterexample trace
        let mut unbounded = PetriNetIr::new("unbounded_loop", "adk_python");
        unbounded.add_place("in_loop", 1);
        unbounded.add_transition(Transition {
            id: "clarify".into(),
            label: "clarify".into(),
            inputs: vec![("in_loop".into(), 1)],
            outputs: vec![("in_loop".into(), 1)],
            inhibitors: vec![],
            tool: None,
            loop_target: Some("clarify".into()),
            state_writes: vec![],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });
        let rep2 = verify_petri_net(&unbounded, &cf);
        assert_eq!(rep2.violated.len(), 1);
        assert!(rep2.violated[0].counterexample_trace.len() >= 4);
    }
}
