use crate::petri_ir::{PetriNetIr, sanitize_ident};
use crate::receipt::{ProvenClaim, ViolatedClaim};
use crate::spec::ControlFlowSpec;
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

/// Runs embedded Z3 verification (P-invariants + k-bounded model checking) over a `PetriNetIr`.
pub fn verify_petri_net(ir: &PetriNetIr, spec: &ControlFlowSpec) -> SolverReport {
    let solver_ver = z3_version_string();
    let mut report = SolverReport::default();

    for (claim, reason) in &ir.static_violations {
        report.violated.push(ViolatedClaim {
            claim: claim.clone(),
            reason: reason.clone(),
            counterexample_trace: Vec::new(),
        });
    }

    if ir.places.is_empty() || ir.transitions.is_empty() {
        return report;
    }

    // 1. G1: Single turn in flight (when active_turns place is modeled)
    if spec.defaults.single_turn_in_flight && ir.places.iter().any(|p| p.id == "active_turns") {
        let claim = "single_turn_in_flight";
        if try_prove_place_bound_p_invariant(ir, "active_turns", 1) {
            report.proven.push(ProvenClaim {
                claim: claim.to_string(),
                solver: solver_ver.clone(),
                method: "p_invariant".to_string(),
                scope: "unbounded reachable markings".to_string(),
            });
        } else {
            match bmc_check_place_exceeds(ir, "active_turns", 1, DEFAULT_BMC_DEPTH) {
                Ok(None) => report.proven.push(ProvenClaim {
                    claim: claim.to_string(),
                    solver: solver_ver.clone(),
                    method: format!("bmc(k={DEFAULT_BMC_DEPTH})"),
                    scope: format!("bounded depth k={DEFAULT_BMC_DEPTH}"),
                }),
                Ok(Some(trace)) => report.violated.push(ViolatedClaim {
                    claim: claim.to_string(),
                    reason: "active_turns exceeds 1 concurrently".to_string(),
                    counterexample_trace: trace,
                }),
                Err(err) => report.unverified.push(format!("{claim}: {err}")),
            }
        }
    }

    // 2. G3: Exhaustive routing (every LLM router / conditional edge handles unknown routes)
    if spec.defaults.require_unknown_route_fallback && !ir.routers.is_empty() {
        for router in &ir.routers {
            let claim = format!("unknown_route_fallback:{}", router.name);
            if router.has_unknown_fallback {
                report.proven.push(ProvenClaim {
                    claim,
                    solver: solver_ver.clone(),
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

    // 3. G2: Bounded loops
    for loop_spec in &spec.loops {
        let matching_indices: Vec<usize> = ir
            .transitions
            .iter()
            .enumerate()
            .filter(|(_, t)| {
                t.loop_target.as_deref() == Some(loop_spec.target.as_str())
                    || t.id == loop_spec.target
                    || t.label == loop_spec.target
            })
            .map(|(i, _)| i)
            .collect();

        if matching_indices.is_empty() {
            report.unverified.push(format!(
                "loop '{}' target '{}' not found in extracted Petri IR",
                loop_spec.name, loop_spec.target
            ));
            continue;
        }

        let depth = (loop_spec.max_iterations as usize * 3 + 6).max(DEFAULT_BMC_DEPTH);
        if try_prove_firing_count_p_invariant(ir, &matching_indices, loop_spec.max_iterations) {
            report.proven.push(ProvenClaim {
                claim: loop_spec.name.clone(),
                solver: solver_ver.clone(),
                method: "p_invariant".to_string(),
                scope: format!(
                    "target={}, max_iterations={} (unbounded)",
                    loop_spec.target, loop_spec.max_iterations
                ),
            });
        } else {
            match bmc_check_firing_count_exceeds(
                ir,
                &matching_indices,
                loop_spec.max_iterations,
                depth,
            ) {
                Ok(None) => report.proven.push(ProvenClaim {
                    claim: loop_spec.name.clone(),
                    solver: solver_ver.clone(),
                    method: format!("bmc(k={depth})"),
                    scope: format!(
                        "target={}, max_iterations={}",
                        loop_spec.target, loop_spec.max_iterations
                    ),
                }),
                Ok(Some(trace)) => report.violated.push(ViolatedClaim {
                    claim: loop_spec.name.clone(),
                    reason: format!(
                        "loop '{}' can exceed max_iterations={}",
                        loop_spec.target, loop_spec.max_iterations
                    ),
                    counterexample_trace: trace,
                }),
                Err(err) => report.unverified.push(format!("{}: {err}", loop_spec.name)),
            }
        }
    }

    // 4. G4: At-most-once side effects & preceded_by ordering
    for se in &spec.side_effects {
        let matching_indices: Vec<usize> = ir
            .transitions
            .iter()
            .enumerate()
            .filter(|(_, t)| {
                t.tool.as_deref() == Some(se.tool.as_str())
                    || t.id == se.tool
                    || t.label == se.tool
            })
            .map(|(i, _)| i)
            .collect();

        if matching_indices.is_empty() {
            report.unverified.push(format!(
                "side_effect '{}' tool '{}' not found in extracted Petri IR",
                se.name, se.tool
            ));
            continue;
        }

        let has_assumed_guard = matching_indices
            .iter()
            .any(|&idx| ir.transitions[idx].is_assumed_guard);

        let proved_unbounded =
            try_prove_firing_count_p_invariant(ir, &matching_indices, se.max_executions_per_turn);

        if proved_unbounded {
            let scope = if has_assumed_guard {
                format!(
                    "tool={}, max={} (via assumed guard/axiom)",
                    se.tool, se.max_executions_per_turn
                )
            } else {
                format!(
                    "tool={}, max={} (structural permit/DAG)",
                    se.tool, se.max_executions_per_turn
                )
            };
            if has_assumed_guard {
                report.assumed.push(format!(
                    "{}: bounded <= {} relying on assumed guard",
                    se.name, se.max_executions_per_turn
                ));
            }
            report.proven.push(ProvenClaim {
                claim: se.name.clone(),
                solver: solver_ver.clone(),
                method: "p_invariant".to_string(),
                scope,
            });
        } else {
            match bmc_check_firing_count_exceeds(
                ir,
                &matching_indices,
                se.max_executions_per_turn,
                DEFAULT_BMC_DEPTH,
            ) {
                Ok(None) => report.proven.push(ProvenClaim {
                    claim: se.name.clone(),
                    solver: solver_ver.clone(),
                    method: format!("bmc(k={DEFAULT_BMC_DEPTH})"),
                    scope: format!("tool={}, max={}", se.tool, se.max_executions_per_turn),
                }),
                Ok(Some(trace)) => report.violated.push(ViolatedClaim {
                    claim: se.name.clone(),
                    reason: format!(
                        "irreversible tool '{}' can fire more than {} time(s) per turn",
                        se.tool, se.max_executions_per_turn
                    ),
                    counterexample_trace: trace,
                }),
                Err(err) => report.unverified.push(format!("{}: {err}", se.name)),
            }
        }

        // Check preceded_by ordering constraints
        for prereq in &se.preceded_by {
            let prereq_indices: Vec<usize> = ir
                .transitions
                .iter()
                .enumerate()
                .filter(|(_, t)| {
                    t.id == *prereq
                        || t.label == *prereq
                        || t.tool.as_deref() == Some(prereq.as_str())
                })
                .map(|(i, _)| i)
                .collect();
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
                continue;
            }

            match bmc_check_precedence_violated(
                ir,
                &matching_indices,
                &prereq_indices,
                DEFAULT_BMC_DEPTH,
            ) {
                Ok(None) => report.proven.push(ProvenClaim {
                    claim: ord_claim,
                    solver: solver_ver.clone(),
                    method: format!("bmc(k={DEFAULT_BMC_DEPTH})"),
                    scope: format!("{} precedes {}", prereq, se.tool),
                }),
                Ok(Some(trace)) => report.violated.push(ViolatedClaim {
                    claim: ord_claim,
                    reason: format!(
                        "tool '{}' can execute without prerequisite '{}' firing first",
                        se.tool, prereq
                    ),
                    counterexample_trace: trace,
                }),
                Err(err) => report.unverified.push(format!("{ord_claim}: {err}")),
            }
        }
    }

    // 5. Shared-state parallel write-race freedom
    if spec.defaults.forbid_shared_state_races {
        let mut writers_by_key: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (ti, t) in ir.transitions.iter().enumerate() {
            for w in &t.state_writes {
                if !w.commutative_reducer {
                    writers_by_key.entry(w.key.clone()).or_default().push(ti);
                }
            }
        }
        let mut checked_any = false;
        let mut race_found = false;
        for (key, writers) in writers_by_key {
            if writers.len() < 2 {
                continue;
            }
            checked_any = true;
            for i in 0..writers.len() {
                for j in (i + 1)..writers.len() {
                    let a = writers[i];
                    let b = writers[j];
                    match bmc_check_concurrently_enabled(ir, a, b, DEFAULT_BMC_DEPTH) {
                        Ok(Some(trace)) => {
                            race_found = true;
                            report.violated.push(ViolatedClaim {
                                claim: format!("shared_state_race:{key}"),
                                reason: format!(
                                    "parallel transitions '{}' and '{}' both write non-commutative state key '{}'",
                                    ir.transitions[a].id, ir.transitions[b].id, key
                                ),
                                counterexample_trace: trace,
                            });
                        }
                        Ok(None) => {}
                        Err(err) => report
                            .unverified
                            .push(format!("shared_state_race:{key}: {err}")),
                    }
                }
            }
        }
        if checked_any && !race_found {
            report.proven.push(ProvenClaim {
                claim: "forbid_shared_state_races".to_string(),
                solver: solver_ver.clone(),
                method: format!("bmc(k={DEFAULT_BMC_DEPTH})"),
                scope: "all parallel non-commutative state key writes".to_string(),
            });
        }
    }

    // 6. Deadlock freedom (only when terminal places are explicitly declared)
    if spec.defaults.deadlock_free && ir.places.iter().any(|p| p.is_terminal) {
        let claim = "deadlock_free";
        match bmc_check_deadlock(ir, DEFAULT_BMC_DEPTH) {
            Ok(None) => report.proven.push(ProvenClaim {
                claim: claim.to_string(),
                solver: solver_ver,
                method: format!("bmc(k={DEFAULT_BMC_DEPTH})"),
                scope: "no non-terminal deadlocked marking reachable".to_string(),
            }),
            Ok(Some(trace)) => report.violated.push(ViolatedClaim {
                claim: claim.to_string(),
                reason: "reachable non-terminal marking has no enabled transition".to_string(),
                counterexample_trace: trace,
            }),
            Err(err) => report.unverified.push(format!("{claim}: {err}")),
        }
    }

    report
}

/// Unbounded P-invariant proof via Z3:
/// Finds integer place weights `w_p >= 0` such that `w(target_place) >= 1`,
/// for every transition `t`, `sum_p w_p * (out(p,t) - in(p,t)) <= 0`,
/// and `sum_p w_p * M0(p) <= max_bound`.
/// If SAT, then for ALL reachable markings `M`, `M(target_place) <= w · M <= w · M0 <= max_bound`!
fn try_prove_place_bound_p_invariant(ir: &PetriNetIr, target_place: &str, max_bound: u32) -> bool {
    let mut smt = String::from("(set-logic QF_LIA)\n");
    let p_idx = ir.place_index();
    let Some(&target_i) = p_idx.get(target_place) else {
        return false;
    };

    for i in 0..ir.places.len() {
        let _ = writeln!(smt, "(declare-const w_{i} Int)");
        let _ = writeln!(smt, "(assert (>= w_{i} 0))");
    }
    let _ = writeln!(smt, "(assert (>= w_{target_i} 1))");

    for t in &ir.transitions {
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
        if delta.is_empty() {
            continue;
        }
        let terms: Vec<String> = delta
            .into_iter()
            .filter(|(_, d)| *d != 0)
            .map(|(i, d)| format!("(* {} w_{i})", fmt_int(d)))
            .collect();
        if !terms.is_empty() {
            let _ = writeln!(smt, "(assert (<= (+ 0 {}) 0))", terms.join(" "));
        }
    }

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

    for i in 0..ir.places.len() {
        let _ = writeln!(smt, "(declare-const w_{i} Int)");
        let _ = writeln!(smt, "(assert (>= w_{i} 0))");
    }

    for (ti, t) in ir.transitions.iter().enumerate() {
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
        let mut terms: Vec<String> = delta
            .into_iter()
            .filter(|(_, d)| *d != 0)
            .map(|(i, d)| format!("(* {} w_{i})", fmt_int(d)))
            .collect();
        if target_set.contains(&ti) {
            terms.push("1".to_string());
        }
        if !terms.is_empty() {
            let _ = writeln!(smt, "(assert (<= (+ 0 {}) 0))", terms.join(" "));
        }
    }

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

    for step in 0..=depth {
        for pi in 0..ir.places.len() {
            let _ = writeln!(smt, "(declare-const m_{step}_{pi} Int)");
            let _ = writeln!(smt, "(assert (>= m_{step}_{pi} 0))");
        }
    }

    // Initial marking
    for (pi, p) in ir.places.iter().enumerate() {
        let _ = writeln!(smt, "(assert (= m_0_{pi} {}))", p.initial_tokens);
    }

    for step in 0..depth {
        let mut fire_vars = Vec::with_capacity(ir.transitions.len());
        for ti in 0..ir.transitions.len() {
            let v = format!("f_{step}_{ti}");
            let _ = writeln!(smt, "(declare-const {v} Int)");
            let _ = writeln!(smt, "(assert (or (= {v} 0) (= {v} 1)))");
            fire_vars.push(v);
        }
        // At most one transition fires per step (interleaving semantics; covers all concurrent orders)
        let _ = writeln!(smt, "(assert (<= (+ 0 {}) 1))", fire_vars.join(" "));

        // Enabledness conditions (inputs + inhibitors)
        for (ti, t) in ir.transitions.iter().enumerate() {
            let fv = format!("f_{step}_{ti}");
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
            if !conds.is_empty() {
                let _ = writeln!(smt, "(assert (=> (= {fv} 1) (and {})))", conds.join(" "));
            }
        }

        // State update per place
        for pi in 0..ir.places.len() {
            let next = step + 1;
            let mut terms = vec![format!("m_{step}_{pi}")];
            for (ti, t) in ir.transitions.iter().enumerate() {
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
                if delta != 0 {
                    terms.push(format!("(* {} f_{step}_{ti})", fmt_int(delta)));
                }
            }
            let _ = writeln!(smt, "(assert (= m_{next}_{pi} (+ {})))", terms.join(" "));
        }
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

    match check_smt2(&smt, DEFAULT_TIMEOUT_MS)? {
        SmtOutcome::Unsat => Ok(None),
        SmtOutcome::Sat { ints, .. } => Ok(Some(extract_trace(ir, &ints, depth))),
        SmtOutcome::Unknown(msg) => Err(msg),
    }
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

    match check_smt2(&smt, DEFAULT_TIMEOUT_MS)? {
        SmtOutcome::Unsat => Ok(None),
        SmtOutcome::Sat { ints, .. } => Ok(Some(extract_trace(ir, &ints, depth))),
        SmtOutcome::Unknown(msg) => Err(msg),
    }
}

fn bmc_check_precedence_violated(
    ir: &PetriNetIr,
    target_transitions: &[usize],
    prereq_transitions: &[usize],
    depth: usize,
) -> Result<Option<Vec<String>>, String> {
    let mut smt = String::new();
    emit_bmc_prefix(&mut smt, ir, depth);

    // Violation: exists step `s` where a target fires at `s` AND no prereq fired in 0..s.
    let mut bad_steps = Vec::new();
    for s in 0..depth {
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
            bad_steps.push(target_expr);
        } else {
            bad_steps.push(format!("(and {target_expr} {})", no_prereq.join(" ")));
        }
    }
    let _ = writeln!(smt, "(assert (or {}))", bad_steps.join(" "));

    match check_smt2(&smt, DEFAULT_TIMEOUT_MS)? {
        SmtOutcome::Unsat => Ok(None),
        SmtOutcome::Sat { ints, .. } => Ok(Some(extract_trace(ir, &ints, depth))),
        SmtOutcome::Unknown(msg) => Err(msg),
    }
}

fn bmc_check_concurrently_enabled(
    ir: &PetriNetIr,
    ti_a: usize,
    ti_b: usize,
    depth: usize,
) -> Result<Option<Vec<String>>, String> {
    let p_idx = ir.place_index();
    let mut smt = String::new();
    emit_bmc_prefix(&mut smt, ir, depth);

    let ta = &ir.transitions[ti_a];
    let tb = &ir.transitions[ti_b];

    // Two transitions can race concurrently at step `s` if BOTH have enough tokens independently
    // (sum of their shared input demands <= m_s_p) and all their inhibitors are 0.
    let mut race_steps = Vec::new();
    for s in 0..=depth {
        let mut combined_in: BTreeMap<usize, u32> = BTreeMap::new();
        for (p, w) in ta.inputs.iter().chain(tb.inputs.iter()) {
            if let Some(&pi) = p_idx.get(p) {
                *combined_in.entry(pi).or_default() += *w;
            }
        }
        let mut conds = Vec::new();
        for (pi, w) in combined_in {
            conds.push(format!("(>= m_{s}_{pi} {w})"));
        }
        for p in ta.inhibitors.iter().chain(tb.inhibitors.iter()) {
            if let Some(&pi) = p_idx.get(p) {
                conds.push(format!("(= m_{s}_{pi} 0)"));
            }
        }
        if !conds.is_empty() {
            race_steps.push(format!("(and {})", conds.join(" ")));
        }
    }
    if race_steps.is_empty() {
        return Ok(None);
    }
    let _ = writeln!(smt, "(assert (or {}))", race_steps.join(" "));

    match check_smt2(&smt, DEFAULT_TIMEOUT_MS)? {
        SmtOutcome::Unsat => Ok(None),
        SmtOutcome::Sat { ints, .. } => {
            let mut trace = extract_trace(ir, &ints, depth);
            trace.push(format!(
                "concurrently enabled: {} || {}",
                sanitize_ident(&ta.id),
                sanitize_ident(&tb.id)
            ));
            Ok(Some(trace))
        }
        SmtOutcome::Unknown(msg) => Err(msg),
    }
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

    let mut dead_steps = Vec::new();
    for s in 0..=depth {
        let non_terminal: Vec<String> = terminal_indices
            .iter()
            .map(|&pi| format!("(= m_{s}_{pi} 0)"))
            .collect();
        let mut all_disabled = Vec::new();
        for t in &ir.transitions {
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
                all_disabled.push("false".to_string());
            } else {
                all_disabled.push(format!("(or {})", dis_reasons.join(" ")));
            }
        }
        dead_steps.push(format!(
            "(and {} {})",
            non_terminal.join(" "),
            all_disabled.join(" ")
        ));
    }
    let _ = writeln!(smt, "(assert (or {}))", dead_steps.join(" "));

    match check_smt2(&smt, DEFAULT_TIMEOUT_MS)? {
        SmtOutcome::Unsat => Ok(None),
        SmtOutcome::Sat { ints, .. } => Ok(Some(extract_trace(ir, &ints, depth))),
        SmtOutcome::Unknown(msg) => Err(msg),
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
