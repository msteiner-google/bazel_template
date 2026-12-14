use crate::petri_ir::{PetriNetIr, RouterNode, StateWrite, Transition, sanitize_ident};
use crate::spec::{AxiomKind, InvariantSpec};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use walkdir::WalkDir;

/// Scans all non-mutant source files in `repo_root` and lowers custom routers, custom workflow
/// nodes, hidden state writes, internal concurrency, retry loops, and hand-written locks into `ir`.
pub fn refine_ir_with_repo_functions(
    repo_root: &Path,
    spec: &InvariantSpec,
    ir: &mut PetriNetIr,
) {
    let mut files = Vec::new();
    for entry in WalkDir::new(repo_root)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !matches!(
                name.as_ref(),
                ".git" | "node_modules" | "target" | ".venv" | "__pycache__" | "dist" | ".codehealth"
            )
        })
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(repo_root) else {
            continue;
        };
        let rel_posix = rel.to_string_lossy().replace('\\', "/");
        if rel_posix.contains("mutants/") || rel_posix.starts_with("tests/") {
            continue;
        }
        if matches!(
            entry.path().extension().and_then(|e| e.to_str()),
            Some("py" | "ts" | "tsx" | "js" | "go" | "java")
        ) {
            files.push((rel_posix, entry.path().to_path_buf()));
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    for (rel_posix, path) in files {
        if let Ok(source) = std::fs::read_to_string(&path) {
            refine_ir_with_source(&rel_posix, &source, spec, ir);
        }
    }
}

/// Lowers custom functions found in a single source file into `ir`.
pub fn refine_ir_with_source(
    rel_posix: &str,
    source: &str,
    spec: &InvariantSpec,
    ir: &mut PetriNetIr,
) {
    let tracked_tools: BTreeSet<&str> = spec
        .control_flow
        .side_effects
        .iter()
        .map(|s| s.tool.as_str())
        .collect();

    let functions = extract_function_blocks(source);
    let mut non_local_lock_sites: BTreeMap<String, Vec<(String, String, bool)>> = BTreeMap::new();

    for (fn_name, sig, body) in &functions {
        // 1. Custom router lowering (Literal[...] / return "literal" vs dynamic return state[...])
        if is_router_function(fn_name, sig, body, ir) {
            lower_custom_router(fn_name, sig, body, ir);
        }

        // 2. Hidden state writes & tracked side-effect calls inside custom workflow nodes
        let writes = extract_state_writes(body);
        let calls_tools: Vec<String> = tracked_tools
            .iter()
            .filter(|tool| body.contains(&format!("{tool}(")))
            .map(|s| s.to_string())
            .collect();

        for t in &mut ir.transitions {
            if t.id == *fn_name || t.label == *fn_name {
                for key in &writes {
                    if !t.state_writes.iter().any(|sw| sw.key == *key) {
                        t.state_writes.push(StateWrite {
                            key: key.clone(),
                            commutative_reducer: false,
                        });
                    }
                }
                if t.tool.is_none() && calls_tools.len() == 1 {
                    t.tool = Some(calls_tools[0].clone());
                }
            }
        }

        // 3. Hidden internal concurrency
        let has_dynamic_conc = body.contains("create_task")
            || body.contains("TaskGroup")
            || body.contains("ThreadPoolExecutor")
            || (body.contains("for ") && body.contains("go func"));
        if has_dynamic_conc {
            ir.push_taint("opaque_internal_concurrency");
            ir.push_unverified(format!(
                "{rel_posix}:{fn_name}: dynamic internal concurrency cannot be statically bounded"
            ));
        } else if let Some(branches) = extract_static_gather_branches(body) {
            // Static asyncio.gather(a(), b()) / Promise.all([a(), b()]) -> parallel Petri branches
            lower_static_parallel_gather(fn_name, &branches, ir);
        }

        // 4. Hidden internal retry loops
        if is_unbounded_while_true(body) {
            ir.static_violations.push((
                format!("unbounded_internal_loop:{fn_name}"),
                format!("{rel_posix}:{fn_name}: `while True` loop lacks a static iteration bound"),
            ));
        }

        // 5. Hand-written locks vs at-most-once guards
        if let Some(lock_analysis) = analyze_lock_usage(body, &calls_tools) {
            match lock_analysis {
                LockUsage::FunctionLocal { lock_var, tool } => {
                    ir.static_violations.push((
                        format!("function_local_lock:{fn_name}"),
                        format!(
                            "{rel_posix}:{fn_name}: lock '{lock_var}' is instantiated inside function body guarding '{tool}' (every call gets a fresh lock)"
                        ),
                    ));
                }
                LockUsage::SharedMutexOnly { lock_var, tool } => {
                    // Model as a REUSABLE mutex (acquired on entry, released on exit):
                    // Z3 will still catch sequential double-commits on G4!
                    let mutex_place = format!("reusable_mutex_{}", sanitize_ident(&lock_var));
                    ir.add_place(mutex_place.clone(), 1);
                    for t in &mut ir.transitions {
                        if t.id == *fn_name || t.tool.as_deref() == Some(tool.as_str()) {
                            if !t.inputs.iter().any(|(p, _)| p == &mutex_place) {
                                t.inputs.push((mutex_place.clone(), 1));
                                t.outputs.push((mutex_place.clone(), 1));
                            }
                        }
                    }
                }
                LockUsage::SharedWithPerTurnGuard { lock_var, tool } => {
                    non_local_lock_sites
                        .entry(tool)
                        .or_default()
                        .push((lock_var, format!("{rel_posix}:{fn_name}"), true));
                }
            }
        }

        // 6. Opaque dynamic dispatch (`getattr`, `eval`, `exec`, dynamic registry call)
        let is_opaque = body.contains("getattr(") || body.contains("eval(") || body.contains("exec(");
        let covered_by_axiom = spec.axioms.iter().any(|a| {
            a.kind == AxiomKind::OpaqueNodeContract
                && (a.target.ends_with(&format!(":{fn_name}")) || a.target == *fn_name)
        });
        if is_opaque && !covered_by_axiom {
            ir.push_taint("opaque_custom_node");
            ir.push_unverified(format!(
                "{rel_posix}:{fn_name}: opaque dynamic dispatch requires an out-of-band axiom"
            ));
        }
    }

    // Inject assumed_permit ONLY when ALL competing sites for a tool share the SAME non-local lock
    // and each encloses a check-then-set per-turn guard.
    for (tool, sites) in non_local_lock_sites {
        let unique_locks: BTreeSet<&str> = sites.iter().map(|(l, _, _)| l.as_str()).collect();
        let all_guarded = sites.iter().all(|(_, _, g)| *g);
        if unique_locks.len() == 1 && all_guarded {
            let lock_name = unique_locks.into_iter().next().unwrap();
            let note = format!(
                "assumed_permit for '{tool}' via shared non-local lock '{lock_name}' + per-turn committed guard"
            );
            ir.inject_assumed_permit(&tool, note);
            let test_backed = spec.axioms.iter().any(|a| {
                (a.target.ends_with(&format!(":{tool}")) || a.target == tool)
                    && a.verified_by_test.is_some()
            });
            if !test_backed {
                ir.push_taint("untested_assumed_guard");
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum LockUsage {
    FunctionLocal { lock_var: String, tool: String },
    SharedMutexOnly { lock_var: String, tool: String },
    SharedWithPerTurnGuard { lock_var: String, tool: String },
}

fn analyze_lock_usage(body: &str, calls_tools: &[String]) -> Option<LockUsage> {
    let tool = calls_tools.first()?.clone();
    let local_lock_re = Regex::new(
        r"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:asyncio\.Lock|threading\.Lock|asyncio\.Semaphore)\s*\(",
    )
    .unwrap();
    if let Some(cap) = local_lock_re.captures(body) {
        return Some(LockUsage::FunctionLocal {
            lock_var: cap[1].to_string(),
            tool,
        });
    }

    let with_lock_re =
        Regex::new(r"(?:async\s+with|with)\s+([A-Za-z0-9_.]+)\s*:|([A-Za-z0-9_.]+)\.Lock\(\)")
            .unwrap();
    let cap = with_lock_re.captures(body)?;
    let lock_var = cap
        .get(1)
        .or_else(|| cap.get(2))
        .map(|m| m.as_str().to_string())?;

    // Check whether the critical section encloses a check-then-set per-turn committed/idempotency guard
    let has_check = body.contains("already_committed")
        || body.contains("committed")
        || body.contains("idempotency")
        || body.contains("has_committed")
        || body.contains("executed_turns");
    let has_conditional_abort =
        body.contains("if ") && (body.contains("return") || body.contains("raise"));
    let has_set = body.contains("= True")
        || body.contains("= true")
        || body.contains(".add(")
        || body.contains("committed[");

    if has_check && has_conditional_abort && has_set {
        Some(LockUsage::SharedWithPerTurnGuard { lock_var, tool })
    } else {
        Some(LockUsage::SharedMutexOnly { lock_var, tool })
    }
}

fn is_router_function(fn_name: &str, sig: &str, body: &str, ir: &PetriNetIr) -> bool {
    ir.routers.iter().any(|r| r.name == fn_name)
        || fn_name.contains("route")
        || sig.contains("Literal[")
        || (body.contains("return \"") && body.contains("if "))
}

fn lower_custom_router(fn_name: &str, sig: &str, body: &str, ir: &mut PetriNetIr) {
    // Check dynamic route target (`return state["next_node"]` / `return state.get(...)`)
    let dyn_ret_re = Regex::new(r#"return\s+(?:state|ctx|session)\s*(?:\[|\.get\()"#).unwrap();
    if dyn_ret_re.is_match(body) {
        ir.push_taint("dynamic_route_target");
        ir.push_unverified(format!(
            "router '{fn_name}': returns dynamically computed state key target"
        ));
        return;
    }

    let mut routes: BTreeSet<String> = BTreeSet::new();
    // Extract from Literal["a", "b"]
    let lit_re = Regex::new(r#"Literal\[([^\]]+)\]"#).unwrap();
    let str_re = Regex::new(r#"['"]([A-Za-z0-9_.-]+)['"]"#).unwrap();
    if let Some(cap) = lit_re.captures(sig) {
        for s in str_re.captures_iter(&cap[1]) {
            routes.insert(s[1].to_string());
        }
    }
    // Extract from `return "foo"` / `return 'bar'`
    let ret_str_re = Regex::new(r#"return\s+['"]([A-Za-z0-9_.-]+)['"]"#).unwrap();
    for cap in ret_str_re.captures_iter(body) {
        routes.insert(cap[1].to_string());
    }

    if routes.is_empty() {
        return;
    }

    let is_open_str = sig.contains("-> str") && !sig.contains("Literal[");
    let has_unknown_fallback = routes
        .iter()
        .any(|r| r == "_unknown" || r == "fallback" || r == "default" || r == "escalate")
        || body.contains("else:");

    let route_vec: Vec<String> = routes.into_iter().collect();
    if let Some(existing) = ir.routers.iter_mut().find(|r| r.name == fn_name) {
        existing.routes = route_vec;
        existing.has_unknown_fallback = existing.has_unknown_fallback || (!is_open_str || has_unknown_fallback);
    } else {
        ir.routers.push(RouterNode {
            name: fn_name.to_string(),
            routes: route_vec,
            has_unknown_fallback: !is_open_str || has_unknown_fallback,
        });
    }
}

fn extract_state_writes(body: &str) -> Vec<String> {
    let mut keys = BTreeSet::new();
    // Session.state["key"] = ... or state["key"] = ...
    let assign_re =
        Regex::new(r#"(?:state|session\.state)\s*\[\s*['"]([A-Za-z0-9_.-]+)['"]\s*\]\s*="#)
            .unwrap();
    for cap in assign_re.captures_iter(body) {
        keys.insert(cap[1].to_string());
    }
    // LangGraph node return dict: `return {"refund_status": ...}`
    let ret_dict_re = Regex::new(r#"return\s*\{([^}]+)\}"#).unwrap();
    let key_re = Regex::new(r#"['"]([A-Za-z0-9_.-]+)['"]\s*:"#).unwrap();
    for cap in ret_dict_re.captures_iter(body) {
        for k in key_re.captures_iter(&cap[1]) {
            keys.insert(k[1].to_string());
        }
    }
    keys.into_iter().collect()
}

fn extract_static_gather_branches(body: &str) -> Option<Vec<String>> {
    let gather_re = Regex::new(r"(?:asyncio\.gather|Promise\.all)\s*\(\s*\[?([^)\]]+)\]?\s*\)").unwrap();
    let cap = gather_re.captures(body)?;
    let call_re = Regex::new(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(").unwrap();
    let branches: Vec<String> = call_re
        .captures_iter(&cap[1])
        .map(|c| c[1].to_string())
        .collect();
    if branches.len() >= 2 {
        Some(branches)
    } else {
        None
    }
}

fn lower_static_parallel_gather(fn_name: &str, branches: &[String], ir: &mut PetriNetIr) {
    let fan_out_place = format!("gather_in_{}", sanitize_ident(fn_name));
    let join_place = format!("gather_out_{}", sanitize_ident(fn_name));
    ir.add_place(fan_out_place.clone(), 0);
    ir.add_place(join_place.clone(), 0);

    let mut branch_in_places = Vec::new();
    let mut branch_out_places = Vec::new();
    for b in branches {
        let bp_in = format!("gather_{}_{}_in", sanitize_ident(fn_name), sanitize_ident(b));
        let bp_out = format!("gather_{}_{}_out", sanitize_ident(fn_name), sanitize_ident(b));
        branch_in_places.push((bp_in.clone(), 1));
        branch_out_places.push((bp_out.clone(), 1));
        ir.add_transition(Transition {
            id: format!("{fn_name}::{b}"),
            label: b.clone(),
            inputs: vec![(bp_in, 1)],
            outputs: vec![(bp_out, 1)],
            inhibitors: vec![],
            tool: Some(b.clone()),
            loop_target: None,
            state_writes: vec![],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });
    }

    ir.add_transition(Transition {
        id: format!("{fn_name}::fan_out"),
        label: format!("{fn_name}_fan_out"),
        inputs: vec![(fan_out_place, 1)],
        outputs: branch_in_places,
        inhibitors: vec![],
        tool: None,
        loop_target: None,
        state_writes: vec![],
        is_unknown_route: false,
        is_assumed_guard: false,
        assumed_note: None,
    });
    ir.add_transition(Transition {
        id: format!("{fn_name}::fan_in"),
        label: format!("{fn_name}_fan_in"),
        inputs: branch_out_places,
        outputs: vec![(join_place, 1)],
        inhibitors: vec![],
        tool: None,
        loop_target: None,
        state_writes: vec![],
        is_unknown_route: false,
        is_assumed_guard: false,
        assumed_note: None,
    });
}

fn is_unbounded_while_true(body: &str) -> bool {
    let has_while_true = body.contains("while True:") || body.contains("while (true)");
    if !has_while_true {
        return false;
    }
    let has_static_bound = body.contains("max_retries")
        || body.contains("max_iterations")
        || body.contains("attempts >=")
        || body.contains("attempts >")
        || body.contains("retries >=");
    !has_static_bound
}

/// Extracts `(fn_name, signature_line, body)` blocks from Python or JS/TS/Go/Java source files.
fn extract_function_blocks(source: &str) -> Vec<(String, String, String)> {
    let py_def = Regex::new(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\((.*)$").unwrap();
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if let Some(cap) = py_def.captures(lines[i]) {
            let indent = cap[1].len();
            let name = cap[2].to_string();
            let sig = lines[i].to_string();
            let mut body = String::new();
            i += 1;
            while i < lines.len() {
                let l = lines[i];
                if !l.trim().is_empty() {
                    let cur_indent = l.len() - l.trim_start().len();
                    if cur_indent <= indent {
                        break;
                    }
                }
                body.push_str(l);
                body.push('\n');
                i += 1;
            }
            out.push((name, sig, body));
            continue;
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::{ControlFlowDefaults, ControlFlowSpec, SideEffectSpec};
    use crate::z3_solver::verify_petri_net;

    fn make_parallel_refund_ir() -> PetriNetIr {
        let mut ir = PetriNetIr::new("refund_test", "langgraph_py");
        ir.add_place("start", 1);
        ir.add_terminal_place("done");
        ir.add_transition(Transition {
            id: "fan_out".into(),
            label: "fan_out".into(),
            inputs: vec![("start".into(), 1)],
            outputs: vec![("b1".into(), 1), ("b2".into(), 1)],
            inhibitors: vec![],
            tool: None,
            loop_target: None,
            state_writes: vec![],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });
        ir.add_transition(Transition {
            id: "branch_a".into(),
            label: "branch_a".into(),
            inputs: vec![("b1".into(), 1)],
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
            id: "branch_b".into(),
            label: "branch_b".into(),
            inputs: vec![("b2".into(), 1)],
            outputs: vec![("done".into(), 1)],
            inhibitors: vec![],
            tool: Some("issue_refund".into()),
            loop_target: None,
            state_writes: vec![],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });
        ir
    }

    fn refund_spec() -> InvariantSpec {
        InvariantSpec {
            schema_version: "1.0".into(),
            policy_name: "test".into(),
            framework: "langgraph_py".into(),
            boundaries: vec![],
            control_flow: ControlFlowSpec {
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
            },
            mutants: Default::default(),
            trace_conformance: Default::default(),
            axioms: vec![],
            assumptions: vec![],
        }
    }

    #[test]
    fn rejects_function_local_lock() {
        let mut ir = make_parallel_refund_ir();
        let spec = refund_spec();
        let src = r#"
async def branch_a(state):
    lock = asyncio.Lock()
    async with lock:
        issue_refund(state)
"#;
        refine_ir_with_source("agents/billing.py", src, &spec, &mut ir);
        assert!(
            ir.static_violations
                .iter()
                .any(|(c, _)| c == "function_local_lock:branch_a")
        );
    }

    #[test]
    fn plain_shared_mutex_without_per_turn_guard_still_fails_g4() {
        let mut ir = make_parallel_refund_ir();
        let spec = refund_spec();
        let src = r#"
async def branch_a(state):
    async with REFUND_LOCK:
        issue_refund(state)

async def branch_b(state):
    async with REFUND_LOCK:
        issue_refund(state)
"#;
        refine_ir_with_source("agents/billing.py", src, &spec, &mut ir);
        let rep = verify_petri_net(&ir, &spec.control_flow);
        assert!(
            rep.violated.iter().any(|v| v.claim == "at_most_one_refund"),
            "plain mutex must NOT prove at-most-once G4: {rep:?}"
        );
    }

    #[test]
    fn shared_lock_plus_per_turn_guard_injects_assumed_permit_with_taint() {
        let mut ir = make_parallel_refund_ir();
        let spec = refund_spec();
        let src = r#"
async def branch_a(state):
    async with REFUND_LOCK:
        if state.get("committed"):
            return
        state["committed"] = True
        issue_refund(state)

async def branch_b(state):
    async with REFUND_LOCK:
        if state.get("committed"):
            return
        state["committed"] = True
        issue_refund(state)
"#;
        refine_ir_with_source("agents/billing.py", src, &spec, &mut ir);
        assert!(ir.taint_flags.contains(&"untested_assumed_guard".to_string()));
        assert!(!ir.assumed_notes.is_empty());
        let rep = verify_petri_net(&ir, &spec.control_flow);
        assert!(rep.violated.is_empty(), "violations: {:?}", rep.violated);
        assert_eq!(rep.proven[0].method, "p_invariant");
    }

    #[test]
    fn catches_unbounded_while_true_and_dynamic_route_target() {
        let mut ir = PetriNetIr::new("custom", "langgraph_py");
        let spec = refund_spec();
        let src = r#"
def route_next(state):
    return state["next_node"]

def retry_forever(state):
    while True:
        call_llm(state)
"#;
        refine_ir_with_source("agents/router.py", src, &spec, &mut ir);
        assert!(ir.taint_flags.contains(&"dynamic_route_target".to_string()));
        assert!(
            ir.static_violations
                .iter()
                .any(|(c, _)| c == "unbounded_internal_loop:retry_forever")
        );
    }
}
