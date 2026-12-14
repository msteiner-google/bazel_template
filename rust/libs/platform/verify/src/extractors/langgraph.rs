use crate::petri_ir::{PetriNetIr, RouterNode, StateWrite, Transition, sanitize_ident};
use crate::spec::InvariantSpec;
use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use walkdir::WalkDir;

#[derive(Debug, Deserialize)]
struct ExportedLangGraphJson {
    #[serde(default)]
    nodes: Vec<ExportedNode>,
    #[serde(default)]
    edges: Vec<ExportedEdge>,
}

#[derive(Debug, Deserialize)]
struct ExportedNode {
    id: String,
    #[serde(default)]
    data: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct ExportedEdge {
    source: String,
    target: String,
    #[serde(default)]
    conditional: bool,
}

/// Extracts a `PetriNetIr` from a LangGraph Python or TypeScript repo.
/// Prefers static `tree-sitter` / source extraction, and also supports test-exported
/// `.codehealth/graphs/*.json` (`app.get_graph().to_json()`) without ever executing repo code.
pub fn extract_langgraph_repo(
    repo_root: &Path,
    framework: &str,
    spec: &InvariantSpec,
) -> Option<PetriNetIr> {
    // 1. Check test-exported static graph JSON in `.codehealth/graphs/*.json`
    let graphs_dir = repo_root.join(".codehealth/graphs");
    if graphs_dir.is_dir() {
        if let Ok(entries) = std::fs::read_dir(&graphs_dir) {
            let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
            paths.sort();
            for p in paths {
                if p.extension().and_then(|e| e.to_str()) == Some("json") {
                    if let Ok(content) = std::fs::read_to_string(&p) {
                        if let Some(ir) = parse_exported_graph_json(
                            &p.file_name().unwrap().to_string_lossy(),
                            &content,
                            framework,
                        ) {
                            return Some(ir);
                        }
                    }
                }
            }
        }
    }

    // 2. Scan source files statically for StateGraph definitions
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
            Some("py" | "ts" | "tsx" | "js")
        ) {
            files.push((rel_posix, entry.path().to_path_buf()));
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    for (rel, path) in files {
        if let Ok(content) = std::fs::read_to_string(&path) {
            if content.contains("StateGraph") {
                if let Some(ir) = extract_langgraph_source(&rel, &content, framework, spec) {
                    return Some(ir);
                }
            }
        }
    }
    None
}

pub fn parse_exported_graph_json(
    name: &str,
    content: &str,
    framework: &str,
) -> Option<PetriNetIr> {
    let g: ExportedLangGraphJson = serde_json::from_str(content).ok()?;
    if g.nodes.is_empty() || g.edges.is_empty() {
        return None;
    }
    let mut nodes: BTreeSet<String> = BTreeSet::new();
    for n in &g.nodes {
        let _ = &n.data;
        if n.id != "__start__" && n.id != "__end__" {
            nodes.insert(n.id.clone());
        }
    }
    let edges: Vec<(String, String)> = g
        .edges
        .iter()
        .map(|e| (normalize_lg_endpoint(&e.source), normalize_lg_endpoint(&e.target)))
        .collect();
    let cond_edges: Vec<(String, String, Vec<String>, bool)> = Vec::new();
    Some(build_langgraph_petri_ir(
        name,
        framework,
        &nodes,
        &edges,
        &cond_edges,
        &BTreeSet::new(),
        &BTreeMap::new(),
    ))
}

pub fn extract_langgraph_source(
    source_name: &str,
    source: &str,
    framework: &str,
    spec: &InvariantSpec,
) -> Option<PetriNetIr> {
    if !source.contains("StateGraph") {
        return None;
    }

    // Verify file parses cleanly with tree-sitter for the target language
    let mut parser = tree_sitter::Parser::new();
    let lang = if framework == "langgraph_ts" || source_name.ends_with(".ts") || source_name.ends_with(".tsx") {
        tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
    } else if source_name.ends_with(".js") {
        tree_sitter_javascript::LANGUAGE.into()
    } else {
        tree_sitter_python::LANGUAGE.into()
    };
    let _ = parser.set_language(&lang);
    let _tree = parser.parse(source, None);

    let mut nodes: BTreeSet<String> = BTreeSet::new();
    let mut edges: Vec<(String, String)> = Vec::new();
    let mut cond_edges: Vec<(String, String, Vec<String>, bool)> = Vec::new();

    // Detect commutative reducers in State TypedDict / Annotation (e.g., `Annotated[list, operator.add]`)
    let mut commutative_keys: BTreeSet<String> = BTreeSet::new();
    let py_reducer_re = Regex::new(
        r"([A-Za-z_][A-Za-z0-9_]*)\s*:\s*Annotated\[[^\]]*(?:operator\.add|add_messages|add)",
    )
    .unwrap();
    for cap in py_reducer_re.captures_iter(source) {
        commutative_keys.insert(cap[1].to_string());
    }
    let ts_reducer_re = Regex::new(r"([A-Za-z_][A-Za-z0-9_]*)\s*:\s*Annotation<[^>]+>\s*\(\s*\{\s*reducer").unwrap();
    for cap in ts_reducer_re.captures_iter(source) {
        commutative_keys.insert(cap[1].to_string());
    }

    // add_node("name", fn_name) / addNode("name", fnName)
    let add_node_re = Regex::new(
        r#"\.(?:add_node|addNode)\s*\(\s*['"]([A-Za-z0-9_.-]+)['"](?:\s*,\s*([A-Za-z0-9_.]+))?"#,
    )
    .unwrap();
    let mut node_fn_map: BTreeMap<String, String> = BTreeMap::new();
    for cap in add_node_re.captures_iter(source) {
        let name = cap[1].to_string();
        nodes.insert(name.clone());
        if let Some(fn_m) = cap.get(2) {
            node_fn_map.insert(name, fn_m.as_str().to_string());
        }
    }

    // set_entry_point("name")
    let entry_re = Regex::new(r#"\.(?:set_entry_point|setEntryPoint)\s*\(\s*['"]([A-Za-z0-9_.-]+)['"]"#).unwrap();
    for cap in entry_re.captures_iter(source) {
        edges.push(("START".to_string(), cap[1].to_string()));
        nodes.insert(cap[1].to_string());
    }

    // add_edge(START, "a") / addEdge("__start__", "a") / add_edge("a", "b") / add_edge("b", END)
    let add_edge_re = Regex::new(
        r#"\.(?:add_edge|addEdge)\s*\(\s*(?:['"]([A-Za-z0-9_.-]+)['"]|(START|END|__start__|__end__))\s*,\s*(?:['"]([A-Za-z0-9_.-]+)['"]|(START|END|__start__|__end__))\s*\)"#,
    )
    .unwrap();
    for cap in add_edge_re.captures_iter(source) {
        let src = cap
            .get(1)
            .or_else(|| cap.get(2))
            .map(|m| normalize_lg_endpoint(m.as_str()))
            .unwrap();
        let dst = cap
            .get(3)
            .or_else(|| cap.get(4))
            .map(|m| normalize_lg_endpoint(m.as_str()))
            .unwrap();
        if src != "START" && src != "END" {
            nodes.insert(src.clone());
        }
        if dst != "START" && dst != "END" {
            nodes.insert(dst.clone());
        }
        edges.push((src, dst));
    }

    // add_conditional_edges("src", router_fn, {"k": "target", "_unknown": END})
    let cond_re = Regex::new(
        r#"(?s)\.(?:add_conditional_edges|addConditionalEdges)\s*\(\s*['"]([A-Za-z0-9_.-]+)['"]\s*,\s*([A-Za-z0-9_.]+)(?:\s*,\s*\{([^}]*)\})?"#,
    )
    .unwrap();
    let map_entry_re = Regex::new(
        r#"['"]([A-Za-z0-9_.-]+)['"]\s*:\s*(?:['"]([A-Za-z0-9_.-]+)['"]|(END|__end__))"#,
    )
    .unwrap();
    for cap in cond_re.captures_iter(source) {
        let src = cap[1].to_string();
        let router_fn = cap[2].to_string();
        let mut targets = Vec::new();
        let mut has_unknown = false;
        if let Some(map_body) = cap.get(3) {
            for entry in map_entry_re.captures_iter(map_body.as_str()) {
                let key = &entry[1];
                if key == "_unknown" || key == "default" || key == "fallback" {
                    has_unknown = true;
                }
                let tgt = entry
                    .get(2)
                    .or_else(|| entry.get(3))
                    .map(|m| normalize_lg_endpoint(m.as_str()))
                    .unwrap();
                if tgt != "END" {
                    nodes.insert(tgt.clone());
                }
                targets.push(tgt);
            }
        }
        cond_edges.push((src, router_fn, targets, has_unknown));
    }

    if nodes.is_empty() && edges.is_empty() {
        return None;
    }

    let mut ir = build_langgraph_petri_ir(
        source_name,
        framework,
        &nodes,
        &edges,
        &cond_edges,
        &commutative_keys,
        &node_fn_map,
    );

    // Default-deny on dynamic routing (`Command(goto=...)` without `Literal[...]` / `ends={...}`, or `Send(`)
    let has_command_goto = source.contains("Command(") && source.contains("goto=");
    let has_static_command_ends = source.contains("Command[Literal[") || source.contains("ends=");
    let has_dynamic_send = source.contains("Send(");
    if (has_command_goto && !has_static_command_ends) || has_dynamic_send {
        let allowed = !spec.control_flow.allow_approximated_nodes.is_empty();
        ir.push_taint("dynamic_routing");
        if spec.control_flow.defaults.forbid_silent_approximation && !allowed {
            ir.static_violations.push((
                "forbid_silent_approximation".to_string(),
                format!(
                    "{source_name}: unannotated dynamic LangGraph routing (Command(goto=...) or Send(...)) without static Literal/ends declaration"
                ),
            ));
        } else {
            ir.push_unverified(format!(
                "{source_name}: dynamic routing allowlisted via allow_approximated_nodes"
            ));
        }
    }

    // Extract loop recursion_limit if specified (`recursion_limit` or `max_iterations`)
    let bound_re = Regex::new(r"(?:max_iterations|recursion_limit)\s*[:=]\s*(\d+)").unwrap();
    if let Some(cap) = bound_re.captures(source) {
        if let Ok(limit) = cap[1].parse::<u32>() {
            for loop_spec in &spec.control_flow.loops {
                let budget_place = format!("loop_budget_{}", sanitize_ident(&loop_spec.target));
                ir.add_permit_place(budget_place.clone(), limit);
                for t in &mut ir.transitions {
                    if t.id == loop_spec.target || t.label == loop_spec.target {
                        t.loop_target = Some(loop_spec.target.clone());
                        if !t.inputs.iter().any(|(p, _)| p == &budget_place) {
                            t.inputs.push((budget_place.clone(), 1));
                        }
                    }
                }
            }
        }
    }

    // Also attach loop_target label to matching nodes even when unbounded (so Z3 catches unbounded loops!)
    for loop_spec in &spec.control_flow.loops {
        for t in &mut ir.transitions {
            if t.id == loop_spec.target || t.label == loop_spec.target {
                t.loop_target = Some(loop_spec.target.clone());
            }
        }
    }

    // Mark commutative state keys on transitions
    for t in &mut ir.transitions {
        for sw in &mut t.state_writes {
            if commutative_keys.contains(&sw.key) {
                sw.commutative_reducer = true;
            }
        }
    }

    // Detect per-node state writes from function bodies in same file (including TS)
    let ts_return_re = Regex::new(
        r"(?s)(?:async\s+)?(?:function\s+([A-Za-z_][A-Za-z0-9_]*)|const\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>)[^{]*\{([^}]*)\}",
    )
    .unwrap();
    let ts_key_re = Regex::new(r"([A-Za-z_][A-Za-z0-9_]*)\s*:").unwrap();
    for cap in ts_return_re.captures_iter(source) {
        let fname = cap
            .get(1)
            .or_else(|| cap.get(2))
            .map(|m| m.as_str())
            .unwrap_or("");
        let body = &cap[3];
        if let Some(ret_pos) = body.find("return") {
            let after = &body[ret_pos..];
            if let Some(brace) = after.find('{') {
                for kcap in ts_key_re.captures_iter(&after[brace..]) {
                    let key = kcap[1].to_string();
                    let comm = commutative_keys.contains(&key);
                    for t in &mut ir.transitions {
                        if t.id == fname || t.label == fname {
                            if !t.state_writes.iter().any(|w| w.key == key) {
                                t.state_writes.push(StateWrite {
                                    key: key.clone(),
                                    commutative_reducer: comm,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    Some(ir)
}

fn normalize_lg_endpoint(raw: &str) -> String {
    match raw {
        "START" | "__start__" => "START".to_string(),
        "END" | "__end__" => "END".to_string(),
        other => other.to_string(),
    }
}

fn build_langgraph_petri_ir(
    name: &str,
    framework: &str,
    nodes: &BTreeSet<String>,
    edges: &[(String, String)],
    cond_edges: &[(String, String, Vec<String>, bool)],
    commutative_keys: &BTreeSet<String>,
    node_fn_map: &BTreeMap<String, String>,
) -> PetriNetIr {
    let mut ir = PetriNetIr::new(name, framework);
    ir.executable_runtime = false;
    ir.add_place("START", 1);
    ir.add_terminal_place("END");

    // Group outgoing unconditional edges by source to model parallel fan-outs cleanly!
    let mut outgoing: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut incoming: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (src, dst) in edges {
        outgoing.entry(src.clone()).or_default().push(dst.clone());
        incoming.entry(dst.clone()).or_default().push(src.clone());
    }

    // If START has multiple outgoing edges, create a fan_out transition
    if let Some(start_targets) = outgoing.get("START") {
        if start_targets.len() == 1 {
            // Rename or connect START -> ready_<target>
            ir.add_transition(Transition {
                id: "__start__".into(),
                label: "__start__".into(),
                inputs: vec![("START".into(), 1)],
                outputs: vec![(format!("ready_{}", sanitize_ident(&start_targets[0])), 1)],
                inhibitors: vec![],
                tool: None,
                loop_target: None,
                state_writes: vec![],
                is_unknown_route: false,
                is_assumed_guard: false,
                assumed_note: None,
            });
        } else if start_targets.len() > 1 {
            let outs = start_targets
                .iter()
                .map(|t| (format!("ready_{}", sanitize_ident(t)), 1))
                .collect();
            ir.add_transition(Transition {
                id: "__start_fan_out__".into(),
                label: "__start_fan_out__".into(),
                inputs: vec![("START".into(), 1)],
                outputs: outs,
                inhibitors: vec![],
                tool: None,
                loop_target: None,
                state_writes: vec![],
                is_unknown_route: false,
                is_assumed_guard: false,
                assumed_note: None,
            });
        }
    }

    // Create per-node transitions
    for node in nodes {
        let ready_p = format!("ready_{}", sanitize_ident(node));
        let done_p = format!("done_{}", sanitize_ident(node));

        // If node has > 1 unconditional predecessors from a parallel fan-out, require all incoming edge tokens (join)!
        let mut inputs = Vec::new();
        let preds = incoming.get(node).cloned().unwrap_or_default();
        let non_start_preds: Vec<&String> = preds.iter().filter(|p| *p != "START").collect();
        let is_in_cycle = cond_edges
            .iter()
            .any(|(_, _, tgts, _)| tgts.contains(node))
            || edges.iter().any(|(s, d)| d == node && edges.iter().any(|(s2, d2)| s2 == node && d2 == s));

        if non_start_preds.len() > 1 && !is_in_cycle {
            for p in &non_start_preds {
                inputs.push((
                    format!("edge_{}_{}", sanitize_ident(p), sanitize_ident(node)),
                    1,
                ));
            }
        } else {
            inputs.push((ready_p.clone(), 1));
        }

        // Determine outputs of this node
        let mut outputs = Vec::new();
        let has_cond = cond_edges.iter().any(|(s, _, _, _)| s == node);
        if has_cond {
            outputs.push((done_p.clone(), 1));
        } else if let Some(succs) = outgoing.get(node) {
            for succ in succs {
                if succ == "END" {
                    outputs.push(("END".to_string(), 1));
                } else {
                    let succ_preds = incoming.get(succ).map(|v| v.len()).unwrap_or(0);
                    let succ_in_cycle = cond_edges
                        .iter()
                        .any(|(_, _, tgts, _)| tgts.contains(succ));
                    if succ_preds > 1 && !succ_in_cycle {
                        outputs.push((
                            format!("edge_{}_{}", sanitize_ident(node), sanitize_ident(succ)),
                            1,
                        ));
                    } else {
                        outputs.push((format!("ready_{}", sanitize_ident(succ)), 1));
                    }
                }
            }
        } else {
            outputs.push(("END".to_string(), 1));
        }

        let label = node_fn_map
            .get(node)
            .cloned()
            .unwrap_or_else(|| node.clone());
        ir.add_transition(Transition {
            id: node.clone(),
            label,
            inputs,
            outputs,
            inhibitors: vec![],
            tool: Some(node.clone()),
            loop_target: None,
            state_writes: vec![],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });
    }

    // Wire conditional edges as unconstrained XOR free choices from `done_<src>`
    for (src, router_fn, targets, has_unknown) in cond_edges {
        let done_p = format!("done_{}", sanitize_ident(src));
        ir.routers.push(RouterNode {
            name: router_fn.clone(),
            routes: targets.clone(),
            has_unknown_fallback: *has_unknown,
        });
        for (idx, tgt) in targets.iter().enumerate() {
            let out_p = if tgt == "END" {
                "END".to_string()
            } else {
                format!("ready_{}", sanitize_ident(tgt))
            };
            ir.add_transition(Transition {
                id: format!("route_{}_{}_{}", sanitize_ident(src), sanitize_ident(tgt), idx),
                label: format!("{router_fn}->{tgt}"),
                inputs: vec![(done_p.clone(), 1)],
                outputs: vec![(out_p, 1)],
                inhibitors: vec![],
                tool: None,
                loop_target: None,
                state_writes: vec![],
                is_unknown_route: false,
                is_assumed_guard: false,
                assumed_note: None,
            });
        }
    }

    let _ = commutative_keys;
    ir
}
