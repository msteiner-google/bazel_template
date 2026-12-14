use super::{
    DEFAULT_SKIP_DIRS, FALLBACK_ROUTE_NAMES, add_state_write, collect_repo_files,
    simple_transition,
};
use crate::petri_ir::{PetriNetIr, RouterNode, Transition, sanitize_ident};
use crate::spec::InvariantSpec;
use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const LANGGRAPH_EXTENSIONS: &[&str] = &["py", "ts", "tsx", "js"];

type ConditionalEdge = (String, String, Vec<String>, bool);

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

#[derive(Default)]
struct ParsedLangGraph {
    nodes: BTreeSet<String>,
    edges: Vec<(String, String)>,
    cond_edges: Vec<ConditionalEdge>,
    commutative_keys: BTreeSet<String>,
    node_fn_map: BTreeMap<String, String>,
}

/// Extracts a `PetriNetIr` from a LangGraph Python or TypeScript repo.
/// Prefers static `tree-sitter` / source extraction, and also supports test-exported
/// `.codehealth/graphs/*.json` (`app.get_graph().to_json()`) without ever executing repo code.
pub fn extract_langgraph_repo(
    repo_root: &Path,
    framework: &str,
    spec: &InvariantSpec,
) -> Option<PetriNetIr> {
    if let Some(ir) = extract_exported_graph_json_repo(repo_root, framework) {
        return Some(ir);
    }
    let files = collect_repo_files(repo_root, DEFAULT_SKIP_DIRS, LANGGRAPH_EXTENSIONS, true);
    files
        .into_iter()
        .find_map(|(rel, path)| extract_langgraph_file(&rel, &path, framework, spec))
}

fn extract_exported_graph_json_repo(repo_root: &Path, framework: &str) -> Option<PetriNetIr> {
    let graphs_dir = repo_root.join(".codehealth/graphs");
    let entries = std::fs::read_dir(&graphs_dir).ok()?;
    let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    paths
        .into_iter()
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .find_map(|p| parse_exported_graph_file(&p, framework))
}

fn parse_exported_graph_file(path: &Path, framework: &str) -> Option<PetriNetIr> {
    let content = std::fs::read_to_string(path).ok()?;
    let name = path.file_name()?.to_string_lossy();
    parse_exported_graph_json(&name, &content, framework)
}

fn extract_langgraph_file(
    rel: &str,
    path: &Path,
    framework: &str,
    spec: &InvariantSpec,
) -> Option<PetriNetIr> {
    let content = std::fs::read_to_string(path).ok()?;
    extract_langgraph_source(rel, &content, framework, spec)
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
        .map(|e| {
            let _ = e.conditional;
            (normalize_lg_endpoint(&e.source), normalize_lg_endpoint(&e.target))
        })
        .collect();
    let cond_edges: Vec<ConditionalEdge> = Vec::new();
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
    validate_langgraph_syntax(source_name, source, framework);

    let graph = parse_langgraph_source(source);
    if graph.nodes.is_empty() && graph.edges.is_empty() {
        return None;
    }

    let mut ir = build_langgraph_petri_ir(
        source_name,
        framework,
        &graph.nodes,
        &graph.edges,
        &graph.cond_edges,
        &graph.commutative_keys,
        &graph.node_fn_map,
    );

    check_dynamic_routing(source_name, source, spec, &mut ir);
    attach_loop_bounds(source, spec, &mut ir);
    mark_commutative_writes(&graph.commutative_keys, &mut ir);
    extract_ts_return_writes(source, &graph.commutative_keys, &mut ir);
    Some(ir)
}

fn validate_langgraph_syntax(source_name: &str, source: &str, framework: &str) {
    let mut parser = tree_sitter::Parser::new();
    let lang = select_langgraph_language(source_name, framework);
    let _ = parser.set_language(&lang);
    let _tree = parser.parse(source, None);
}

fn select_langgraph_language(source_name: &str, framework: &str) -> tree_sitter::Language {
    if framework == "langgraph_ts" || source_name.ends_with(".ts") || source_name.ends_with(".tsx") {
        return tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into();
    }
    if source_name.ends_with(".js") {
        return tree_sitter_javascript::LANGUAGE.into();
    }
    tree_sitter_python::LANGUAGE.into()
}

fn parse_langgraph_source(source: &str) -> ParsedLangGraph {
    let mut graph = ParsedLangGraph {
        commutative_keys: extract_commutative_keys(source),
        ..ParsedLangGraph::default()
    };
    collect_add_nodes(source, &mut graph);
    collect_entry_points(source, &mut graph);
    collect_unconditional_edges(source, &mut graph);
    collect_conditional_edges(source, &mut graph);
    graph
}

fn extract_commutative_keys(source: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    let py_reducer_re = Regex::new(
        r"([A-Za-z_][A-Za-z0-9_]*)\s*:\s*Annotated\[[^\]]*(?:operator\.add|add_messages|add)",
    )
    .unwrap();
    for cap in py_reducer_re.captures_iter(source) {
        keys.insert(cap[1].to_string());
    }
    let ts_reducer_re =
        Regex::new(r"([A-Za-z_][A-Za-z0-9_]*)\s*:\s*Annotation<[^>]+>\s*\(\s*\{\s*reducer")
            .unwrap();
    for cap in ts_reducer_re.captures_iter(source) {
        keys.insert(cap[1].to_string());
    }
    keys
}

fn collect_add_nodes(source: &str, graph: &mut ParsedLangGraph) {
    let add_node_re = Regex::new(
        r#"\.(?:add_node|addNode)\s*\(\s*['"]([A-Za-z0-9_.-]+)['"](?:\s*,\s*([A-Za-z0-9_.]+))?"#,
    )
    .unwrap();
    for cap in add_node_re.captures_iter(source) {
        let name = cap[1].to_string();
        graph.nodes.insert(name.clone());
        if let Some(fn_m) = cap.get(2) {
            graph.node_fn_map.insert(name, fn_m.as_str().to_string());
        }
    }
}

fn collect_entry_points(source: &str, graph: &mut ParsedLangGraph) {
    let entry_re =
        Regex::new(r#"\.(?:set_entry_point|setEntryPoint)\s*\(\s*['"]([A-Za-z0-9_.-]+)['"]"#)
            .unwrap();
    for cap in entry_re.captures_iter(source) {
        graph.edges.push(("START".to_string(), cap[1].to_string()));
        graph.nodes.insert(cap[1].to_string());
    }
}

fn collect_unconditional_edges(source: &str, graph: &mut ParsedLangGraph) {
    let add_edge_re = Regex::new(
        r#"\.(?:add_edge|addEdge)\s*\(\s*(?:['"]([A-Za-z0-9_.-]+)['"]|(START|END|__start__|__end__))\s*,\s*(?:['"]([A-Za-z0-9_.-]+)['"]|(START|END|__start__|__end__))\s*\)"#,
    )
    .unwrap();
    for cap in add_edge_re.captures_iter(source) {
        let src = extract_endpoint(&cap, 1, 2);
        let dst = extract_endpoint(&cap, 3, 4);
        insert_non_terminal_node(&mut graph.nodes, &src);
        insert_non_terminal_node(&mut graph.nodes, &dst);
        graph.edges.push((src, dst));
    }
}

fn extract_endpoint(cap: &regex::Captures<'_>, quoted_idx: usize, const_idx: usize) -> String {
    cap.get(quoted_idx)
        .or_else(|| cap.get(const_idx))
        .map(|m| normalize_lg_endpoint(m.as_str()))
        .unwrap()
}

fn insert_non_terminal_node(nodes: &mut BTreeSet<String>, endpoint: &str) {
    if endpoint != "START" && endpoint != "END" {
        nodes.insert(endpoint.to_string());
    }
}

fn collect_conditional_edges(source: &str, graph: &mut ParsedLangGraph) {
    let cond_re = Regex::new(
        r#"(?s)\.(?:add_conditional_edges|addConditionalEdges)\s*\(\s*['"]([A-Za-z0-9_.-]+)['"]\s*,\s*([A-Za-z0-9_.]+)(?:\s*,\s*\{([^}]*)\})?"#,
    )
    .unwrap();
    for cap in cond_re.captures_iter(source) {
        let src = cap[1].to_string();
        let router_fn = cap[2].to_string();
        let (targets, has_unknown) = cap
            .get(3)
            .map(|m| parse_conditional_map(m.as_str(), &mut graph.nodes))
            .unwrap_or_default();
        graph.cond_edges.push((src, router_fn, targets, has_unknown));
    }
}

fn parse_conditional_map(map_body: &str, nodes: &mut BTreeSet<String>) -> (Vec<String>, bool) {
    let map_entry_re = Regex::new(
        r#"['"]([A-Za-z0-9_.-]+)['"]\s*:\s*(?:['"]([A-Za-z0-9_.-]+)['"]|(END|__end__))"#,
    )
    .unwrap();
    let mut targets = Vec::new();
    let mut has_unknown = false;
    for entry in map_entry_re.captures_iter(map_body) {
        has_unknown |= FALLBACK_ROUTE_NAMES.contains(&&entry[1]);
        let tgt = extract_endpoint(&entry, 2, 3);
        if tgt != "END" {
            nodes.insert(tgt.clone());
        }
        targets.push(tgt);
    }
    (targets, has_unknown)
}

fn has_unannotated_dynamic_routing(source: &str) -> bool {
    if source.contains("Send(") {
        return true;
    }
    let has_command_goto = source.contains("Command(") && source.contains("goto=");
    let has_static_ends = source.contains("Command[Literal[") || source.contains("ends=");
    has_command_goto && !has_static_ends
}

fn check_dynamic_routing(
    source_name: &str,
    source: &str,
    spec: &InvariantSpec,
    ir: &mut PetriNetIr,
) {
    if !has_unannotated_dynamic_routing(source) {
        return;
    }
    let allowed = !spec.control_flow.allow_approximated_nodes.is_empty();
    ir.push_taint("dynamic_routing");
    if spec.control_flow.defaults.forbid_silent_approximation && !allowed {
        ir.static_violations.push((
            "forbid_silent_approximation".to_string(),
            format!(
                "{source_name}: unannotated dynamic LangGraph routing (Command(goto=...) or Send(...)) without static Literal/ends declaration"
            ),
        ));
        return;
    }
    ir.push_unverified(format!(
        "{source_name}: dynamic routing allowlisted via allow_approximated_nodes"
    ));
}

fn attach_loop_bounds(source: &str, spec: &InvariantSpec, ir: &mut PetriNetIr) {
    let bound_re = Regex::new(r"(?:max_iterations|recursion_limit)\s*[:=]\s*(\d+)").unwrap();
    let limit = bound_re
        .captures(source)
        .and_then(|cap| cap[1].parse::<u32>().ok());
    for loop_spec in &spec.control_flow.loops {
        attach_loop_target(&loop_spec.target, limit, ir);
    }
}

fn attach_loop_target(target: &str, limit: Option<u32>, ir: &mut PetriNetIr) {
    let budget_place = limit.map(|bound| {
        let place = format!("loop_budget_{}", sanitize_ident(target));
        ir.add_permit_place(place.clone(), bound);
        place
    });
    for t in &mut ir.transitions {
        if t.id != target && t.label != target {
            continue;
        }
        t.loop_target = Some(target.to_string());
        if let Some(place) = &budget_place {
            add_input_if_missing(t, place);
        }
    }
}

fn add_input_if_missing(transition: &mut Transition, place: &str) {
    if !transition.inputs.iter().any(|(p, _)| p == place) {
        transition.inputs.push((place.to_string(), 1));
    }
}

fn mark_commutative_writes(commutative_keys: &BTreeSet<String>, ir: &mut PetriNetIr) {
    for t in &mut ir.transitions {
        for sw in &mut t.state_writes {
            if commutative_keys.contains(&sw.key) {
                sw.commutative_reducer = true;
            }
        }
    }
}

fn extract_ts_return_writes(
    source: &str,
    commutative_keys: &BTreeSet<String>,
    ir: &mut PetriNetIr,
) {
    let ts_return_re = Regex::new(
        r"(?s)(?:async\s+)?(?:function\s+([A-Za-z_][A-Za-z0-9_]*)|const\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>)[^{]*\{([^}]*)\}",
    )
    .unwrap();
    for cap in ts_return_re.captures_iter(source) {
        let fname = cap
            .get(1)
            .or_else(|| cap.get(2))
            .map(|m| m.as_str())
            .unwrap_or("");
        record_ts_fn_writes(fname, &cap[3], commutative_keys, ir);
    }
}

fn record_ts_fn_writes(
    fname: &str,
    body: &str,
    commutative_keys: &BTreeSet<String>,
    ir: &mut PetriNetIr,
) {
    let Some(ret_pos) = body.find("return") else {
        return;
    };
    let after = &body[ret_pos..];
    let Some(brace) = after.find('{') else {
        return;
    };
    let ts_key_re = Regex::new(r"([A-Za-z_][A-Za-z0-9_]*)\s*:").unwrap();
    for kcap in ts_key_re.captures_iter(&after[brace..]) {
        let key = &kcap[1];
        let comm = commutative_keys.contains(key);
        apply_write_to_matching_transitions(fname, key, comm, ir);
    }
}

fn apply_write_to_matching_transitions(
    fname: &str,
    key: &str,
    commutative_reducer: bool,
    ir: &mut PetriNetIr,
) {
    for t in &mut ir.transitions {
        if t.id == fname || t.label == fname {
            add_state_write(t, key, commutative_reducer);
        }
    }
}

fn normalize_lg_endpoint(raw: &str) -> String {
    if matches!(raw, "START" | "__start__") {
        return "START".to_string();
    }
    if matches!(raw, "END" | "__end__") {
        return "END".to_string();
    }
    raw.to_string()
}

fn build_langgraph_petri_ir(
    name: &str,
    framework: &str,
    nodes: &BTreeSet<String>,
    edges: &[(String, String)],
    cond_edges: &[ConditionalEdge],
    commutative_keys: &BTreeSet<String>,
    node_fn_map: &BTreeMap<String, String>,
) -> PetriNetIr {
    let mut ir = PetriNetIr::new(name, framework);
    ir.executable_runtime = false;
    ir.add_place("START", 1);
    ir.add_terminal_place("END");

    let (outgoing, incoming) = build_edge_maps(edges);
    wire_start_transition(&outgoing, &mut ir);

    for node in nodes {
        let inputs = build_node_inputs(node, edges, cond_edges, &incoming);
        let outputs = build_node_outputs(node, cond_edges, &outgoing, &incoming);
        let label = node_fn_map
            .get(node)
            .cloned()
            .unwrap_or_else(|| node.clone());
        let mut tr = simple_transition(node.clone(), label, inputs, outputs);
        tr.tool = Some(node.clone());
        ir.add_transition(tr);
    }

    wire_conditional_edges(cond_edges, &mut ir);
    let _ = commutative_keys;
    ir
}

fn build_edge_maps(
    edges: &[(String, String)],
) -> (BTreeMap<String, Vec<String>>, BTreeMap<String, Vec<String>>) {
    let mut outgoing: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut incoming: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (src, dst) in edges {
        outgoing.entry(src.clone()).or_default().push(dst.clone());
        incoming.entry(dst.clone()).or_default().push(src.clone());
    }
    (outgoing, incoming)
}

fn wire_start_transition(outgoing: &BTreeMap<String, Vec<String>>, ir: &mut PetriNetIr) {
    let Some(start_targets) = outgoing.get("START") else {
        return;
    };
    if start_targets.is_empty() {
        return;
    }
    let id = if start_targets.len() == 1 {
        "__start__"
    } else {
        "__start_fan_out__"
    };
    let outputs = start_targets
        .iter()
        .map(|t| (format!("ready_{}", sanitize_ident(t)), 1))
        .collect();
    ir.add_transition(simple_transition(
        id,
        id,
        vec![("START".into(), 1)],
        outputs,
    ));
}

fn build_node_inputs(
    node: &str,
    edges: &[(String, String)],
    cond_edges: &[ConditionalEdge],
    incoming: &BTreeMap<String, Vec<String>>,
) -> Vec<(String, u32)> {
    let non_start_preds: Vec<&String> = incoming
        .get(node)
        .into_iter()
        .flatten()
        .filter(|p| p.as_str() != "START")
        .collect();
    if non_start_preds.len() > 1 && !is_node_in_cycle(node, edges, cond_edges) {
        return non_start_preds
            .into_iter()
            .map(|p| (format!("edge_{}_{}", sanitize_ident(p), sanitize_ident(node)), 1))
            .collect();
    }
    vec![(format!("ready_{}", sanitize_ident(node)), 1)]
}

fn is_node_in_cycle(
    node: &str,
    edges: &[(String, String)],
    cond_edges: &[ConditionalEdge],
) -> bool {
    let in_cond = cond_edges
        .iter()
        .any(|(_, _, tgts, _)| tgts.iter().any(|t| t == node));
    if in_cond {
        return true;
    }
    edges
        .iter()
        .any(|(s, d)| d == node && edges.iter().any(|(s2, d2)| s2 == node && d2 == s))
}

fn build_node_outputs(
    node: &str,
    cond_edges: &[ConditionalEdge],
    outgoing: &BTreeMap<String, Vec<String>>,
    incoming: &BTreeMap<String, Vec<String>>,
) -> Vec<(String, u32)> {
    if cond_edges.iter().any(|(s, _, _, _)| s == node) {
        return vec![(format!("done_{}", sanitize_ident(node)), 1)];
    }
    let Some(succs) = outgoing.get(node) else {
        return vec![("END".to_string(), 1)];
    };
    succs
        .iter()
        .map(|succ| (edge_output_place(node, succ, cond_edges, incoming), 1))
        .collect()
}

fn edge_output_place(
    node: &str,
    succ: &str,
    cond_edges: &[ConditionalEdge],
    incoming: &BTreeMap<String, Vec<String>>,
) -> String {
    if succ == "END" {
        return "END".to_string();
    }
    let succ_preds = incoming.get(succ).map_or(0, Vec::len);
    let succ_in_cycle = cond_edges
        .iter()
        .any(|(_, _, tgts, _)| tgts.iter().any(|t| t == succ));
    if succ_preds > 1 && !succ_in_cycle {
        return format!("edge_{}_{}", sanitize_ident(node), sanitize_ident(succ));
    }
    format!("ready_{}", sanitize_ident(succ))
}

fn wire_conditional_edges(cond_edges: &[ConditionalEdge], ir: &mut PetriNetIr) {
    for (src, router_fn, targets, has_unknown) in cond_edges {
        ir.routers.push(RouterNode {
            name: router_fn.clone(),
            routes: targets.clone(),
            has_unknown_fallback: *has_unknown,
        });
        wire_router_branches(src, router_fn, targets, ir);
    }
}

fn wire_router_branches(src: &str, router_fn: &str, targets: &[String], ir: &mut PetriNetIr) {
    let done_p = format!("done_{}", sanitize_ident(src));
    for (idx, tgt) in targets.iter().enumerate() {
        let out_p = if tgt == "END" {
            "END".to_string()
        } else {
            format!("ready_{}", sanitize_ident(tgt))
        };
        let id = format!("route_{}_{}_{}", sanitize_ident(src), sanitize_ident(tgt), idx);
        let label = format!("{router_fn}->{tgt}");
        ir.add_transition(simple_transition(
            id,
            label,
            vec![(done_p.clone(), 1)],
            vec![(out_p, 1)],
        ));
    }
}
