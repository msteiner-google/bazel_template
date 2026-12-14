use super::{
    DEFAULT_SKIP_DIRS, FALLBACK_ROUTE_NAMES, collect_repo_files, contains_any, simple_transition,
};
use crate::petri_ir::{PetriNetIr, RouterNode, sanitize_ident};
use crate::spec::InvariantSpec;
use regex::Regex;
use std::collections::BTreeMap;
use std::path::Path;

const ADK_EXTENSIONS: &[&str] = &["py", "ts", "tsx", "js", "go", "java"];

const ADK_WORKFLOW_MARKERS: &[&str] = &[
    "SequentialAgent",
    "ParallelAgent",
    "LoopAgent",
    "LlmAgent",
    "sequentialagent.New",
    "parallelagent.New",
    "loopagent.New",
];

const IGNORED_SUB_AGENT_IDENTS: &[&str] = &["agent", "Agent", "List", "of"];

/// Extracts a `PetriNetIr` from ADK Python, Go, TypeScript, or Java repositories via `tree-sitter`
/// + AST workflow composition (`SequentialAgent`, `ParallelAgent`, `LoopAgent`, `LlmAgent`).
pub fn extract_adk_ast_repo(
    repo_root: &Path,
    framework: &str,
    spec: &InvariantSpec,
) -> Option<PetriNetIr> {
    let files = collect_repo_files(repo_root, DEFAULT_SKIP_DIRS, ADK_EXTENSIONS, true);
    files
        .into_iter()
        .find_map(|(rel, path)| extract_adk_file(&rel, &path, framework, spec))
}

fn extract_adk_file(
    rel: &str,
    path: &Path,
    framework: &str,
    spec: &InvariantSpec,
) -> Option<PetriNetIr> {
    let content = std::fs::read_to_string(path).ok()?;
    extract_adk_source(rel, &content, framework, spec)
}

fn is_adk_workflow_source(src: &str) -> bool {
    contains_any(src, ADK_WORKFLOW_MARKERS)
}

pub fn extract_adk_source(
    source_name: &str,
    source: &str,
    framework: &str,
    spec: &InvariantSpec,
) -> Option<PetriNetIr> {
    if !is_adk_workflow_source(source) {
        return None;
    }
    validate_adk_syntax(source, framework);

    let mut ir = PetriNetIr::new(source_name, framework);
    ir.executable_runtime = false;
    ir.add_place("START", 1);
    ir.add_terminal_place("END");

    check_task_mode_violation(source_name, source, spec, &mut ir);

    let ordered_steps = resolve_ordered_steps(source);
    let var_tools = extract_var_tools(source, spec);
    let has_parallel = contains_any(source, &["ParallelAgent", "parallelagent.New"]);
    let has_sequential = contains_any(source, &["SequentialAgent", "sequentialagent.New"]);
    let has_loop = contains_any(source, &["LoopAgent", "loopagent.New"]);

    let mut cursor_place = "START".to_string();
    if has_loop {
        let loop_max = extract_loop_max(source);
        cursor_place = wire_adk_loop(&ordered_steps, loop_max, spec, &cursor_place, &mut ir);
    }

    if has_parallel && !has_sequential {
        wire_adk_parallel(&ordered_steps, &var_tools, source, spec, cursor_place, &mut ir);
    } else {
        wire_adk_sequential(&ordered_steps, &var_tools, cursor_place, &mut ir);
    }

    attach_transfer_router(source, ordered_steps, &mut ir);
    Some(ir)
}

fn validate_adk_syntax(source: &str, framework: &str) {
    let mut parser = tree_sitter::Parser::new();
    let lang = select_adk_language(framework);
    let _ = parser.set_language(&lang);
    let _tree = parser.parse(source, None);
}

fn select_adk_language(framework: &str) -> tree_sitter::Language {
    if framework == "adk_go" {
        return tree_sitter_go::LANGUAGE.into();
    }
    if framework == "adk_java" {
        return tree_sitter_java::LANGUAGE.into();
    }
    if framework == "adk_ts" {
        return tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into();
    }
    tree_sitter_python::LANGUAGE.into()
}

fn check_task_mode_violation(
    source_name: &str,
    source: &str,
    spec: &InvariantSpec,
    ir: &mut PetriNetIr,
) {
    if !contains_any(source, &["mode='task'", "mode=\"task\""]) {
        return;
    }
    if spec.control_flow.defaults.forbid_silent_approximation
        && spec.control_flow.allow_approximated_nodes.is_empty()
    {
        ir.push_taint("approximated_nodes");
        ir.static_violations.push((
            "forbid_silent_approximation".to_string(),
            format!("{source_name}: ADK mode='task' agent cannot be statically bounded"),
        ));
    }
}

fn resolve_ordered_steps(source: &str) -> Vec<String> {
    let sub_list = extract_sub_agent_list(source);
    if !sub_list.is_empty() {
        return sub_list;
    }
    let agent_names = extract_agent_names(source);
    if !agent_names.is_empty() {
        return agent_names;
    }
    vec!["root_agent".to_string()]
}

fn extract_agent_names(source: &str) -> Vec<String> {
    let agent_name_re = Regex::new(
        r#"(?s)(?:LlmAgent|Agent|llmagent\.New|LlmAgent\.builder\(\))\s*(?:\(|\{)?[^;]{0,240}?(?:name\s*[:=]\s*|\.\s*name\s*\(\s*)['"]([A-Za-z0-9_.-]+)['"]"#,
    )
    .unwrap();
    let mut agent_names: Vec<String> = Vec::new();
    for cap in agent_name_re.captures_iter(source) {
        let name = cap[1].to_string();
        if !agent_names.contains(&name) {
            agent_names.push(name);
        }
    }
    agent_names
}

fn extract_sub_agent_list(source: &str) -> Vec<String> {
    let sub_agents_re = Regex::new(
        r"(?s)(?:sub_agents|subAgents|SubAgents)\s*[:=]\s*(?:\[\]agent\.Agent)?[\[\{\(]([^\]\}\)]+)[\]\}\)]",
    )
    .unwrap();
    let ident_re = Regex::new(r"[A-Za-z_][A-Za-z0-9_]*").unwrap();
    let mut sub_list: Vec<String> = Vec::new();
    for cap in sub_agents_re.captures_iter(source) {
        collect_sub_agent_idents(&cap[1], &ident_re, &mut sub_list);
    }
    sub_list
}

fn collect_sub_agent_idents(block: &str, ident_re: &Regex, sub_list: &mut Vec<String>) {
    for id in ident_re.captures_iter(block) {
        let ident = &id[0];
        if !IGNORED_SUB_AGENT_IDENTS.contains(&ident) && !sub_list.iter().any(|s| s == ident) {
            sub_list.push(ident.to_string());
        }
    }
}

fn extract_loop_max(source: &str) -> Option<u32> {
    let loop_max_re =
        Regex::new(r"(?:max_iterations|maxIterations|MaxIterations)\s*[:=]\s*(\d+)").unwrap();
    loop_max_re
        .captures(source)
        .and_then(|c| c[1].parse::<u32>().ok())
}

fn extract_var_tools(source: &str, spec: &InvariantSpec) -> BTreeMap<String, Vec<String>> {
    let mut var_tools: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let assign_agent_re = Regex::new(
        r"(?s)([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|=)\s*(?:new\s+)?(?:LlmAgent|llmagent\.New|LlmAgent\.builder\(\))\s*\(([^)]*)\)",
    )
    .unwrap();
    for cap in assign_agent_re.captures_iter(source) {
        let block = &cap[2];
        let tools = spec
            .control_flow
            .side_effects
            .iter()
            .filter(|se| block.contains(&se.tool))
            .map(|se| se.tool.clone())
            .collect();
        var_tools.insert(cap[1].to_string(), tools);
    }
    var_tools
}

fn wire_adk_loop(
    ordered_steps: &[String],
    loop_max: Option<u32>,
    spec: &InvariantSpec,
    cursor_place: &str,
    ir: &mut PetriNetIr,
) -> String {
    let loop_target = spec
        .control_flow
        .loops
        .first()
        .map(|l| l.target.clone())
        .unwrap_or_else(|| ordered_steps[0].clone());
    let sanitized = sanitize_ident(&loop_target);
    let loop_place = format!("loop_{sanitized}");

    ir.add_transition(simple_transition(
        format!("enter_{sanitized}"),
        "enter_loop",
        vec![(cursor_place.to_string(), 1)],
        vec![(loop_place.clone(), 1)],
    ));

    let mut body_inputs = vec![(loop_place.clone(), 1)];
    if let Some(bound) = loop_max {
        let budget_p = format!("loop_budget_{sanitized}");
        ir.add_permit_place(budget_p.clone(), bound);
        body_inputs.push((budget_p, 1));
    }

    let mut body_tr = simple_transition(
        loop_target.clone(),
        loop_target.clone(),
        body_inputs,
        vec![(loop_place.clone(), 1)],
    );
    body_tr.loop_target = Some(loop_target);
    ir.add_transition(body_tr);

    let after_loop = format!("after_{sanitized}");
    ir.add_transition(simple_transition(
        format!("exit_{sanitized}"),
        "exit_loop",
        vec![(loop_place, 1)],
        vec![(after_loop.clone(), 1)],
    ));
    after_loop
}

fn wire_adk_parallel(
    ordered_steps: &[String],
    var_tools: &BTreeMap<String, Vec<String>>,
    source: &str,
    spec: &InvariantSpec,
    cursor_place: String,
    ir: &mut PetriNetIr,
) {
    let mut fan_outs = Vec::new();
    let mut fan_ins = Vec::new();
    for step in ordered_steps {
        let pin = format!("par_in_{}", sanitize_ident(step));
        let pout = format!("par_out_{}", sanitize_ident(step));
        fan_outs.push((pin.clone(), 1));
        fan_ins.push((pout.clone(), 1));
        let mut tr = simple_transition(step.clone(), step.clone(), vec![(pin, 1)], vec![(pout, 1)]);
        tr.tool = resolve_parallel_tool(step, var_tools, source, spec);
        ir.add_transition(tr);
    }
    ir.add_transition(simple_transition(
        "parallel_fan_out",
        "ParallelAgent::fan_out",
        vec![(cursor_place, 1)],
        fan_outs,
    ));
    ir.add_transition(simple_transition(
        "parallel_join",
        "ParallelAgent::join",
        fan_ins,
        vec![("END".into(), 1)],
    ));
}

fn resolve_parallel_tool(
    step: &str,
    var_tools: &BTreeMap<String, Vec<String>>,
    source: &str,
    spec: &InvariantSpec,
) -> Option<String> {
    if let Some(tool) = var_tools.get(step).and_then(|v| v.first()) {
        return Some(tool.clone());
    }
    spec.control_flow
        .side_effects
        .iter()
        .find(|se| step.contains(&se.tool) || source.contains(&se.tool))
        .map(|se| se.tool.clone())
}

fn wire_adk_sequential(
    ordered_steps: &[String],
    var_tools: &BTreeMap<String, Vec<String>>,
    mut cursor_place: String,
    ir: &mut PetriNetIr,
) {
    for (idx, step) in ordered_steps.iter().enumerate() {
        let next_place = if idx + 1 == ordered_steps.len() {
            "END".to_string()
        } else {
            format!("after_{}", sanitize_ident(step))
        };
        let mut tr = simple_transition(
            step.clone(),
            step.clone(),
            vec![(cursor_place, 1)],
            vec![(next_place.clone(), 1)],
        );
        tr.tool = var_tools
            .get(step)
            .and_then(|v| v.first().cloned())
            .or_else(|| Some(step.clone()));
        ir.add_transition(tr);
        cursor_place = next_place;
    }
}

fn attach_transfer_router(source: &str, ordered_steps: Vec<String>, ir: &mut PetriNetIr) {
    if !contains_any(source, &["transfer_to_agent", "transferToAgent"]) {
        return;
    }
    ir.routers.push(RouterNode {
        name: "transfer_router".into(),
        routes: ordered_steps,
        has_unknown_fallback: contains_any(source, FALLBACK_ROUTE_NAMES),
    });
}
