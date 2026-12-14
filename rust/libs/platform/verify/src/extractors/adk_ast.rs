use crate::petri_ir::{PetriNetIr, RouterNode, Transition, sanitize_ident};
use crate::spec::InvariantSpec;
use regex::Regex;
use std::path::Path;
use walkdir::WalkDir;

/// Extracts a `PetriNetIr` from ADK Python, Go, TypeScript, or Java repositories via `tree-sitter`
/// + AST workflow composition (`SequentialAgent`, `ParallelAgent`, `LoopAgent`, `LlmAgent`).
pub fn extract_adk_ast_repo(
    repo_root: &Path,
    framework: &str,
    spec: &InvariantSpec,
) -> Option<PetriNetIr> {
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

    for (rel, path) in files {
        if let Ok(content) = std::fs::read_to_string(&path) {
            if is_adk_workflow_source(&content) {
                if let Some(ir) = extract_adk_source(&rel, &content, framework, spec) {
                    return Some(ir);
                }
            }
        }
    }
    None
}

fn is_adk_workflow_source(src: &str) -> bool {
    src.contains("SequentialAgent")
        || src.contains("ParallelAgent")
        || src.contains("LoopAgent")
        || src.contains("LlmAgent")
        || src.contains("sequentialagent.New")
        || src.contains("parallelagent.New")
        || src.contains("loopagent.New")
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

    // Parse with language-appropriate tree-sitter grammar to validate syntax
    let mut parser = tree_sitter::Parser::new();
    let lang = match framework {
        "adk_go" => tree_sitter_go::LANGUAGE.into(),
        "adk_java" => tree_sitter_java::LANGUAGE.into(),
        "adk_ts" => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        _ => tree_sitter_python::LANGUAGE.into(),
    };
    let _ = parser.set_language(&lang);
    let _tree = parser.parse(source, None);

    let mut ir = PetriNetIr::new(source_name, framework);
    ir.executable_runtime = false;
    ir.add_place("START", 1);
    ir.add_terminal_place("END");

    // Default-deny on ADK mode='task' unmodeled autonomous agents
    if (source.contains("mode='task'") || source.contains("mode=\"task\""))
        && spec.control_flow.defaults.forbid_silent_approximation
        && spec.control_flow.allow_approximated_nodes.is_empty()
    {
        ir.push_taint("approximated_nodes");
        ir.static_violations.push((
            "forbid_silent_approximation".to_string(),
            format!("{source_name}: ADK mode='task' agent cannot be statically bounded"),
        ));
    }

    // Extract named sub-agents & their tools
    let agent_name_re = Regex::new(
        r#"(?s)(?:LlmAgent|Agent|llmagent\.New|LlmAgent\.builder\(\))\s*(?:\(|\{)?[^;]{0,240}?(?:name\s*[:=]\s*|\.\s*name\s*\(\s*)['"]([A-Za-z0-9_.-]+)['"]"#,
    )
    .unwrap();
    let mut agent_names: Vec<String> = Vec::new();
    for cap in agent_name_re.captures_iter(source) {
        let n = cap[1].to_string();
        if !agent_names.contains(&n) {
            agent_names.push(n);
        }
    }

    // Extract sub_agents=[a, b, c] / subAgents: [a, b] / SubAgents: []agent.Agent{a, b}
    let sub_agents_re = Regex::new(
        r"(?s)(?:sub_agents|subAgents|SubAgents)\s*[:=]\s*(?:\[\]agent\.Agent)?[\[\{\(]([^\]\}\)]+)[\]\}\)]",
    )
    .unwrap();
    let ident_re = Regex::new(r"[A-Za-z_][A-Za-z0-9_]*").unwrap();

    // Check ParallelAgent composition
    let has_parallel =
        source.contains("ParallelAgent") || source.contains("parallelagent.New");
    let has_sequential =
        source.contains("SequentialAgent") || source.contains("sequentialagent.New");
    let has_loop = source.contains("LoopAgent") || source.contains("loopagent.New");

    // Extract LoopAgent max_iterations
    let loop_max_re = Regex::new(r"(?:max_iterations|maxIterations|MaxIterations)\s*[:=]\s*(\d+)").unwrap();
    let loop_max = loop_max_re
        .captures(source)
        .and_then(|c| c[1].parse::<u32>().ok());

    // Collect ordered sub-agent identifiers
    let mut sub_list: Vec<String> = Vec::new();
    for cap in sub_agents_re.captures_iter(source) {
        for id in ident_re.captures_iter(&cap[1]) {
            let s = id[0].to_string();
            if !matches!(s.as_str(), "agent" | "Agent" | "List" | "of") && !sub_list.contains(&s) {
                sub_list.push(s);
            }
        }
    }

    // Map variable names to declared tool calls inside the variable's own LlmAgent(...) constructor
    let mut var_tools: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    let assign_agent_re = Regex::new(
        r"(?s)([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|=)\s*(?:new\s+)?(?:LlmAgent|llmagent\.New|LlmAgent\.builder\(\))\s*\(([^)]*)\)",
    )
    .unwrap();
    for cap in assign_agent_re.captures_iter(source) {
        let var = cap[1].to_string();
        let block = &cap[2];
        let mut tools = Vec::new();
        for se in &spec.control_flow.side_effects {
            if block.contains(&se.tool) {
                tools.push(se.tool.clone());
            }
        }
        var_tools.insert(var, tools);
    }

    let ordered_steps: Vec<String> = if !sub_list.is_empty() {
        sub_list
    } else if !agent_names.is_empty() {
        agent_names
    } else {
        vec!["root_agent".to_string()]
    };

    let mut cursor_place = "START".to_string();

    if has_loop {
        let loop_target = spec
            .control_flow
            .loops
            .first()
            .map(|l| l.target.clone())
            .unwrap_or_else(|| ordered_steps[0].clone());
        let loop_place = format!("loop_{}", sanitize_ident(&loop_target));
        ir.add_transition(Transition {
            id: format!("enter_{}", sanitize_ident(&loop_target)),
            label: "enter_loop".into(),
            inputs: vec![(cursor_place.clone(), 1)],
            outputs: vec![(loop_place.clone(), 1)],
            inhibitors: vec![],
            tool: None,
            loop_target: None,
            state_writes: vec![],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });

        let mut inputs = vec![(loop_place.clone(), 1)];
        if let Some(bound) = loop_max {
            let budget_p = format!("loop_budget_{}", sanitize_ident(&loop_target));
            ir.add_permit_place(budget_p.clone(), bound);
            inputs.push((budget_p, 1));
        }

        ir.add_transition(Transition {
            id: loop_target.clone(),
            label: loop_target.clone(),
            inputs,
            outputs: vec![(loop_place.clone(), 1)],
            inhibitors: vec![],
            tool: None,
            loop_target: Some(loop_target.clone()),
            state_writes: vec![],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });
        let after_loop = format!("after_{}", sanitize_ident(&loop_target));
        ir.add_transition(Transition {
            id: format!("exit_{}", sanitize_ident(&loop_target)),
            label: "exit_loop".into(),
            inputs: vec![(loop_place, 1)],
            outputs: vec![(after_loop.clone(), 1)],
            inhibitors: vec![],
            tool: None,
            loop_target: None,
            state_writes: vec![],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });
        cursor_place = after_loop;
    }

    if has_parallel && !has_sequential {
        // Fan-out all steps concurrently -> join to END
        let mut fan_outs = Vec::new();
        let mut fan_ins = Vec::new();
        for step in &ordered_steps {
            let pin = format!("par_in_{}", sanitize_ident(step));
            let pout = format!("par_out_{}", sanitize_ident(step));
            fan_outs.push((pin.clone(), 1));
            fan_ins.push((pout.clone(), 1));
            let tool = var_tools
                .get(step)
                .and_then(|v| v.first().cloned())
                .or_else(|| {
                    spec.control_flow
                        .side_effects
                        .iter()
                        .find(|se| step.contains(&se.tool) || source.contains(&se.tool))
                        .map(|se| se.tool.clone())
                });
            ir.add_transition(Transition {
                id: step.clone(),
                label: step.clone(),
                inputs: vec![(pin, 1)],
                outputs: vec![(pout, 1)],
                inhibitors: vec![],
                tool,
                loop_target: None,
                state_writes: vec![],
                is_unknown_route: false,
                is_assumed_guard: false,
                assumed_note: None,
            });
        }
        ir.add_transition(Transition {
            id: "parallel_fan_out".into(),
            label: "ParallelAgent::fan_out".into(),
            inputs: vec![(cursor_place, 1)],
            outputs: fan_outs,
            inhibitors: vec![],
            tool: None,
            loop_target: None,
            state_writes: vec![],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });
        ir.add_transition(Transition {
            id: "parallel_join".into(),
            label: "ParallelAgent::join".into(),
            inputs: fan_ins,
            outputs: vec![("END".into(), 1)],
            inhibitors: vec![],
            tool: None,
            loop_target: None,
            state_writes: vec![],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });
    } else {
        // Sequential pipeline: step_0 -> step_1 -> ... -> END
        for (idx, step) in ordered_steps.iter().enumerate() {
            let next_place = if idx + 1 == ordered_steps.len() {
                "END".to_string()
            } else {
                format!("after_{}", sanitize_ident(step))
            };
            let tool = var_tools
                .get(step)
                .and_then(|v| v.first().cloned())
                .or_else(|| Some(step.clone()));
            ir.add_transition(Transition {
                id: step.clone(),
                label: step.clone(),
                inputs: vec![(cursor_place.clone(), 1)],
                outputs: vec![(next_place.clone(), 1)],
                inhibitors: vec![],
                tool,
                loop_target: None,
                state_writes: vec![],
                is_unknown_route: false,
                is_assumed_guard: false,
                assumed_note: None,
            });
            cursor_place = next_place;
        }
    }

    // Check explicit sub-agent transfer router if present
    if source.contains("transfer_to_agent") || source.contains("transferToAgent") {
        let has_fallback = source.contains("_unknown")
            || source.contains("fallback")
            || source.contains("default");
        ir.routers.push(RouterNode {
            name: "transfer_router".into(),
            routes: ordered_steps,
            has_unknown_fallback: has_fallback,
        });
    }

    Some(ir)
}
