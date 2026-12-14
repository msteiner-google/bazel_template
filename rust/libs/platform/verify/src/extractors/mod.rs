pub mod adk_ast;
pub mod adk_yaml;
pub mod custom_fn;
pub mod langgraph;

use crate::petri_ir::PetriNetIr;
use crate::spec::{AxiomKind, InvariantSpec};
use std::path::Path;
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct DetectedFramework {
    pub framework: String,
    pub version: String,
    pub has_libpetri: bool,
    pub discovered_graphs: Vec<String>,
    pub discovered_tools: Vec<String>,
}

/// Auto-detects the agent framework and version from repo manifests and source files.
pub fn detect_framework(repo_root: &Path, override_framework: &str) -> DetectedFramework {
    let mut manifests = String::new();
    for candidate in [
        "pyproject.toml",
        "requirements.txt",
        "package.json",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
    ] {
        if let Ok(text) = std::fs::read_to_string(repo_root.join(candidate)) {
            manifests.push_str(&text);
            manifests.push('\n');
        }
    }

    let mut source_samples = String::new();
    let mut has_py = false;
    let mut has_ts = false;
    let mut has_go = false;
    let mut has_java = false;
    let mut discovered_graphs = Vec::new();
    let mut discovered_tools = Vec::new();

    for entry in WalkDir::new(repo_root)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !matches!(
                name.as_ref(),
                ".git" | "node_modules" | "target" | ".venv" | "__pycache__" | "dist"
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
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if rel_str.contains("mutants/") {
            continue;
        }
        let ext = entry
            .path()
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        match ext.as_str() {
            "py" => has_py = true,
            "ts" | "tsx" | "js" => has_ts = true,
            "go" => has_go = true,
            "java" => has_java = true,
            "yaml" | "yml" => {
                if let Ok(t) = std::fs::read_to_string(entry.path()) {
                    if t.contains("places:") && t.contains("transitions:") {
                        discovered_graphs.push(rel_str.clone());
                    }
                }
                continue;
            }
            _ => continue,
        }
        if let Ok(t) = std::fs::read_to_string(entry.path()) {
            if t.contains("StateGraph")
                || t.contains("SequentialAgent")
                || t.contains("ParallelAgent")
                || t.contains("LoopAgent")
                || t.contains("LlmAgent")
                || t.contains("PetriWorkflow")
            {
                discovered_graphs.push(rel_str.clone());
            }
            for tool_pat in ["issue_refund", "delete_resource", "send_email", "execute_payment", "commit"] {
                if t.contains(tool_pat) && !discovered_tools.contains(&tool_pat.to_string()) {
                    discovered_tools.push(tool_pat.to_string());
                }
            }
            if source_samples.len() < 128_000 {
                source_samples.push_str(&t);
                source_samples.push('\n');
            }
        }
    }

    let combined = format!("{manifests}\n{source_samples}");
    let has_libpetri = combined.contains("adk-libpetri")
        || combined.contains("adk_libpetri")
        || combined.contains("PetriWorkflow");

    let framework = if override_framework != "auto" && !override_framework.is_empty() {
        override_framework.to_string()
    } else if combined.contains("langgraph") || combined.contains("StateGraph") {
        if has_ts && !has_py {
            "langgraph_ts".to_string()
        } else {
            "langgraph_py".to_string()
        }
    } else if combined.contains("google.golang.org/adk") || (has_go && combined.contains("SequentialAgent")) {
        "adk_go".to_string()
    } else if combined.contains("@google/adk") || (has_ts && combined.contains("LlmAgent")) {
        "adk_ts".to_string()
    } else if combined.contains("com.google.adk") || (has_java && combined.contains("SequentialAgent")) {
        "adk_java".to_string()
    } else if combined.contains("google-adk") || combined.contains("google.adk") || has_libpetri {
        "adk_python".to_string()
    } else if combined.contains("@langchain/") || (has_ts && combined.contains("langchain")) {
        "langchain_ts".to_string()
    } else if combined.contains("langchain") {
        "langchain_py".to_string()
    } else if has_py {
        "adk_python".to_string()
    } else if has_ts {
        "langgraph_ts".to_string()
    } else if has_go {
        "adk_go".to_string()
    } else if has_java {
        "adk_java".to_string()
    } else {
        "unknown".to_string()
    };

    DetectedFramework {
        framework,
        version: "detected".to_string(),
        has_libpetri,
        discovered_graphs,
        discovered_tools,
    }
}

/// Extracts a combined `PetriNetIr` for `repo_root` according to `framework` and `spec`,
/// applying custom-function lowering and out-of-band `--spec` `axioms:`.
pub fn extract_repo_ir(
    repo_root: &Path,
    framework: &str,
    spec: &InvariantSpec,
) -> Option<PetriNetIr> {
    if matches!(framework, "langchain_py" | "langchain_ts") {
        // Tier A only per spec; only check static max_iterations if present.
        return None;
    }

    let mut ir = match framework {
        "langgraph_py" | "langgraph_ts" => langgraph::extract_langgraph_repo(repo_root, framework, spec),
        "adk_python" => adk_yaml::extract_adk_yaml_repo(repo_root)
            .or_else(|| adk_ast::extract_adk_ast_repo(repo_root, framework, spec)),
        "adk_go" | "adk_ts" | "adk_java" => adk_ast::extract_adk_ast_repo(repo_root, framework, spec),
        _ => adk_yaml::extract_adk_yaml_repo(repo_root)
            .or_else(|| langgraph::extract_langgraph_repo(repo_root, framework, spec))
            .or_else(|| adk_ast::extract_adk_ast_repo(repo_root, framework, spec)),
    }?;

    // Apply custom function AST lowering across repo source files (excluding mutants)
    custom_fn::refine_ir_with_repo_functions(repo_root, spec, &mut ir);

    // Apply explicit out-of-band `--spec` axioms
    apply_spec_axioms(spec, &mut ir);

    ir.dedup_metadata();
    Some(ir)
}

/// Extracts a `PetriNetIr` from a single file (used by the fail-closed mutant runner).
pub fn extract_single_file_ir(
    path: &Path,
    rel_posix: &str,
    content: &str,
    spec: &InvariantSpec,
) -> Option<PetriNetIr> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let mut ir = match ext.as_str() {
        "yaml" | "yml" | "json" => adk_yaml::parse_blueprint_str(rel_posix, content),
        "py" | "ts" | "tsx" | "js" => {
            if content.contains("StateGraph") {
                let fw = if ext == "py" {
                    "langgraph_py"
                } else {
                    "langgraph_ts"
                };
                langgraph::extract_langgraph_source(rel_posix, content, fw, spec)
            } else {
                let fw = if ext == "py" { "adk_python" } else { "adk_ts" };
                adk_ast::extract_adk_source(rel_posix, content, fw, spec)
            }
        }
        "go" => adk_ast::extract_adk_source(rel_posix, content, "adk_go", spec),
        "java" => adk_ast::extract_adk_source(rel_posix, content, "adk_java", spec),
        _ => None,
    }?;

    custom_fn::refine_ir_with_source(rel_posix, content, spec, &mut ir);
    // Note: intentionally do NOT apply repo axioms that would mask a mutant unless targeted at the mutant
    ir.dedup_metadata();
    Some(ir)
}

pub fn apply_spec_axioms(spec: &InvariantSpec, ir: &mut PetriNetIr) {
    for axiom in &spec.axioms {
        let symbol = axiom
            .target
            .rsplit(':')
            .next()
            .unwrap_or(&axiom.target)
            .trim();
        let test_suffix = axiom
            .verified_by_test
            .as_deref()
            .map(|t| format!(" [verified_by_test: {t}]"))
            .unwrap_or_default();
        let note = format!(
            "axiom({:?}) on {} via {}{}",
            axiom.kind, axiom.target, axiom.mechanism, test_suffix
        );

        match axiom.kind {
            AxiomKind::AtMostOnceGuard => {
                ir.inject_assumed_permit(symbol, note);
                if axiom.verified_by_test.is_none() {
                    ir.push_taint("untested_assumed_guard");
                }
            }
            AxiomKind::OpaqueNodeContract => {
                ir.push_assumed(note);
                // Remove opaque_custom_node unverified note for this symbol if present
                ir.unverified_notes.retain(|u| !u.contains(symbol));
                for t in &mut ir.transitions {
                    if t.id == symbol || t.label == symbol {
                        for w in &axiom.writes {
                            if !t.state_writes.iter().any(|sw| sw.key == *w) {
                                t.state_writes.push(crate::petri_ir::StateWrite {
                                    key: w.clone(),
                                    commutative_reducer: false,
                                });
                            }
                        }
                    }
                }
                if !axiom.routes.is_empty() {
                    let has_unknown = axiom
                        .routes
                        .iter()
                        .any(|r| r == "_unknown" || r == "fallback" || r == "default");
                    if let Some(router) = ir.routers.iter_mut().find(|r| r.name == symbol) {
                        router.routes = axiom.routes.clone();
                        router.has_unknown_fallback = has_unknown;
                    } else {
                        ir.routers.push(crate::petri_ir::RouterNode {
                            name: symbol.to_string(),
                            routes: axiom.routes.clone(),
                            has_unknown_fallback: has_unknown,
                        });
                    }
                }
            }
        }
    }
}
