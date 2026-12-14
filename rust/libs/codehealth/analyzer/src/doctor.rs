use crate::agent_verify::resolve_spec_path;
use crate::config::{self, CodeHealthConfig};
use crate::discovery::is_git_info_exclude_configured;
use crate::git_mining::is_git_repo;
use globset::{Glob, GlobSet, GlobSetBuilder};
use platform_sinks::build_sink;
use platform_verify::extractors::detect_framework;
use platform_verify::spec::InvariantSpec;
use platform_verify::z3_ffi::check_solver_ready;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::Write;
use std::path::Path;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentVerificationDoctor {
    pub solver_ready: bool,
    pub solver_version: Option<String>,
    pub detected_frameworks: Vec<String>,
    pub primary_framework: String,
    pub has_libpetri: bool,
    pub spec_exists: bool,
    pub spec_path: Option<String>,
    pub tcb_dir_exists: bool,
    pub mutants_exist: bool,
    pub traces_exist: bool,
    pub discovered_graphs: Vec<String>,
    pub discovered_tools: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DoctorFinding {
    pub severity: String,
    pub check: String,
    pub message: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DoctorReport {
    pub is_git_repo: bool,
    pub config_exists: bool,
    pub config_valid: bool,
    pub git_exclude_configured: bool,
    pub sink_kind: Option<String>,
    pub sink_ready: Option<bool>,
    pub sink_detail: Option<String>,
    pub agent_verification: AgentVerificationDoctor,
    pub findings: Vec<DoctorFinding>,
    pub healthy: bool,
}

/// Runs diagnostics across git, `.codehealth/config.yaml`, outbound sink readiness,
/// embedded Z3 solver, and agent framework/spec/TCB/mutant/trace readiness.
pub async fn run_doctor(repo_root: &Path) -> DoctorReport {
    let mut findings = Vec::new();
    let git_ok = is_git_repo(repo_root);
    if !git_ok {
        findings.push(DoctorFinding {
            severity: "warning".into(),
            check: "git_repo".into(),
            message: "Directory is not inside a git worktree; git history metrics will be zeroed."
                .into(),
            remediation: "Initialize git (`git init`) or run from the repository root.".into(),
        });
    }

    let cfg_path = config::config_path(repo_root);
    let config_exists = cfg_path.is_file();
    let (config_valid, cfg) = if config_exists {
        match config::load_or_default(repo_root) {
            Ok(c) => (true, c),
            Err(e) => {
                findings.push(DoctorFinding {
                    severity: "error".into(),
                    check: "config_yaml".into(),
                    message: format!("Invalid .codehealth/config.yaml: {e}"),
                    remediation: "Run `/codehealth setup` to regenerate .codehealth/config.yaml."
                        .into(),
                });
                (false, CodeHealthConfig::default_for_repo(repo_root))
            }
        }
    } else {
        findings.push(DoctorFinding {
            severity: "warning".into(),
            check: "config_yaml".into(),
            message: ".codehealth/config.yaml not found.".into(),
            remediation: "Run `/codehealth setup` to initialize project config and git excludes."
                .into(),
        });
        (false, CodeHealthConfig::default_for_repo(repo_root))
    };

    let git_exclude_configured = is_git_info_exclude_configured(repo_root);
    if git_ok && !git_exclude_configured {
        findings.push(DoctorFinding {
            severity: "warning".into(),
            check: "git_exclude".into(),
            message: ".codehealth/ is not yet listed in .git/info/exclude.".into(),
            remediation: "Run `/codehealth setup` so local artifacts never pollute `git status`."
                .into(),
        });
    }

    // Async sink readiness check
    let mut sink_kind = None;
    let mut sink_ready = None;
    let mut sink_detail = None;
    if let Some(sink_cfg) = &cfg.sink {
        match build_sink(sink_cfg) {
            Ok(sink) => {
                sink_kind = Some(sink.kind().to_string());
                match sink.check_ready().await {
                    Ok(health) => {
                        sink_ready = Some(health.ready);
                        sink_detail = Some(health.detail.clone());
                        if !health.ready {
                            findings.push(DoctorFinding {
                                severity: "warning".into(),
                                check: "sink_ready".into(),
                                message: format!(
                                    "Configured {} sink is not ready: {}",
                                    health.kind, health.detail
                                ),
                                remediation:
                                    "Verify sink credentials/env vars or run `/codehealth setup`."
                                        .into(),
                            });
                        }
                    }
                    Err(err) => {
                        sink_ready = Some(false);
                        sink_detail = Some(err.to_string());
                        findings.push(DoctorFinding {
                            severity: "warning".into(),
                            check: "sink_ready".into(),
                            message: format!("Sink readiness probe failed: {err}"),
                            remediation:
                                "Check network/auth configuration or run `/codehealth setup`."
                                    .into(),
                        });
                    }
                }
            }
            Err(err) => {
                sink_ready = Some(false);
                sink_detail = Some(err.to_string());
                findings.push(DoctorFinding {
                    severity: "error".into(),
                    check: "sink_config".into(),
                    message: format!("Sink configuration error: {err}"),
                    remediation: "Fix `sink:` in .codehealth/config.yaml via `/codehealth setup`."
                        .into(),
                });
            }
        }
    }

    // Agent verification diagnostics
    let (solver_ready, solver_version) = match check_solver_ready() {
        Ok(ver) => (true, Some(ver)),
        Err(err) => {
            findings.push(DoctorFinding {
                severity: "error".into(),
                check: "z3_solver".into(),
                message: format!("Embedded Z3 solver self-check failed: {err}"),
                remediation: "Rebuild binary with statically linked `@z3//:z3_static`.".into(),
            });
            (false, None)
        }
    };

    let detected = detect_framework(repo_root, "auto");
    let detected_frameworks = detect_all_agent_frameworks(repo_root);
    let resolved_spec = resolve_spec_path(repo_root, None, &cfg);
    let spec_exists = resolved_spec.as_ref().map(|p| p.is_file()).unwrap_or(false);
    let spec_path = resolved_spec.as_ref().map(|p| {
        p.strip_prefix(repo_root)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/")
    });

    let loaded_spec = resolved_spec
        .as_ref()
        .filter(|p| p.is_file())
        .and_then(|p| InvariantSpec::from_file(p).ok());

    let tcb_dir_exists = check_tcb_exists(repo_root, loaded_spec.as_ref());
    let mutants_exist = check_mutants_exist(repo_root, loaded_spec.as_ref());
    let traces_exist = check_traces_exist(repo_root, &cfg, loaded_spec.as_ref());

    if !detected_frameworks.is_empty() || !detected.discovered_graphs.is_empty() {
        if !spec_exists {
            findings.push(DoctorFinding {
                severity: "warning".into(),
                check: "agent_spec".into(),
                message: format!(
                    "Detected agent framework(s) [{}] but no invariant spec exists.",
                    if detected_frameworks.is_empty() {
                        detected.framework.clone()
                    } else {
                        detected_frameworks.join(", ")
                    }
                ),
                remediation:
                    "Run `/codehealth setup` to author `.codehealth/invariants.yaml` for TCB & control-flow proofs."
                        .into(),
            });
        }
        if !tcb_dir_exists {
            findings.push(DoctorFinding {
                severity: "info".into(),
                check: "agent_tcb".into(),
                message: "No protected TCB boundary directory (`policy/` or `trusted/`) detected."
                    .into(),
                remediation:
                    "Isolate deterministic policy guards under `policy/` and configure `boundaries:` via `/codehealth setup`."
                        .into(),
            });
        }
        if !mutants_exist {
            findings.push(DoctorFinding {
                severity: "info".into(),
                check: "agent_mutants".into(),
                message: "No fail-closed negative mutant suite found.".into(),
                remediation:
                    "Add negative mutants under `policy/mutants/` via `/codehealth setup`.".into(),
            });
        }
        if !traces_exist && !detected.has_libpetri {
            findings.push(DoctorFinding {
                severity: "info".into(),
                check: "agent_traces".into(),
                message:
                    "No runtime conformance traces found (non-Petri runtimes carry `unexecuted_model` taint until traces are recorded)."
                        .into(),
                remediation:
                    "Capture `.codehealth/traces/*.jsonl` or adopt `adk-libpetri` via `/codehealth setup`."
                        .into(),
            });
        }
    }

    let healthy = !findings.iter().any(|f| f.severity == "error") && solver_ready;

    DoctorReport {
        is_git_repo: git_ok,
        config_exists,
        config_valid,
        git_exclude_configured,
        sink_kind,
        sink_ready,
        sink_detail,
        agent_verification: AgentVerificationDoctor {
            solver_ready,
            solver_version,
            detected_frameworks,
            primary_framework: detected.framework,
            has_libpetri: detected.has_libpetri,
            spec_exists,
            spec_path,
            tcb_dir_exists,
            mutants_exist,
            traces_exist,
            discovered_graphs: detected.discovered_graphs,
            discovered_tools: detected.discovered_tools,
        },
        findings,
        healthy,
    }
}

/// Detects all agent frameworks present in `repo_root` across ADK (Py/Go/TS/Java),
/// LangGraph (Py/TS), and LangChain (Py/TS).
fn detect_all_agent_frameworks(repo_root: &Path) -> Vec<String> {
    let mut found = BTreeSet::new();
    let mut manifests = String::new();
    for m in [
        "pyproject.toml",
        "requirements.txt",
        "requirements.in",
        "package.json",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
    ] {
        if let Ok(t) = std::fs::read_to_string(repo_root.join(m)) {
            manifests.push_str(&t);
            manifests.push('\n');
        }
    }

    if manifests.contains("google-adk") || manifests.contains("adk-libpetri") {
        found.insert("adk_python".to_string());
    }
    if manifests.contains("google.golang.org/adk") {
        found.insert("adk_go".to_string());
    }
    if manifests.contains("@google/adk") {
        found.insert("adk_ts".to_string());
    }
    if manifests.contains("com.google.adk") {
        found.insert("adk_java".to_string());
    }
    if manifests.contains("@langchain/langgraph") {
        found.insert("langgraph_ts".to_string());
    }
    if manifests.contains("langgraph") && !manifests.contains("@langchain/langgraph") {
        found.insert("langgraph_py".to_string());
    }
    if manifests.contains("@langchain/") {
        found.insert("langchain_ts".to_string());
    }
    if manifests.contains("langchain") && !manifests.contains("@langchain/") {
        found.insert("langchain_py".to_string());
    }

    // Also inspect source files for imports/symbols across all 8 framework variants
    for entry in WalkDir::new(repo_root)
        .max_depth(6)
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
        let ext = entry
            .path()
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(ext.as_str(), "py" | "ts" | "tsx" | "js" | "go" | "java") {
            continue;
        }
        let Ok(t) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        match ext.as_str() {
            "py" => {
                if t.contains("google.adk") || t.contains("adk_libpetri") {
                    found.insert("adk_python".to_string());
                }
                if t.contains("langgraph") || t.contains("StateGraph") {
                    found.insert("langgraph_py".to_string());
                }
                if t.contains("import langchain") || t.contains("from langchain") {
                    found.insert("langchain_py".to_string());
                }
            }
            "ts" | "tsx" | "js" => {
                if t.contains("@google/adk") {
                    found.insert("adk_ts".to_string());
                }
                if t.contains("@langchain/langgraph") || t.contains("StateGraph") {
                    found.insert("langgraph_ts".to_string());
                }
                if t.contains("@langchain/") {
                    found.insert("langchain_ts".to_string());
                }
            }
            "go" => {
                if t.contains("google.golang.org/adk") {
                    found.insert("adk_go".to_string());
                }
            }
            "java" => {
                if t.contains("com.google.adk") {
                    found.insert("adk_java".to_string());
                }
            }
            _ => {}
        }
    }

    found.into_iter().collect()
}

fn check_tcb_exists(repo_root: &Path, spec: Option<&InvariantSpec>) -> bool {
    if repo_root.join("policy").is_dir() || repo_root.join("trusted").is_dir() {
        return true;
    }
    if let Some(s) = spec {
        let globs: Vec<String> = s
            .boundaries
            .iter()
            .flat_map(|b| b.protected_paths.iter().cloned())
            .collect();
        if !globs.is_empty() && any_file_matches_globs(repo_root, &globs) {
            return true;
        }
    }
    false
}

fn check_mutants_exist(repo_root: &Path, spec: Option<&InvariantSpec>) -> bool {
    if let Some(s) = spec {
        if !s.mutants.paths.is_empty() && any_file_matches_globs(repo_root, &s.mutants.paths) {
            return true;
        }
    }
    any_file_matches_globs(
        repo_root,
        &["policy/mutants/**".into(), ".codehealth/mutants/**".into()],
    )
}

fn check_traces_exist(
    repo_root: &Path,
    cfg: &CodeHealthConfig,
    spec: Option<&InvariantSpec>,
) -> bool {
    let mut globs = cfg.agent_stack.trace_globs.clone();
    if let Some(s) = spec {
        globs.extend(s.trace_conformance.trace_globs.iter().cloned());
    }
    if globs.is_empty() {
        globs.push(".codehealth/traces/*.jsonl".into());
    }
    any_file_matches_globs(repo_root, &globs)
}

fn any_file_matches_globs(repo_root: &Path, patterns: &[String]) -> bool {
    let mut builder = GlobSetBuilder::new();
    for p in patterns {
        if let Ok(g) = Glob::new(p) {
            builder.add(g);
        }
    }
    let set = builder.build().unwrap_or_else(|_| GlobSet::empty());
    for entry in WalkDir::new(repo_root)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !matches!(name.as_ref(), ".git" | "node_modules" | "target" | ".venv")
        })
        .flatten()
    {
        if entry.file_type().is_file() {
            if let Ok(rel) = entry.path().strip_prefix(repo_root) {
                let s = rel.to_string_lossy().replace('\\', "/");
                if set.is_match(&s) {
                    return true;
                }
            }
        }
    }
    false
}

/// Renders a human-readable diagnostic report for CLI output.
pub fn render_doctor_report(r: &DoctorReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "CodeHealth Doctor: {}",
        if r.healthy { "HEALTHY" } else { "ISSUES FOUND" }
    );
    let _ = writeln!(out, "  git_repo: {}", r.is_git_repo);
    let _ = writeln!(
        out,
        "  config: exists={}, valid={}",
        r.config_exists, r.config_valid
    );
    let _ = writeln!(out, "  git_info_exclude: {}", r.git_exclude_configured);
    if let Some(kind) = &r.sink_kind {
        let _ = writeln!(
            out,
            "  sink: kind={}, ready={:?}, detail={}",
            kind,
            r.sink_ready,
            r.sink_detail.as_deref().unwrap_or("")
        );
    } else {
        let _ = writeln!(out, "  sink: none (100% offline local mode)");
    }

    let av = &r.agent_verification;
    let _ = writeln!(out, "  agent_verification:");
    let _ = writeln!(
        out,
        "    solver_ready: {} ({})",
        av.solver_ready,
        av.solver_version.as_deref().unwrap_or("unavailable")
    );
    let _ = writeln!(
        out,
        "    frameworks: primary={}, detected={:?}, has_libpetri={}",
        av.primary_framework, av.detected_frameworks, av.has_libpetri
    );
    let _ = writeln!(
        out,
        "    artifacts: spec_exists={} ({:?}), tcb_dir_exists={}, mutants_exist={}, traces_exist={}",
        av.spec_exists, av.spec_path, av.tcb_dir_exists, av.mutants_exist, av.traces_exist
    );
    if !av.discovered_graphs.is_empty() {
        let _ = writeln!(out, "    discovered_graphs: {:?}", av.discovered_graphs);
    }
    if !av.discovered_tools.is_empty() {
        let _ = writeln!(out, "    discovered_tools: {:?}", av.discovered_tools);
    }

    if !r.findings.is_empty() {
        let _ = writeln!(out, "\nFindings ({}):", r.findings.len());
        for f in &r.findings {
            let _ = writeln!(
                out,
                "  [{}] {}: {} -> {}",
                f.severity.to_uppercase(),
                f.check,
                f.message,
                f.remediation
            );
        }
    }
    out
}
