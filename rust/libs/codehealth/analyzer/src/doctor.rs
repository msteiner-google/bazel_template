use crate::agent_verify::resolve_spec_path;
use crate::config::{self, CodeHealthConfig};
use crate::discovery::is_git_info_exclude_configured;
use crate::git_mining::is_git_repo;
use globset::{Glob, GlobSet, GlobSetBuilder};
use platform_sinks::{RecordSink, SinkHealth, build_sink};
use platform_verify::extractors::detect_framework;
use platform_verify::spec::InvariantSpec;
use platform_verify::z3_ffi::check_solver_ready;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::Write;
use std::path::Path;
use walkdir::{DirEntry, WalkDir};

const MANIFEST_FILES: &[&str] = &[
    "pyproject.toml",
    "requirements.txt",
    "requirements.in",
    "package.json",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
];

const FRAMEWORK_SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "__pycache__",
    "dist",
    ".codehealth",
];

const GLOB_SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", ".venv"];

const SOURCE_EXTENSIONS: &[&str] = &["py", "ts", "tsx", "js", "go", "java"];

struct ManifestRule {
    framework: &'static str,
    any_of: &'static [&'static str],
    exclude: Option<&'static str>,
}

const MANIFEST_RULES: &[ManifestRule] = &[
    ManifestRule {
        framework: "adk_python",
        any_of: &["google-adk", "adk-libpetri"],
        exclude: None,
    },
    ManifestRule {
        framework: "adk_go",
        any_of: &["google.golang.org/adk"],
        exclude: None,
    },
    ManifestRule {
        framework: "adk_ts",
        any_of: &["@google/adk"],
        exclude: None,
    },
    ManifestRule {
        framework: "adk_java",
        any_of: &["com.google.adk"],
        exclude: None,
    },
    ManifestRule {
        framework: "langgraph_ts",
        any_of: &["@langchain/langgraph"],
        exclude: None,
    },
    ManifestRule {
        framework: "langgraph_py",
        any_of: &["langgraph"],
        exclude: Some("@langchain/langgraph"),
    },
    ManifestRule {
        framework: "langchain_ts",
        any_of: &["@langchain/"],
        exclude: None,
    },
    ManifestRule {
        framework: "langchain_py",
        any_of: &["langchain"],
        exclude: Some("@langchain/"),
    },
];

struct SourceRule {
    extensions: &'static [&'static str],
    framework: &'static str,
    any_of: &'static [&'static str],
}

const SOURCE_RULES: &[SourceRule] = &[
    SourceRule {
        extensions: &["py"],
        framework: "adk_python",
        any_of: &["google.adk", "adk_libpetri"],
    },
    SourceRule {
        extensions: &["py"],
        framework: "langgraph_py",
        any_of: &["langgraph", "StateGraph"],
    },
    SourceRule {
        extensions: &["py"],
        framework: "langchain_py",
        any_of: &["import langchain", "from langchain"],
    },
    SourceRule {
        extensions: &["ts", "tsx", "js"],
        framework: "adk_ts",
        any_of: &["@google/adk"],
    },
    SourceRule {
        extensions: &["ts", "tsx", "js"],
        framework: "langgraph_ts",
        any_of: &["@langchain/langgraph", "StateGraph"],
    },
    SourceRule {
        extensions: &["ts", "tsx", "js"],
        framework: "langchain_ts",
        any_of: &["@langchain/"],
    },
    SourceRule {
        extensions: &["go"],
        framework: "adk_go",
        any_of: &["google.golang.org/adk"],
    },
    SourceRule {
        extensions: &["java"],
        framework: "adk_java",
        any_of: &["com.google.adk"],
    },
];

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

struct SinkCheckResult {
    kind: Option<String>,
    ready: Option<bool>,
    detail: Option<String>,
}

fn push_finding(
    findings: &mut Vec<DoctorFinding>,
    severity: &str,
    check: &str,
    message: impl Into<String>,
    remediation: &str,
) {
    findings.push(DoctorFinding {
        severity: severity.into(),
        check: check.into(),
        message: message.into(),
        remediation: remediation.into(),
    });
}

/// Runs diagnostics across git, `.codehealth/config.yaml`, outbound sink readiness,
/// embedded Z3 solver, and agent framework/spec/TCB/mutant/trace readiness.
pub async fn run_doctor(repo_root: &Path) -> DoctorReport {
    let mut findings = Vec::new();
    let git_ok = check_git_repo(repo_root, &mut findings);
    let (config_exists, config_valid, cfg) = check_config(repo_root, &mut findings);
    let git_exclude_configured = check_git_exclude(repo_root, git_ok, &mut findings);
    let sink = check_sink_readiness(&cfg, &mut findings).await;
    let agent_verification = check_agent_verification(repo_root, &cfg, &mut findings);
    let healthy =
        !findings.iter().any(|f| f.severity == "error") && agent_verification.solver_ready;

    DoctorReport {
        is_git_repo: git_ok,
        config_exists,
        config_valid,
        git_exclude_configured,
        sink_kind: sink.kind,
        sink_ready: sink.ready,
        sink_detail: sink.detail,
        agent_verification,
        findings,
        healthy,
    }
}

fn check_git_repo(repo_root: &Path, findings: &mut Vec<DoctorFinding>) -> bool {
    let git_ok = is_git_repo(repo_root);
    if !git_ok {
        push_finding(
            findings,
            "warning",
            "git_repo",
            "Directory is not inside a git worktree; git history metrics will be zeroed.",
            "Initialize git (`git init`) or run from the repository root.",
        );
    }
    git_ok
}

fn check_config(
    repo_root: &Path,
    findings: &mut Vec<DoctorFinding>,
) -> (bool, bool, CodeHealthConfig) {
    let config_exists = config::config_path(repo_root).is_file();
    if !config_exists {
        push_finding(
            findings,
            "warning",
            "config_yaml",
            ".codehealth/config.yaml not found.",
            "Run `/codehealth setup` to initialize project config and git excludes.",
        );
        return (false, false, CodeHealthConfig::default_for_repo(repo_root));
    }
    match config::load_or_default(repo_root) {
        Ok(c) => (true, true, c),
        Err(e) => {
            push_finding(
                findings,
                "error",
                "config_yaml",
                format!("Invalid .codehealth/config.yaml: {e}"),
                "Run `/codehealth setup` to regenerate .codehealth/config.yaml.",
            );
            (true, false, CodeHealthConfig::default_for_repo(repo_root))
        }
    }
}

fn check_git_exclude(repo_root: &Path, git_ok: bool, findings: &mut Vec<DoctorFinding>) -> bool {
    let configured = is_git_info_exclude_configured(repo_root);
    if git_ok && !configured {
        push_finding(
            findings,
            "warning",
            "git_exclude",
            ".codehealth/ is not yet listed in .git/info/exclude.",
            "Run `/codehealth setup` so local artifacts never pollute `git status`.",
        );
    }
    configured
}

async fn check_sink_readiness(
    cfg: &CodeHealthConfig,
    findings: &mut Vec<DoctorFinding>,
) -> SinkCheckResult {
    let Some(sink_cfg) = &cfg.sink else {
        return SinkCheckResult {
            kind: None,
            ready: None,
            detail: None,
        };
    };
    let sink = match build_sink(sink_cfg) {
        Ok(s) => s,
        Err(err) => {
            push_finding(
                findings,
                "error",
                "sink_config",
                format!("Sink configuration error: {err}"),
                "Fix `sink:` in .codehealth/config.yaml via `/codehealth setup`.",
            );
            return SinkCheckResult {
                kind: None,
                ready: Some(false),
                detail: Some(err.to_string()),
            };
        }
    };
    probe_sink(sink.as_ref(), findings).await
}

async fn probe_sink(sink: &dyn RecordSink, findings: &mut Vec<DoctorFinding>) -> SinkCheckResult {
    let kind = Some(sink.kind().to_string());
    match sink.check_ready().await {
        Ok(health) => record_sink_health(kind, health, findings),
        Err(err) => {
            push_finding(
                findings,
                "warning",
                "sink_ready",
                format!("Sink readiness probe failed: {err}"),
                "Check network/auth configuration or run `/codehealth setup`.",
            );
            SinkCheckResult {
                kind,
                ready: Some(false),
                detail: Some(err.to_string()),
            }
        }
    }
}

fn record_sink_health(
    kind: Option<String>,
    health: SinkHealth,
    findings: &mut Vec<DoctorFinding>,
) -> SinkCheckResult {
    if !health.ready {
        push_finding(
            findings,
            "warning",
            "sink_ready",
            format!("Configured {} sink is not ready: {}", health.kind, health.detail),
            "Verify sink credentials/env vars or run `/codehealth setup`.",
        );
    }
    SinkCheckResult {
        kind,
        ready: Some(health.ready),
        detail: Some(health.detail),
    }
}

fn check_solver(findings: &mut Vec<DoctorFinding>) -> (bool, Option<String>) {
    match check_solver_ready() {
        Ok(ver) => (true, Some(ver)),
        Err(err) => {
            push_finding(
                findings,
                "error",
                "z3_solver",
                format!("Embedded Z3 solver self-check failed: {err}"),
                "Rebuild binary with statically linked `@z3//:z3_static`.",
            );
            (false, None)
        }
    }
}

fn format_relative_path(repo_root: &Path, path: &Path) -> String {
    path.strip_prefix(repo_root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn check_agent_verification(
    repo_root: &Path,
    cfg: &CodeHealthConfig,
    findings: &mut Vec<DoctorFinding>,
) -> AgentVerificationDoctor {
    let (solver_ready, solver_version) = check_solver(findings);
    let detected = detect_framework(repo_root, "auto");
    let detected_frameworks = detect_all_agent_frameworks(repo_root);
    let resolved_spec = resolve_spec_path(repo_root, None, cfg);
    let spec_exists = resolved_spec.as_ref().is_some_and(|p| p.is_file());
    let spec_path = resolved_spec
        .as_ref()
        .map(|p| format_relative_path(repo_root, p));
    let loaded_spec = resolved_spec
        .as_ref()
        .filter(|p| p.is_file())
        .and_then(|p| InvariantSpec::from_file(p).ok());

    let av = AgentVerificationDoctor {
        solver_ready,
        solver_version,
        detected_frameworks,
        primary_framework: detected.framework,
        has_libpetri: detected.has_libpetri,
        spec_exists,
        spec_path,
        tcb_dir_exists: check_tcb_exists(repo_root, loaded_spec.as_ref()),
        mutants_exist: check_mutants_exist(repo_root, loaded_spec.as_ref()),
        traces_exist: check_traces_exist(repo_root, cfg, loaded_spec.as_ref()),
        discovered_graphs: detected.discovered_graphs,
        discovered_tools: detected.discovered_tools,
    };
    collect_agent_findings(&av, findings);
    av
}

fn format_detected_frameworks(av: &AgentVerificationDoctor) -> String {
    if av.detected_frameworks.is_empty() {
        av.primary_framework.clone()
    } else {
        av.detected_frameworks.join(", ")
    }
}

fn collect_agent_findings(av: &AgentVerificationDoctor, findings: &mut Vec<DoctorFinding>) {
    if av.detected_frameworks.is_empty() && av.discovered_graphs.is_empty() {
        return;
    }
    if !av.spec_exists {
        push_finding(
            findings,
            "warning",
            "agent_spec",
            format!(
                "Detected agent framework(s) [{}] but no invariant spec exists.",
                format_detected_frameworks(av)
            ),
            "Run `/codehealth setup` to author `.codehealth/invariants.yaml` for TCB & control-flow proofs.",
        );
    }
    collect_agent_artifact_findings(av, findings);
}

fn collect_agent_artifact_findings(av: &AgentVerificationDoctor, findings: &mut Vec<DoctorFinding>) {
    let checks: &[(bool, &str, &str, &str)] = &[
        (
            !av.tcb_dir_exists,
            "agent_tcb",
            "No protected TCB boundary directory (`policy/` or `trusted/`) detected.",
            "Isolate deterministic policy guards under `policy/` and configure `boundaries:` via `/codehealth setup`.",
        ),
        (
            !av.mutants_exist,
            "agent_mutants",
            "No fail-closed negative mutant suite found.",
            "Add negative mutants under `policy/mutants/` via `/codehealth setup`.",
        ),
        (
            !av.traces_exist && !av.has_libpetri,
            "agent_traces",
            "No runtime conformance traces found (non-Petri runtimes carry `unexecuted_model` taint until traces are recorded).",
            "Capture `.codehealth/traces/*.jsonl` or adopt `adk-libpetri` via `/codehealth setup`.",
        ),
    ];
    for &(missing, check, msg, rem) in checks {
        if missing {
            push_finding(findings, "info", check, msg, rem);
        }
    }
}

/// Detects all agent frameworks present in `repo_root` across ADK (Py/Go/TS/Java),
/// LangGraph (Py/TS), and LangChain (Py/TS).
fn detect_all_agent_frameworks(repo_root: &Path) -> Vec<String> {
    let mut found = BTreeSet::new();
    let manifests = read_manifests(repo_root);
    detect_frameworks_from_manifests(&manifests, &mut found);

    for entry in WalkDir::new(repo_root)
        .max_depth(6)
        .into_iter()
        .filter_entry(|e| !is_skipped_dir(e, FRAMEWORK_SKIP_DIRS))
        .flatten()
    {
        detect_frameworks_in_file(&entry, &mut found);
    }

    found.into_iter().collect()
}

fn read_manifests(repo_root: &Path) -> String {
    let mut manifests = String::new();
    for m in MANIFEST_FILES {
        if let Ok(t) = std::fs::read_to_string(repo_root.join(m)) {
            manifests.push_str(&t);
            manifests.push('\n');
        }
    }
    manifests
}

fn detect_frameworks_from_manifests(manifests: &str, found: &mut BTreeSet<String>) {
    for rule in MANIFEST_RULES {
        let matched = rule.any_of.iter().any(|needle| manifests.contains(needle));
        let excluded = rule.exclude.is_some_and(|ex| manifests.contains(ex));
        if matched && !excluded {
            found.insert(rule.framework.to_string());
        }
    }
}

fn detect_frameworks_in_file(entry: &DirEntry, found: &mut BTreeSet<String>) {
    if !entry.file_type().is_file() {
        return;
    }
    let ext = entry
        .path()
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !SOURCE_EXTENSIONS.iter().any(|&s| s == ext.as_str()) {
        return;
    }
    let Ok(content) = std::fs::read_to_string(entry.path()) else {
        return;
    };
    match_source_rules(&ext, &content, found);
}

fn match_source_rules(ext: &str, content: &str, found: &mut BTreeSet<String>) {
    for rule in SOURCE_RULES {
        let ext_ok = rule.extensions.iter().any(|&e| e == ext);
        if ext_ok && rule.any_of.iter().any(|n| content.contains(n)) {
            found.insert(rule.framework.to_string());
        }
    }
}

fn is_skipped_dir(entry: &DirEntry, skipped: &[&str]) -> bool {
    let name = entry.file_name().to_string_lossy();
    skipped.iter().any(|&s| s == name.as_ref())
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

fn build_glob_set(patterns: &[String]) -> GlobSet {
    let mut builder = GlobSetBuilder::new();
    for p in patterns {
        if let Ok(g) = Glob::new(p) {
            builder.add(g);
        }
    }
    builder.build().unwrap_or_else(|_| GlobSet::empty())
}

fn entry_matches_glob(repo_root: &Path, entry: &DirEntry, set: &GlobSet) -> bool {
    if !entry.file_type().is_file() {
        return false;
    }
    let Ok(rel) = entry.path().strip_prefix(repo_root) else {
        return false;
    };
    let s = rel.to_string_lossy().replace('\\', "/");
    set.is_match(&s)
}

fn any_file_matches_globs(repo_root: &Path, patterns: &[String]) -> bool {
    let set = build_glob_set(patterns);
    WalkDir::new(repo_root)
        .into_iter()
        .filter_entry(|e| !is_skipped_dir(e, GLOB_SKIP_DIRS))
        .flatten()
        .any(|entry| entry_matches_glob(repo_root, &entry, &set))
}

/// Renders a human-readable diagnostic report for CLI output.
pub fn render_doctor_report(r: &DoctorReport) -> String {
    let mut out = String::new();
    let status = if r.healthy { "HEALTHY" } else { "ISSUES FOUND" };
    let _ = writeln!(out, "CodeHealth Doctor: {status}");
    let _ = writeln!(out, "  git_repo: {}", r.is_git_repo);
    let _ = writeln!(
        out,
        "  config: exists={}, valid={}",
        r.config_exists, r.config_valid
    );
    let _ = writeln!(out, "  git_info_exclude: {}", r.git_exclude_configured);
    render_sink_section(&mut out, r);
    render_agent_verification_section(&mut out, &r.agent_verification);
    render_findings_section(&mut out, &r.findings);
    out
}

fn render_sink_section(out: &mut String, r: &DoctorReport) {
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
}

fn render_agent_verification_section(out: &mut String, av: &AgentVerificationDoctor) {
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
}

fn render_findings_section(out: &mut String, findings: &[DoctorFinding]) {
    if findings.is_empty() {
        return;
    }
    let _ = writeln!(out, "\nFindings ({}):", findings.len());
    for f in findings {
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
