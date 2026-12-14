pub mod adk_ast;
pub mod adk_yaml;
pub mod custom_fn;
pub mod langgraph;

use crate::petri_ir::{PetriNetIr, RouterNode, StateWrite, Transition};
use crate::spec::{AxiomKind, AxiomSpec, InvariantSpec};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub(crate) const DEFAULT_SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "__pycache__",
    "dist",
    ".codehealth",
];

pub(crate) const FALLBACK_ROUTE_NAMES: &[&str] = &["_unknown", "fallback", "default"];

const DETECT_SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "__pycache__",
    "dist",
];

const DETECT_EXTENSIONS: &[&str] = &["py", "ts", "tsx", "js", "go", "java", "yaml", "yml"];

const MANIFEST_CANDIDATES: &[&str] = &[
    "pyproject.toml",
    "requirements.txt",
    "package.json",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
];

const GRAPH_MARKERS: &[&str] = &[
    "StateGraph",
    "SequentialAgent",
    "ParallelAgent",
    "LoopAgent",
    "LlmAgent",
    "PetriWorkflow",
];

const TOOL_PATTERNS: &[&str] = &[
    "issue_refund",
    "delete_resource",
    "send_email",
    "execute_payment",
    "commit",
];

const LIBPETRI_MARKERS: &[&str] = &["adk-libpetri", "adk_libpetri", "PetriWorkflow"];

#[derive(Debug, Clone)]
pub struct DetectedFramework {
    pub framework: String,
    pub version: String,
    pub has_libpetri: bool,
    pub discovered_graphs: Vec<String>,
    pub discovered_tools: Vec<String>,
}

#[derive(Default)]
struct RepoScan {
    source_samples: String,
    has_py: bool,
    has_ts: bool,
    has_go: bool,
    has_java: bool,
    discovered_graphs: Vec<String>,
    discovered_tools: Vec<String>,
}

struct FrameworkRule {
    framework: &'static str,
    direct_markers: &'static [&'static str],
    lang_flag: fn(&RepoScan) -> bool,
    lang_marker: Option<&'static str>,
}

fn has_go(scan: &RepoScan) -> bool {
    scan.has_go
}

fn has_ts(scan: &RepoScan) -> bool {
    scan.has_ts
}

fn has_java(scan: &RepoScan) -> bool {
    scan.has_java
}

fn no_lang(_scan: &RepoScan) -> bool {
    false
}

const FRAMEWORK_RULES: &[FrameworkRule] = &[
    FrameworkRule {
        framework: "adk_go",
        direct_markers: &["google.golang.org/adk"],
        lang_flag: has_go,
        lang_marker: Some("SequentialAgent"),
    },
    FrameworkRule {
        framework: "adk_ts",
        direct_markers: &["@google/adk"],
        lang_flag: has_ts,
        lang_marker: Some("LlmAgent"),
    },
    FrameworkRule {
        framework: "adk_java",
        direct_markers: &["com.google.adk"],
        lang_flag: has_java,
        lang_marker: Some("SequentialAgent"),
    },
    FrameworkRule {
        framework: "adk_python",
        direct_markers: &[
            "google-adk",
            "google.adk",
            "adk-libpetri",
            "adk_libpetri",
            "PetriWorkflow",
        ],
        lang_flag: no_lang,
        lang_marker: None,
    },
    FrameworkRule {
        framework: "langchain_ts",
        direct_markers: &["@langchain/"],
        lang_flag: has_ts,
        lang_marker: Some("langchain"),
    },
    FrameworkRule {
        framework: "langchain_py",
        direct_markers: &["langchain"],
        lang_flag: no_lang,
        lang_marker: None,
    },
];

pub(crate) fn contains_any(text: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| text.contains(needle))
}

pub(crate) fn file_extension_lower(path: &Path) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

pub(crate) fn collect_repo_files(
    repo_root: &Path,
    skip_dirs: &[&str],
    extensions: &[&str],
    skip_tests: bool,
) -> Vec<(String, PathBuf)> {
    let mut files: Vec<(String, PathBuf)> = WalkDir::new(repo_root)
        .into_iter()
        .filter_entry(|e| !skip_dirs.contains(&e.file_name().to_string_lossy().as_ref()))
        .flatten()
        .filter_map(|entry| keep_repo_file(repo_root, &entry, extensions, skip_tests))
        .collect();
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

fn keep_repo_file(
    repo_root: &Path,
    entry: &walkdir::DirEntry,
    extensions: &[&str],
    skip_tests: bool,
) -> Option<(String, PathBuf)> {
    if !entry.file_type().is_file() {
        return None;
    }
    let rel = entry.path().strip_prefix(repo_root).ok()?;
    let rel_posix = rel.to_string_lossy().replace('\\', "/");
    if is_excluded_rel_path(&rel_posix, skip_tests) {
        return None;
    }
    let ext = file_extension_lower(entry.path());
    if !extensions.contains(&ext.as_str()) {
        return None;
    }
    Some((rel_posix, entry.path().to_path_buf()))
}

fn is_excluded_rel_path(rel_posix: &str, skip_tests: bool) -> bool {
    if rel_posix.contains("mutants/") {
        return true;
    }
    skip_tests && rel_posix.starts_with("tests/")
}

pub(crate) fn simple_transition(
    id: impl Into<String>,
    label: impl Into<String>,
    inputs: Vec<(String, u32)>,
    outputs: Vec<(String, u32)>,
) -> Transition {
    Transition {
        id: id.into(),
        label: label.into(),
        inputs,
        outputs,
        inhibitors: vec![],
        tool: None,
        loop_target: None,
        state_writes: vec![],
        is_unknown_route: false,
        is_assumed_guard: false,
        assumed_note: None,
    }
}

pub(crate) fn add_state_write(
    transition: &mut Transition,
    key: &str,
    commutative_reducer: bool,
) {
    if !transition.state_writes.iter().any(|sw| sw.key == key) {
        transition.state_writes.push(StateWrite {
            key: key.to_string(),
            commutative_reducer,
        });
    }
}

/// Auto-detects the agent framework and version from repo manifests and source files.
pub fn detect_framework(repo_root: &Path, override_framework: &str) -> DetectedFramework {
    let manifests = read_repo_manifests(repo_root);
    let scan = scan_repo_sources(repo_root);
    let combined = format!("{manifests}\n{}", scan.source_samples);
    let has_libpetri = contains_any(&combined, LIBPETRI_MARKERS);
    let framework = classify_framework(override_framework, &combined, &scan);

    DetectedFramework {
        framework,
        version: "detected".to_string(),
        has_libpetri,
        discovered_graphs: scan.discovered_graphs,
        discovered_tools: scan.discovered_tools,
    }
}

fn read_repo_manifests(repo_root: &Path) -> String {
    let mut manifests = String::new();
    for candidate in MANIFEST_CANDIDATES {
        if let Ok(text) = std::fs::read_to_string(repo_root.join(candidate)) {
            manifests.push_str(&text);
            manifests.push('\n');
        }
    }
    manifests
}

fn scan_repo_sources(repo_root: &Path) -> RepoScan {
    let mut scan = RepoScan::default();
    let files = collect_repo_files(repo_root, DETECT_SKIP_DIRS, DETECT_EXTENSIONS, false);
    for (rel_str, path) in files {
        scan_single_file(&rel_str, &path, &mut scan);
    }
    scan
}

fn scan_single_file(rel_str: &str, path: &Path, scan: &mut RepoScan) {
    let ext = file_extension_lower(path);
    if ext == "yaml" || ext == "yml" {
        record_yaml_graph(rel_str, path, scan);
        return;
    }
    record_language_flag(&ext, scan);
    if let Ok(text) = std::fs::read_to_string(path) {
        record_source_findings(rel_str, &text, scan);
    }
}

fn record_yaml_graph(rel_str: &str, path: &Path, scan: &mut RepoScan) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    if text.contains("places:") && text.contains("transitions:") {
        scan.discovered_graphs.push(rel_str.to_string());
    }
}

fn record_language_flag(ext: &str, scan: &mut RepoScan) {
    scan.has_py |= ext == "py";
    scan.has_ts |= matches!(ext, "ts" | "tsx" | "js");
    scan.has_go |= ext == "go";
    scan.has_java |= ext == "java";
}

fn record_source_findings(rel_str: &str, text: &str, scan: &mut RepoScan) {
    if contains_any(text, GRAPH_MARKERS) {
        scan.discovered_graphs.push(rel_str.to_string());
    }
    for &tool_pat in TOOL_PATTERNS {
        if text.contains(tool_pat) && !scan.discovered_tools.iter().any(|t| t == tool_pat) {
            scan.discovered_tools.push(tool_pat.to_string());
        }
    }
    if scan.source_samples.len() < 128_000 {
        scan.source_samples.push_str(text);
        scan.source_samples.push('\n');
    }
}

fn classify_framework(override_framework: &str, combined: &str, scan: &RepoScan) -> String {
    if override_framework != "auto" && !override_framework.is_empty() {
        return override_framework.to_string();
    }
    if let Some(fw) = classify_from_markers(combined, scan) {
        return fw.to_string();
    }
    fallback_framework_by_language(scan).to_string()
}

fn classify_from_markers(combined: &str, scan: &RepoScan) -> Option<&'static str> {
    if contains_any(combined, &["langgraph", "StateGraph"]) {
        return Some(select_langgraph_variant(scan));
    }
    FRAMEWORK_RULES
        .iter()
        .find(|rule| rule_matches(rule, combined, scan))
        .map(|rule| rule.framework)
}

fn select_langgraph_variant(scan: &RepoScan) -> &'static str {
    if scan.has_ts && !scan.has_py {
        "langgraph_ts"
    } else {
        "langgraph_py"
    }
}

fn rule_matches(rule: &FrameworkRule, combined: &str, scan: &RepoScan) -> bool {
    if contains_any(combined, rule.direct_markers) {
        return true;
    }
    let Some(marker) = rule.lang_marker else {
        return false;
    };
    (rule.lang_flag)(scan) && combined.contains(marker)
}

fn fallback_framework_by_language(scan: &RepoScan) -> &'static str {
    let candidates = [
        (scan.has_py, "adk_python"),
        (scan.has_ts, "langgraph_ts"),
        (scan.has_go, "adk_go"),
        (scan.has_java, "adk_java"),
    ];
    candidates
        .into_iter()
        .find_map(|(present, fw)| present.then_some(fw))
        .unwrap_or("unknown")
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
        "langgraph_py" | "langgraph_ts" => {
            langgraph::extract_langgraph_repo(repo_root, framework, spec)
        }
        "adk_python" => adk_yaml::extract_adk_yaml_repo(repo_root)
            .or_else(|| adk_ast::extract_adk_ast_repo(repo_root, framework, spec)),
        "adk_go" | "adk_ts" | "adk_java" => {
            adk_ast::extract_adk_ast_repo(repo_root, framework, spec)
        }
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
    let ext = file_extension_lower(path);
    let mut ir = extract_single_file_raw(&ext, rel_posix, content, spec)?;
    custom_fn::refine_ir_with_source(rel_posix, content, spec, &mut ir);
    // Note: intentionally do NOT apply repo axioms that would mask a mutant unless targeted at the mutant
    ir.dedup_metadata();
    Some(ir)
}

fn extract_single_file_raw(
    ext: &str,
    rel_posix: &str,
    content: &str,
    spec: &InvariantSpec,
) -> Option<PetriNetIr> {
    if matches!(ext, "yaml" | "yml" | "json") {
        return adk_yaml::parse_blueprint_str(rel_posix, content);
    }
    if matches!(ext, "py" | "ts" | "tsx" | "js") {
        return extract_script_file_ir(ext, rel_posix, content, spec);
    }
    if ext == "go" {
        return adk_ast::extract_adk_source(rel_posix, content, "adk_go", spec);
    }
    if ext == "java" {
        return adk_ast::extract_adk_source(rel_posix, content, "adk_java", spec);
    }
    None
}

fn extract_script_file_ir(
    ext: &str,
    rel_posix: &str,
    content: &str,
    spec: &InvariantSpec,
) -> Option<PetriNetIr> {
    if content.contains("StateGraph") {
        let fw = if ext == "py" {
            "langgraph_py"
        } else {
            "langgraph_ts"
        };
        return langgraph::extract_langgraph_source(rel_posix, content, fw, spec);
    }
    let fw = if ext == "py" { "adk_python" } else { "adk_ts" };
    adk_ast::extract_adk_source(rel_posix, content, fw, spec)
}

pub fn apply_spec_axioms(spec: &InvariantSpec, ir: &mut PetriNetIr) {
    for axiom in &spec.axioms {
        apply_single_axiom(axiom, ir);
    }
}

fn apply_single_axiom(axiom: &AxiomSpec, ir: &mut PetriNetIr) {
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

    if axiom.kind == AxiomKind::AtMostOnceGuard {
        apply_at_most_once_axiom(axiom, symbol, note, ir);
    } else {
        apply_opaque_node_axiom(axiom, symbol, note, ir);
    }
}

fn apply_at_most_once_axiom(axiom: &AxiomSpec, symbol: &str, note: String, ir: &mut PetriNetIr) {
    ir.inject_assumed_permit(symbol, note);
    if axiom.verified_by_test.is_none() {
        ir.push_taint("untested_assumed_guard");
    }
}

fn apply_opaque_node_axiom(axiom: &AxiomSpec, symbol: &str, note: String, ir: &mut PetriNetIr) {
    ir.push_assumed(note);
    // Remove opaque_custom_node unverified note for this symbol if present
    ir.unverified_notes.retain(|u| !u.contains(symbol));
    apply_axiom_writes(symbol, &axiom.writes, ir);
    apply_axiom_routes(symbol, &axiom.routes, ir);
}

fn apply_axiom_writes(symbol: &str, writes: &[String], ir: &mut PetriNetIr) {
    for t in &mut ir.transitions {
        if t.id != symbol && t.label != symbol {
            continue;
        }
        for w in writes {
            add_state_write(t, w, false);
        }
    }
}

fn apply_axiom_routes(symbol: &str, routes: &[String], ir: &mut PetriNetIr) {
    if routes.is_empty() {
        return;
    }
    let has_unknown = routes
        .iter()
        .any(|r| FALLBACK_ROUTE_NAMES.contains(&r.as_str()));
    if let Some(router) = ir.routers.iter_mut().find(|r| r.name == symbol) {
        router.routes = routes.to_vec();
        router.has_unknown_fallback = has_unknown;
        return;
    }
    ir.routers.push(RouterNode {
        name: symbol.to_string(),
        routes: routes.to_vec(),
        has_unknown_fallback: has_unknown,
    });
}
