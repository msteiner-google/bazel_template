use crate::receipt::BoundaryViolation;
use crate::spec::BoundaryRule;
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::OnceLock;
use walkdir::{DirEntry, WalkDir};

const SCAN_IGNORED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "__pycache__",
    ".codehealth",
    "dist",
];

type LangExtractor = fn(&str, &str, &BTreeSet<String>, &mut ModuleEdges);

const EXT_EXTRACTORS: &[(&[&str], LangExtractor)] = &[
    (&["py"], extract_python_edges),
    (&["ts", "tsx", "js", "jsx", "mjs", "cjs"], extract_js_edges),
    (&["go"], extract_go_edges),
    (&["java", "kt", "kts"], extract_java_kt_edges),
    (&["rs"], extract_rust_edges),
    (&["c", "cc", "cpp", "cxx", "h", "hpp"], extract_cpp_edges),
];

struct EdgeRegexes {
    py_import: Regex,
    py_from: Regex,
    py_call: Regex,
    js_import: Regex,
    js_require: Regex,
    js_dyn_import: Regex,
    go_import_single: Regex,
    go_import_line: Regex,
    java_kt_import: Regex,
    rust_use: Regex,
    cpp_include: Regex,
}

fn edge_regexes() -> &'static EdgeRegexes {
    static RE: OnceLock<EdgeRegexes> = OnceLock::new();
    RE.get_or_init(|| EdgeRegexes {
        py_import: Regex::new(r"^\s*import\s+([A-Za-z0-9_.,\s]+)").unwrap(),
        py_from: Regex::new(r"^\s*from\s+(\.+[A-Za-z0-9_.]*|[A-Za-z0-9_.]+)\s+import\s+").unwrap(),
        py_call: Regex::new(r"\b(__import__|os\.system|os\.popen)\s*\(").unwrap(),
        js_import: Regex::new(r#"(?:import|export)\s+(?:[^'"]*\s+from\s+)?['"]([^'"]+)['"]"#)
            .unwrap(),
        js_require: Regex::new(r#"\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)"#).unwrap(),
        js_dyn_import: Regex::new(r#"\bimport\s*\(\s*(?:['"]([^'"]+)['"])?"#).unwrap(),
        go_import_single: Regex::new(r#"^\s*import\s+(?:[A-Za-z0-9_.]+\s+)?"([^"]+)""#).unwrap(),
        go_import_line: Regex::new(r#"^\s*(?:[A-Za-z0-9_.]+\s+)?"([^"]+)""#).unwrap(),
        java_kt_import: Regex::new(r"^\s*import\s+(?:static\s+)?([A-Za-z0-9_.*]+)\s*;?").unwrap(),
        rust_use: Regex::new(r"^\s*use\s+([A-Za-z0-9_:]+)").unwrap(),
        cpp_include: Regex::new(r#"^\s*#include\s+[<"]([^>"]+)[>"]"#).unwrap(),
    })
}

#[derive(Debug, Clone, Default)]
pub struct ModuleImportEdge {
    pub target: String,
    pub line: i32,
}

#[derive(Debug, Clone, Default)]
pub struct ModuleEdges {
    /// Repo-relative POSIX file path (e.g. `policy/guard.py`).
    pub file: String,
    /// Resolved repo-relative internal file targets imported by this file.
    pub internal_imports: Vec<ModuleImportEdge>,
    /// External / package import identifiers (e.g. `google.genai`, `subprocess`, `@google/adk`).
    pub external_imports: Vec<ModuleImportEdge>,
    /// Internal imports that could not be resolved to an existing file in the repo.
    pub unresolved_internal_imports: Vec<ModuleImportEdge>,
    /// Forbidden-candidate call expressions found via AST / syntax scan (e.g. `__import__`, `import()`, `os.system`, `require`).
    pub calls: Vec<ModuleImportEdge>,
}

#[derive(Default)]
struct AuditState {
    violations: Vec<BoundaryViolation>,
    seen: BTreeSet<(String, String, i32)>,
}

impl AuditState {
    fn record(&mut self, source_file: &str, target: String, line: i32) {
        if self.seen.insert((source_file.to_string(), target.clone(), line)) {
            self.violations.push(BoundaryViolation {
                source_file: source_file.to_string(),
                imported_target: target,
                line,
            });
        }
    }
}

/// Audits all `BoundaryRule`s over the supplied unscoped `ModuleEdges` graph.
pub fn audit_boundaries(
    rules: &[BoundaryRule],
    modules: &[ModuleEdges],
) -> Vec<BoundaryViolation> {
    let by_file: BTreeMap<&str, &ModuleEdges> =
        modules.iter().map(|m| (m.file.as_str(), m)).collect();
    let mut state = AuditState::default();

    for rule in rules {
        audit_single_rule(rule, modules, &by_file, &mut state);
    }

    state.violations
}

fn audit_single_rule(
    rule: &BoundaryRule,
    modules: &[ModuleEdges],
    by_file: &BTreeMap<&str, &ModuleEdges>,
    state: &mut AuditState,
) {
    let protected_set = build_globset(&rule.protected_paths);
    let forbid_import_set = build_globset(&rule.forbid_imports_matching);
    let seeds: Vec<&str> = modules
        .iter()
        .filter(|m| matches_any(&protected_set, &m.file))
        .map(|m| m.file.as_str())
        .collect();

    for seed in seeds {
        bfs_audit_seed(seed, rule, &forbid_import_set, by_file, state);
    }
}

fn bfs_audit_seed<'a>(
    seed: &'a str,
    rule: &BoundaryRule,
    forbid_import_set: &GlobSet,
    by_file: &BTreeMap<&'a str, &'a ModuleEdges>,
    state: &mut AuditState,
) {
    let mut visited: BTreeSet<&'a str> = BTreeSet::new();
    let mut queue: VecDeque<&'a str> = VecDeque::new();
    visited.insert(seed);
    queue.push_back(seed);

    while let Some(curr) = queue.pop_front() {
        let Some(edge_info) = by_file.get(curr) else {
            continue;
        };
        audit_module_node(curr, edge_info, rule, forbid_import_set, state);
        enqueue_transitive_imports(edge_info, rule, by_file, &mut visited, &mut queue);
    }
}

fn audit_module_node(
    curr: &str,
    edge_info: &ModuleEdges,
    rule: &BoundaryRule,
    forbid_import_set: &GlobSet,
    state: &mut AuditState,
) {
    check_unresolved_imports(curr, edge_info, rule, state);
    check_forbidden_imports(curr, &edge_info.external_imports, rule, forbid_import_set, state);
    check_forbidden_imports(curr, &edge_info.internal_imports, rule, forbid_import_set, state);
    check_forbidden_calls(curr, &edge_info.calls, rule, state);
}

fn check_unresolved_imports(
    curr: &str,
    edge_info: &ModuleEdges,
    rule: &BoundaryRule,
    state: &mut AuditState,
) {
    if !rule.fail_on_unresolved_internal {
        return;
    }
    for u in &edge_info.unresolved_internal_imports {
        state.record(curr, format!("unresolved_internal:{}", u.target), u.line);
    }
}

fn check_forbidden_imports(
    curr: &str,
    imports: &[ModuleImportEdge],
    rule: &BoundaryRule,
    forbid_import_set: &GlobSet,
    state: &mut AuditState,
) {
    for imp in imports {
        if matches_pattern_list(forbid_import_set, &rule.forbid_imports_matching, &imp.target) {
            state.record(curr, imp.target.clone(), imp.line);
        }
    }
}

fn check_forbidden_calls(
    curr: &str,
    calls: &[ModuleImportEdge],
    rule: &BoundaryRule,
    state: &mut AuditState,
) {
    for call in calls {
        if rule
            .forbid_calls_matching
            .iter()
            .any(|pat| call_matches(pat, &call.target))
        {
            state.record(curr, format!("call:{}", call.target), call.line);
        }
    }
}

fn enqueue_transitive_imports<'a>(
    edge_info: &'a ModuleEdges,
    rule: &BoundaryRule,
    by_file: &BTreeMap<&'a str, &'a ModuleEdges>,
    visited: &mut BTreeSet<&'a str>,
    queue: &mut VecDeque<&'a str>,
) {
    if !rule.check_transitive {
        return;
    }
    for int_imp in &edge_info.internal_imports {
        let target = int_imp.target.as_str();
        if by_file.contains_key(target) && visited.insert(target) {
            queue.push_back(target);
        }
    }
}

/// Scans an arbitrary repo unscoped across all 9 supported languages to build `ModuleEdges`
/// for standalone `platform_verify` runs without needing `codehealth_analyzer`.
pub fn scan_repo_module_edges(repo_root: &Path) -> Vec<ModuleEdges> {
    let mut all_files: BTreeSet<String> = BTreeSet::new();
    let mut raw_contents: Vec<(String, String)> = Vec::new();

    for entry in WalkDir::new(repo_root)
        .into_iter()
        .filter_entry(is_scan_entry_walkable)
        .flatten()
    {
        if let Some((rel_posix, text)) = read_supported_source(&entry, repo_root) {
            all_files.insert(rel_posix.clone());
            raw_contents.push((rel_posix, text));
        }
    }

    raw_contents
        .into_iter()
        .map(|(rel, text)| extract_file_edges(&rel, &text, &all_files))
        .collect()
}

fn is_scan_entry_walkable(entry: &DirEntry) -> bool {
    let name = entry.file_name().to_string_lossy();
    !SCAN_IGNORED_DIRS.contains(&name.as_ref())
}

fn read_supported_source(entry: &DirEntry, repo_root: &Path) -> Option<(String, String)> {
    if !entry.file_type().is_file() {
        return None;
    }
    let rel = entry.path().strip_prefix(repo_root).ok()?;
    let rel_posix = rel.to_string_lossy().replace('\\', "/");
    if !is_supported_source(&rel_posix) {
        return None;
    }
    let text = std::fs::read_to_string(entry.path()).ok()?;
    Some((rel_posix, text))
}

fn is_supported_source(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".java", ".kt", ".kts",
        ".rs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".tf", ".hcl",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

pub fn extract_file_edges(
    rel_path: &str,
    source: &str,
    all_repo_files: &BTreeSet<String>,
) -> ModuleEdges {
    let mut edges = ModuleEdges {
        file: rel_path.to_string(),
        ..Default::default()
    };

    let ext = Path::new(rel_path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if let Some((_, extractor)) = EXT_EXTRACTORS
        .iter()
        .find(|(exts, _)| exts.contains(&ext.as_str()))
    {
        extractor(rel_path, source, all_repo_files, &mut edges);
    }

    edges
}

fn extract_python_edges(
    rel_path: &str,
    source: &str,
    all_repo_files: &BTreeSet<String>,
    edges: &mut ModuleEdges,
) {
    let re = edge_regexes();
    for (idx, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        scan_python_line(rel_path, line, (idx + 1) as i32, re, all_repo_files, edges);
    }
}

fn scan_python_line(
    rel_path: &str,
    line: &str,
    line_no: i32,
    re: &EdgeRegexes,
    all_repo_files: &BTreeSet<String>,
    edges: &mut ModuleEdges,
) {
    scan_python_imports(rel_path, line, line_no, re, all_repo_files, edges);
    for cap in re.py_call.captures_iter(line) {
        edges.calls.push(ModuleImportEdge {
            target: cap[1].to_string(),
            line: line_no,
        });
    }
}

fn scan_python_imports(
    rel_path: &str,
    line: &str,
    line_no: i32,
    re: &EdgeRegexes,
    all_repo_files: &BTreeSet<String>,
    edges: &mut ModuleEdges,
) {
    if let Some(cap) = re.py_from.captures(line) {
        classify_python_import(rel_path, cap[1].trim(), line_no, all_repo_files, edges);
        return;
    }
    let Some(cap) = re.py_import.captures(line) else {
        return;
    };
    for part in cap[1].split(',') {
        let cleaned = part.split(" as ").next().unwrap_or("").trim();
        if !cleaned.is_empty() {
            classify_python_import(rel_path, cleaned, line_no, all_repo_files, edges);
        }
    }
}

fn extract_js_edges(
    rel_path: &str,
    source: &str,
    all_repo_files: &BTreeSet<String>,
    edges: &mut ModuleEdges,
) {
    let re = edge_regexes();
    for (idx, line) in source.lines().enumerate() {
        if line.trim().starts_with("//") {
            continue;
        }
        scan_js_line(rel_path, line, (idx + 1) as i32, re, all_repo_files, edges);
    }
}

fn scan_js_line(
    rel_path: &str,
    line: &str,
    line_no: i32,
    re: &EdgeRegexes,
    all_repo_files: &BTreeSet<String>,
    edges: &mut ModuleEdges,
) {
    for cap in re.js_import.captures_iter(line) {
        classify_js_import(rel_path, &cap[1], line_no, all_repo_files, edges);
    }
    for cap in re.js_require.captures_iter(line) {
        edges.calls.push(ModuleImportEdge {
            target: "require".to_string(),
            line: line_no,
        });
        classify_js_import(rel_path, &cap[1], line_no, all_repo_files, edges);
    }
    for cap in re.js_dyn_import.captures_iter(line) {
        edges.calls.push(ModuleImportEdge {
            target: "import()".to_string(),
            line: line_no,
        });
        if let Some(m) = cap.get(1) {
            classify_js_import(rel_path, m.as_str(), line_no, all_repo_files, edges);
        }
    }
}

fn extract_go_edges(
    _rel_path: &str,
    source: &str,
    _all_repo_files: &BTreeSet<String>,
    edges: &mut ModuleEdges,
) {
    let re = edge_regexes();
    let mut in_block = false;
    for (idx, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        scan_go_line(line, trimmed, (idx + 1) as i32, re, &mut in_block, edges);
    }
}

fn scan_go_line(
    line: &str,
    trimmed: &str,
    line_no: i32,
    re: &EdgeRegexes,
    in_block: &mut bool,
    edges: &mut ModuleEdges,
) {
    if trimmed.starts_with("import (") || trimmed == "import(" {
        *in_block = true;
        return;
    }
    if *in_block {
        if trimmed.starts_with(')') {
            *in_block = false;
        } else if let Some(cap) = re.go_import_line.captures(line) {
            push_external_import(edges, &cap[1], line_no);
        }
        return;
    }
    if let Some(cap) = re.go_import_single.captures(line) {
        push_external_import(edges, &cap[1], line_no);
    }
}

fn extract_java_kt_edges(
    _rel_path: &str,
    source: &str,
    _all_repo_files: &BTreeSet<String>,
    edges: &mut ModuleEdges,
) {
    extract_simple_external_imports(source, &edge_regexes().java_kt_import, edges);
}

fn extract_rust_edges(
    _rel_path: &str,
    source: &str,
    _all_repo_files: &BTreeSet<String>,
    edges: &mut ModuleEdges,
) {
    extract_simple_external_imports(source, &edge_regexes().rust_use, edges);
}

fn extract_cpp_edges(
    _rel_path: &str,
    source: &str,
    _all_repo_files: &BTreeSet<String>,
    edges: &mut ModuleEdges,
) {
    extract_simple_external_imports(source, &edge_regexes().cpp_include, edges);
}

fn extract_simple_external_imports(source: &str, re: &Regex, edges: &mut ModuleEdges) {
    for (idx, line) in source.lines().enumerate() {
        if line.trim().starts_with("//") {
            continue;
        }
        if let Some(cap) = re.captures(line) {
            push_external_import(edges, &cap[1], (idx + 1) as i32);
        }
    }
}

fn push_external_import(edges: &mut ModuleEdges, target: &str, line: i32) {
    edges.external_imports.push(ModuleImportEdge {
        target: target.to_string(),
        line,
    });
}

fn classify_python_import(
    rel_path: &str,
    mod_path: &str,
    line: i32,
    all_files: &BTreeSet<String>,
    out: &mut ModuleEdges,
) {
    if mod_path.starts_with('.') {
        classify_relative_python_import(rel_path, mod_path, line, all_files, out);
    } else {
        classify_absolute_python_import(mod_path, line, all_files, out);
    }
}

fn classify_relative_python_import(
    rel_path: &str,
    mod_path: &str,
    line: i32,
    all_files: &BTreeSet<String>,
    out: &mut ModuleEdges,
) {
    let dots = mod_path.chars().take_while(|&c| c == '.').count();
    let rest = &mod_path[dots..];
    let mut base = Path::new(rel_path)
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .to_path_buf();
    for _ in 1..dots {
        base.pop();
    }
    let rel_sub = rest.replace('.', "/");
    let candidate_py = if rel_sub.is_empty() {
        base.join("__init__.py")
    } else {
        base.join(format!("{rel_sub}.py"))
    };
    let candidate_pkg = base.join(&rel_sub).join("__init__.py");
    let candidates = [
        candidate_py.to_string_lossy().replace('\\', "/"),
        candidate_pkg.to_string_lossy().replace('\\', "/"),
    ];
    if let Some(found) = candidates.iter().find(|c| all_files.contains(c.as_str())) {
        out.internal_imports.push(ModuleImportEdge {
            target: found.clone(),
            line,
        });
    } else {
        out.unresolved_internal_imports.push(ModuleImportEdge {
            target: mod_path.to_string(),
            line,
        });
    }
}

fn classify_absolute_python_import(
    mod_path: &str,
    line: i32,
    all_files: &BTreeSet<String>,
    out: &mut ModuleEdges,
) {
    let as_path = mod_path.replace('.', "/");
    let candidates = [format!("{as_path}.py"), format!("{as_path}/__init__.py")];
    if let Some(found) = candidates.iter().find(|c| all_files.contains(c.as_str())) {
        out.internal_imports.push(ModuleImportEdge {
            target: found.clone(),
            line,
        });
        return;
    }

    let top = mod_path.split('.').next().unwrap_or("");
    let top_prefix = format!("{top}/");
    if !top.is_empty() && all_files.iter().any(|f| f.starts_with(&top_prefix)) {
        out.unresolved_internal_imports.push(ModuleImportEdge {
            target: mod_path.to_string(),
            line,
        });
        return;
    }

    push_external_import(out, mod_path, line);
}

fn classify_js_import(
    rel_path: &str,
    specifier: &str,
    line: i32,
    all_files: &BTreeSet<String>,
    out: &mut ModuleEdges,
) {
    if specifier.starts_with('.') {
        let base = Path::new(rel_path)
            .parent()
            .unwrap_or_else(|| Path::new(""));
        let joined = normalize_posix(&base.join(specifier).to_string_lossy());
        let candidates = [
            joined.clone(),
            format!("{joined}.ts"),
            format!("{joined}.tsx"),
            format!("{joined}.js"),
            format!("{joined}.mjs"),
            format!("{joined}/index.ts"),
            format!("{joined}/index.js"),
        ];
        if let Some(found) = candidates.iter().find(|c| all_files.contains(c.as_str())) {
            out.internal_imports.push(ModuleImportEdge {
                target: found.clone(),
                line,
            });
        } else {
            out.unresolved_internal_imports.push(ModuleImportEdge {
                target: specifier.to_string(),
                line,
            });
        }
    } else {
        out.external_imports.push(ModuleImportEdge {
            target: specifier.to_string(),
            line,
        });
    }
}

fn normalize_posix(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let owned = raw.replace('\\', "/");
    for seg in owned.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

fn build_globset(patterns: &[String]) -> GlobSet {
    let mut builder = GlobSetBuilder::new();
    for p in patterns {
        if let Ok(g) = Glob::new(p) {
            builder.add(g);
        }
    }
    builder.build().unwrap_or_else(|_| GlobSet::empty())
}

fn matches_any(set: &GlobSet, candidate: &str) -> bool {
    set.is_match(candidate)
}

fn matches_pattern_list(set: &GlobSet, patterns: &[String], candidate: &str) -> bool {
    if set.is_match(candidate) {
        return true;
    }
    for pat in patterns {
        if let Some(prefix) = pat.strip_suffix('*') {
            if candidate.starts_with(prefix) {
                return true;
            }
        } else if candidate == pat || candidate.starts_with(&format!("{pat}.")) {
            return true;
        }
    }
    false
}

fn call_matches(pattern: &str, call: &str) -> bool {
    pattern == call || pattern.trim_end_matches("()") == call.trim_end_matches("()")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_transitive_tcb_leak_and_forbidden_calls() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("policy")).unwrap();
        std::fs::create_dir_all(dir.path().join("utils")).unwrap();

        std::fs::write(
            dir.path().join("policy/guard.py"),
            "from utils.helper import check\n__import__('os')\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("utils/helper.py"),
            "import google.genai\ndef check(): return True\n",
        )
        .unwrap();

        let modules = scan_repo_module_edges(dir.path());
        let rule = BoundaryRule {
            name: "tcb".into(),
            protected_paths: vec!["policy/**".into()],
            check_transitive: true,
            fail_on_unresolved_internal: true,
            forbid_imports_matching: vec!["google.genai*".into(), "agents/**".into()],
            forbid_calls_matching: vec!["__import__".into()],
        };
        let violations = audit_boundaries(&[rule], &modules);
        assert!(
            violations.iter().any(|v| v.source_file == "utils/helper.py" && v.imported_target == "google.genai"),
            "expected transitive google.genai violation, got {violations:?}"
        );
        assert!(
            violations.iter().any(|v| v.source_file == "policy/guard.py" && v.imported_target == "call:__import__"),
            "expected __import__ violation, got {violations:?}"
        );
    }

    #[test]
    fn fails_closed_on_unresolved_internal_import() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("policy")).unwrap();
        std::fs::write(
            dir.path().join("policy/guard.py"),
            "from .missing_helper import foo\n",
        )
        .unwrap();

        let modules = scan_repo_module_edges(dir.path());
        let rule = BoundaryRule {
            name: "tcb".into(),
            protected_paths: vec!["policy/**".into()],
            check_transitive: true,
            fail_on_unresolved_internal: true,
            forbid_imports_matching: vec![],
            forbid_calls_matching: vec![],
        };
        let violations = audit_boundaries(&[rule], &modules);
        assert_eq!(violations.len(), 1);
        assert!(violations[0].imported_target.starts_with("unresolved_internal:"));
    }
}
