use crate::receipt::BoundaryViolation;
use crate::spec::BoundaryRule;
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use walkdir::WalkDir;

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

/// Audits all `BoundaryRule`s over the supplied unscoped `ModuleEdges` graph.
pub fn audit_boundaries(
    rules: &[BoundaryRule],
    modules: &[ModuleEdges],
) -> Vec<BoundaryViolation> {
    let by_file: BTreeMap<&str, &ModuleEdges> =
        modules.iter().map(|m| (m.file.as_str(), m)).collect();
    let mut violations = Vec::new();
    let mut seen: BTreeSet<(String, String, i32)> = BTreeSet::new();

    for rule in rules {
        let protected_set = build_globset(&rule.protected_paths);
        let forbid_import_set = build_globset(&rule.forbid_imports_matching);

        // Identify seed protected files
        let seeds: Vec<&str> = modules
            .iter()
            .filter(|m| matches_any(&protected_set, &m.file))
            .map(|m| m.file.as_str())
            .collect();

        for seed in seeds {
            let mut visited: BTreeSet<&str> = BTreeSet::new();
            let mut queue: VecDeque<&str> = VecDeque::new();
            visited.insert(seed);
            queue.push_back(seed);

            while let Some(curr) = queue.pop_front() {
                let Some(edge_info) = by_file.get(curr) else {
                    continue;
                };

                // Check unresolved internal imports (fail closed when enabled)
                if rule.fail_on_unresolved_internal {
                    for u in &edge_info.unresolved_internal_imports {
                        let target = format!("unresolved_internal:{}", u.target);
                        if seen.insert((curr.to_string(), target.clone(), u.line)) {
                            violations.push(BoundaryViolation {
                                source_file: curr.to_string(),
                                imported_target: target,
                                line: u.line,
                            });
                        }
                    }
                }

                // Check external imports
                for ext in &edge_info.external_imports {
                    if matches_pattern_list(&forbid_import_set, &rule.forbid_imports_matching, &ext.target) {
                        if seen.insert((curr.to_string(), ext.target.clone(), ext.line)) {
                            violations.push(BoundaryViolation {
                                source_file: curr.to_string(),
                                imported_target: ext.target.clone(),
                                line: ext.line,
                            });
                        }
                    }
                }

                // Check internal imports & enqueue transitive edges
                for int_imp in &edge_info.internal_imports {
                    if matches_pattern_list(
                        &forbid_import_set,
                        &rule.forbid_imports_matching,
                        &int_imp.target,
                    ) {
                        if seen.insert((curr.to_string(), int_imp.target.clone(), int_imp.line)) {
                            violations.push(BoundaryViolation {
                                source_file: curr.to_string(),
                                imported_target: int_imp.target.clone(),
                                line: int_imp.line,
                            });
                        }
                    }
                    if rule.check_transitive
                        && by_file.contains_key(int_imp.target.as_str())
                        && visited.insert(int_imp.target.as_str())
                    {
                        queue.push_back(int_imp.target.as_str());
                    }
                }

                // Check forbidden call expressions (`__import__`, `os.system`, `require`, `import()`)
                for call in &edge_info.calls {
                    if rule
                        .forbid_calls_matching
                        .iter()
                        .any(|pat| call_matches(pat, &call.target))
                    {
                        let tgt = format!("call:{}", call.target);
                        if seen.insert((curr.to_string(), tgt.clone(), call.line)) {
                            violations.push(BoundaryViolation {
                                source_file: curr.to_string(),
                                imported_target: tgt,
                                line: call.line,
                            });
                        }
                    }
                }
            }
        }
    }

    violations
}

/// Scans an arbitrary repo unscoped across all 9 supported languages to build `ModuleEdges`
/// for standalone `platform_verify` runs without needing `codehealth_analyzer`.
pub fn scan_repo_module_edges(repo_root: &Path) -> Vec<ModuleEdges> {
    let mut all_files: BTreeSet<String> = BTreeSet::new();
    let mut raw_contents: Vec<(String, String)> = Vec::new();

    for entry in WalkDir::new(repo_root)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !matches!(
                name.as_ref(),
                ".git" | "node_modules" | "target" | ".venv" | "__pycache__" | ".codehealth" | "dist"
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
        if is_supported_source(&rel_posix) {
            if let Ok(text) = std::fs::read_to_string(entry.path()) {
                all_files.insert(rel_posix.clone());
                raw_contents.push((rel_posix, text));
            }
        }
    }

    raw_contents
        .into_iter()
        .map(|(rel, text)| extract_file_edges(&rel, &text, &all_files))
        .collect()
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

    let py_import = Regex::new(r"^\s*import\s+([A-Za-z0-9_.,\s]+)").unwrap();
    let py_from = Regex::new(r"^\s*from\s+(\.+[A-Za-z0-9_.]*|[A-Za-z0-9_.]+)\s+import\s+").unwrap();
    let js_import =
        Regex::new(r#"(?:import|export)\s+(?:[^'"]*\s+from\s+)?['"]([^'"]+)['"]"#).unwrap();
    let js_require = Regex::new(r#"\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)"#).unwrap();
    let js_dyn_import = Regex::new(r#"\bimport\s*\(\s*(?:['"]([^'"]+)['"])?"#).unwrap();
    let go_import_single = Regex::new(r#"^\s*import\s+(?:[A-Za-z0-9_.]+\s+)?"([^"]+)""#).unwrap();
    let go_import_line = Regex::new(r#"^\s*(?:[A-Za-z0-9_.]+\s+)?"([^"]+)""#).unwrap();
    let java_kt_import = Regex::new(r"^\s*import\s+(?:static\s+)?([A-Za-z0-9_.*]+)\s*;?").unwrap();
    let rust_use = Regex::new(r"^\s*use\s+([A-Za-z0-9_:]+)").unwrap();
    let cpp_include = Regex::new(r#"^\s*#include\s+[<"]([^>"]+)[>"]"#).unwrap();

    let py_call_re = Regex::new(r"\b(__import__|os\.system|os\.popen)\s*\(").unwrap();

    let ext = Path::new(rel_path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let mut in_go_import_block = false;

    for (idx, line) in source.lines().enumerate() {
        let line_no = (idx + 1) as i32;
        let trimmed = line.trim();
        if trimmed.starts_with('#') && ext == "py" {
            continue;
        }
        if trimmed.starts_with("//") {
            continue;
        }

        match ext.as_str() {
            "py" => {
                if let Some(cap) = py_from.captures(line) {
                    let mod_path = cap[1].trim();
                    classify_python_import(rel_path, mod_path, line_no, all_repo_files, &mut edges);
                } else if let Some(cap) = py_import.captures(line) {
                    for part in cap[1].split(',') {
                        let cleaned = part.split(" as ").next().unwrap_or("").trim();
                        if !cleaned.is_empty() {
                            classify_python_import(
                                rel_path,
                                cleaned,
                                line_no,
                                all_repo_files,
                                &mut edges,
                            );
                        }
                    }
                }
                for cap in py_call_re.captures_iter(line) {
                    edges.calls.push(ModuleImportEdge {
                        target: cap[1].to_string(),
                        line: line_no,
                    });
                }
            }
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => {
                for cap in js_import.captures_iter(line) {
                    classify_js_import(rel_path, &cap[1], line_no, all_repo_files, &mut edges);
                }
                for cap in js_require.captures_iter(line) {
                    edges.calls.push(ModuleImportEdge {
                        target: "require".to_string(),
                        line: line_no,
                    });
                    classify_js_import(rel_path, &cap[1], line_no, all_repo_files, &mut edges);
                }
                for cap in js_dyn_import.captures_iter(line) {
                    edges.calls.push(ModuleImportEdge {
                        target: "import()".to_string(),
                        line: line_no,
                    });
                    if let Some(m) = cap.get(1) {
                        classify_js_import(rel_path, m.as_str(), line_no, all_repo_files, &mut edges);
                    }
                }
            }
            "go" => {
                if trimmed.starts_with("import (") || trimmed == "import(" {
                    in_go_import_block = true;
                } else if in_go_import_block {
                    if trimmed.starts_with(')') {
                        in_go_import_block = false;
                    } else if let Some(cap) = go_import_line.captures(line) {
                        edges.external_imports.push(ModuleImportEdge {
                            target: cap[1].to_string(),
                            line: line_no,
                        });
                    }
                } else if let Some(cap) = go_import_single.captures(line) {
                    edges.external_imports.push(ModuleImportEdge {
                        target: cap[1].to_string(),
                        line: line_no,
                    });
                }
            }
            "java" | "kt" | "kts" => {
                if let Some(cap) = java_kt_import.captures(line) {
                    edges.external_imports.push(ModuleImportEdge {
                        target: cap[1].to_string(),
                        line: line_no,
                    });
                }
            }
            "rs" => {
                if let Some(cap) = rust_use.captures(line) {
                    edges.external_imports.push(ModuleImportEdge {
                        target: cap[1].to_string(),
                        line: line_no,
                    });
                }
            }
            "c" | "cc" | "cpp" | "cxx" | "h" | "hpp" => {
                if let Some(cap) = cpp_include.captures(line) {
                    edges.external_imports.push(ModuleImportEdge {
                        target: cap[1].to_string(),
                        line: line_no,
                    });
                }
            }
            _ => {}
        }
    }

    edges
}

fn classify_python_import(
    rel_path: &str,
    mod_path: &str,
    line: i32,
    all_files: &BTreeSet<String>,
    out: &mut ModuleEdges,
) {
    if mod_path.starts_with('.') {
        // Relative Python import -> must resolve inside repo or fail closed!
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
        let py_str = candidate_py.to_string_lossy().replace('\\', "/");
        let pkg_str = candidate_pkg.to_string_lossy().replace('\\', "/");
        if all_files.contains(&py_str) {
            out.internal_imports.push(ModuleImportEdge { target: py_str, line });
        } else if all_files.contains(&pkg_str) {
            out.internal_imports.push(ModuleImportEdge { target: pkg_str, line });
        } else {
            out.unresolved_internal_imports.push(ModuleImportEdge {
                target: mod_path.to_string(),
                line,
            });
        }
        return;
    }

    let as_path = mod_path.replace('.', "/");
    let py_file = format!("{as_path}.py");
    let pkg_init = format!("{as_path}/__init__.py");
    if all_files.contains(&py_file) {
        out.internal_imports.push(ModuleImportEdge { target: py_file, line });
        return;
    }
    if all_files.contains(&pkg_init) {
        out.internal_imports.push(ModuleImportEdge { target: pkg_init, line });
        return;
    }

    // Check if top-level segment matches a top-level repo directory (internal module typo/missing)
    let top = mod_path.split('.').next().unwrap_or("");
    let top_prefix = format!("{top}/");
    if !top.is_empty() && all_files.iter().any(|f| f.starts_with(&top_prefix)) {
        out.unresolved_internal_imports.push(ModuleImportEdge {
            target: mod_path.to_string(),
            line,
        });
        return;
    }

    out.external_imports.push(ModuleImportEdge {
        target: mod_path.to_string(),
        line,
    });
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
