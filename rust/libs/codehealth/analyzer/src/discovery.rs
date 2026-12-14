use crate::config::ScopeConfig;
use anyhow::{Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    Python,
    TypeScript,
    JavaScript,
    Java,
    Kotlin,
    Go,
    Rust,
    Cpp,
    Hcl,
    Other,
}

impl Language {
    pub fn is_imperative(self) -> bool {
        !matches!(self, Language::Hcl | Language::Other)
    }

    pub fn is_supported_ast(self) -> bool {
        !matches!(self, Language::Other)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredFile {
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub language: Language,
    pub is_test: bool,
}

const IGNORED_DIRS: &[&str] = &[
    ".git",
    ".codehealth",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    "vendor",
    ".next",
    ".angular",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "coverage",
    "bazel-bin",
    "bazel-out",
    "bazel-testlogs",
];

const IGNORED_SUFFIXES: &[&str] = &[
    ".min.js",
    ".min.css",
    ".pb.go",
    "_pb2.py",
    ".generated.ts",
    ".g.dart",
];

const EXTENSION_LANGUAGES: &[(&str, Language)] = &[
    ("py", Language::Python),
    ("pyi", Language::Python),
    ("ts", Language::TypeScript),
    ("tsx", Language::TypeScript),
    ("mts", Language::TypeScript),
    ("cts", Language::TypeScript),
    ("js", Language::JavaScript),
    ("jsx", Language::JavaScript),
    ("mjs", Language::JavaScript),
    ("cjs", Language::JavaScript),
    ("java", Language::Java),
    ("kt", Language::Kotlin),
    ("kts", Language::Kotlin),
    ("go", Language::Go),
    ("rs", Language::Rust),
    ("c", Language::Cpp),
    ("cc", Language::Cpp),
    ("cpp", Language::Cpp),
    ("cxx", Language::Cpp),
    ("h", Language::Cpp),
    ("hh", Language::Cpp),
    ("hpp", Language::Cpp),
    ("hxx", Language::Cpp),
    ("tf", Language::Hcl),
    ("tfvars", Language::Hcl),
    ("hcl", Language::Hcl),
];

const TEST_PATH_PREFIXES: &[&str] = &["tests/", "test/"];

const TEST_PATH_SEGMENTS: &[&str] = &[
    "/tests/",
    "/test/",
    "/__tests__/",
    "/testdata/",
    "/spec/",
];

const TEST_FILE_SUFFIXES: &[&str] = &[
    "_test.py",
    "_test.go",
    "_test.rs",
    "_test.cpp",
    "_test.cc",
    ".test.ts",
    ".test.tsx",
    ".test.js",
    ".test.jsx",
    ".spec.ts",
    ".spec.tsx",
    ".spec.js",
    ".spec.jsx",
    "test.java",
    "tests.java",
    "test.kt",
    "tests.kt",
];

/// Stage 1: Discovers files under `repo_root` respecting `ScopeConfig`.
/// Prefers `git ls-files` (cached + untracked non-ignored) and falls back to `walkdir` if not a git repo.
pub fn discover_files(repo_root: &Path, scope: &ScopeConfig) -> Vec<DiscoveredFile> {
    let raw_rel_paths = git_ls_files(repo_root).unwrap_or_else(|| walkdir_files(repo_root));
    let include_set = build_globset(&scope.include_globs);
    let exclude_set = build_globset(&scope.exclude_globs);

    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    for rel in raw_rel_paths {
        let rel_posix = rel.replace('\\', "/");
        if rel_posix.is_empty() || !seen.insert(rel_posix.clone()) {
            continue;
        }
        if !should_include_path(&rel_posix, scope, &include_set, &exclude_set) {
            continue;
        }

        let abs_path = repo_root.join(&rel_posix);
        if !abs_path.is_file() {
            continue;
        }

        let language = classify_language(&rel_posix);
        let is_test = is_test_file(&rel_posix);
        out.push(DiscoveredFile {
            rel_path: rel_posix,
            abs_path,
            language,
            is_test,
        });
    }

    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    out
}

fn should_include_path(
    rel_posix: &str,
    scope: &ScopeConfig,
    include_set: &GlobSet,
    exclude_set: &GlobSet,
) -> bool {
    if is_ignored_path(rel_posix) {
        return false;
    }
    if !scope.include_globs.is_empty() && !include_set.is_match(rel_posix) {
        return false;
    }
    if !scope.exclude_globs.is_empty() && exclude_set.is_match(rel_posix) {
        return false;
    }
    true
}

fn git_ls_files(repo_root: &Path) -> Option<Vec<String>> {
    // Only use `git ls-files` when `repo_root` is inside a git repo whose toplevel is at or under `repo_root`
    // (or `repo_root` itself has a `.git` entry) so temporary subdirectories do not inherit an unrelated parent repo.
    let top = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(repo_root)
        .output()
        .ok()?;
    if !top.status.success() {
        return None;
    }
    let top_path = PathBuf::from(String::from_utf8_lossy(&top.stdout).trim());
    let canon_root = std::fs::canonicalize(repo_root).ok()?;
    let canon_top = std::fs::canonicalize(top_path).ok()?;
    if canon_root != canon_top {
        return None;
    }

    let output = Command::new("git")
        .args(["ls-files", "-z", "--cached", "--others", "--exclude-standard"])
        .current_dir(repo_root)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let files: Vec<String> = output
        .stdout
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    if files.is_empty() {
        None
    } else {
        Some(files)
    }
}

fn walkdir_files(repo_root: &Path) -> Vec<String> {
    let mut files = Vec::new();
    for entry in WalkDir::new(repo_root)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !IGNORED_DIRS.contains(&name.as_ref()) && !name.starts_with("bazel-")
        })
        .flatten()
    {
        if entry.file_type().is_file() {
            if let Ok(rel) = entry.path().strip_prefix(repo_root) {
                files.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    files
}

fn is_ignored_segment(segment: &str) -> bool {
    IGNORED_DIRS.contains(&segment) || segment.starts_with("bazel-")
}

fn is_ignored_path(rel_posix: &str) -> bool {
    if rel_posix.split('/').any(is_ignored_segment) {
        return true;
    }
    let lower = rel_posix.to_ascii_lowercase();
    IGNORED_SUFFIXES.iter().any(|&s| lower.ends_with(s))
}

pub fn classify_language(rel_path: &str) -> Language {
    let ext = Path::new(rel_path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    EXTENSION_LANGUAGES
        .iter()
        .find(|&&(candidate, _)| candidate == ext.as_str())
        .map_or(Language::Other, |&(_, lang)| lang)
}

pub fn is_test_file(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    if TEST_PATH_PREFIXES.iter().any(|&p| lower.starts_with(p))
        || TEST_PATH_SEGMENTS.iter().any(|&s| lower.contains(s))
    {
        return true;
    }
    let file_name = Path::new(&lower)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    file_name.starts_with("test_")
        || TEST_FILE_SUFFIXES.iter().any(|&s| file_name.ends_with(s))
}

fn git_info_exclude_path(repo_root: &Path) -> Option<PathBuf> {
    let output = Command::new("git")
        .args(["rev-parse", "--git-path", "info/exclude"])
        .current_dir(repo_root)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let raw_path = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if raw_path.is_empty() {
        return None;
    }
    let path = Path::new(&raw_path);
    if path.is_absolute() {
        Some(path.to_path_buf())
    } else {
        Some(repo_root.join(path))
    }
}

fn exclude_has_codehealth(contents: &str) -> bool {
    contents
        .lines()
        .any(|l| matches!(l.trim(), ".codehealth/" | ".codehealth" | "/.codehealth/"))
}

/// Worktree-safe helper that ensures `.codehealth/` is listed in the repo's `info/exclude`.
/// Returns `Ok(true)` if `.codehealth/` was added, `Ok(false)` if already present or not a git repo.
pub fn ensure_git_info_exclude(repo_root: &Path) -> Result<bool> {
    let Some(exclude_path) = git_info_exclude_path(repo_root) else {
        return Ok(false);
    };
    if let Some(parent) = exclude_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let existing = std::fs::read_to_string(&exclude_path).unwrap_or_default();
    if exclude_has_codehealth(&existing) {
        return Ok(false);
    }

    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(".codehealth/\n");
    std::fs::write(&exclude_path, updated)
        .with_context(|| format!("failed to update {}", exclude_path.display()))?;
    Ok(true)
}

/// Checks whether `.codehealth/` is present in `git rev-parse --git-path info/exclude`.
pub fn is_git_info_exclude_configured(repo_root: &Path) -> bool {
    let Some(exclude_path) = git_info_exclude_path(repo_root) else {
        return false;
    };
    let existing = std::fs::read_to_string(&exclude_path).unwrap_or_default();
    exclude_has_codehealth(&existing)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_and_classifies_files_with_scope() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::create_dir_all(dir.path().join("node_modules/pkg")).unwrap();
        std::fs::create_dir_all(dir.path().join("tests")).unwrap();
        std::fs::write(dir.path().join("src/app.py"), "def hi(): pass\n").unwrap();
        std::fs::write(dir.path().join("src/infra.tf"), "resource \"a\" \"b\" {}\n").unwrap();
        std::fs::write(dir.path().join("node_modules/pkg/index.js"), "export {};\n").unwrap();
        std::fs::write(dir.path().join("tests/test_app.py"), "def test_hi(): assert True\n")
            .unwrap();

        let files = discover_files(dir.path(), &ScopeConfig::default());
        assert_eq!(files.len(), 3);
        assert!(files.iter().any(|f| f.rel_path == "src/app.py" && f.language == Language::Python && !f.is_test));
        assert!(files.iter().any(|f| f.rel_path == "src/infra.tf" && f.language == Language::Hcl));
        assert!(files.iter().any(|f| f.rel_path == "tests/test_app.py" && f.is_test));
    }
}
