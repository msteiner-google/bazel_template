use crate::boundary::{audit_boundaries, extract_file_edges};
use crate::extractors::extract_single_file_ir;
use crate::spec::InvariantSpec;
use crate::trace_conformance::discover_files;
use crate::z3_solver::verify_petri_net;
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct MutantSuiteReport {
    pub total: usize,
    pub rejected: usize,
    pub survived: Vec<String>,
}

impl MutantSuiteReport {
    pub fn mutation_score_pct(&self) -> Option<f64> {
        if self.total == 0 {
            None
        } else {
            Some((self.rejected as f64 / self.total as f64) * 100.0)
        }
    }
}

const IGNORED_MUTANT_SUFFIXES: &[&str] = &[".md", ".txt", "__init__.py"];

/// Runs all fail-closed negative mutant fixtures listed in `spec.mutants.paths`.
/// Every mutant MUST trigger at least one Z3 control-flow violation OR TCB boundary violation;
/// any mutant that silently passes is reported in `survived`.
pub fn run_mutant_suite(repo_root: &Path, spec: &InvariantSpec) -> MutantSuiteReport {
    let files = discover_files(repo_root, &spec.mutants.paths);
    let mut report = MutantSuiteReport::default();

    for path in files {
        let Some((rel_posix, content)) = load_mutant_source(repo_root, &path) else {
            continue;
        };
        report.total += 1;
        if is_mutant_rejected(&path, &rel_posix, &content, spec) {
            report.rejected += 1;
        } else {
            report.survived.push(rel_posix);
        }
    }

    report
}

fn load_mutant_source(repo_root: &Path, path: &Path) -> Option<(String, String)> {
    let rel = path.strip_prefix(repo_root).ok()?;
    let rel_posix = rel.to_string_lossy().replace('\\', "/");
    if IGNORED_MUTANT_SUFFIXES
        .iter()
        .any(|suffix| rel_posix.ends_with(suffix))
    {
        return None;
    }
    let content = std::fs::read_to_string(path).ok()?;
    Some((rel_posix, content))
}

fn is_mutant_rejected(path: &Path, rel_posix: &str, content: &str, spec: &InvariantSpec) -> bool {
    rejected_by_boundaries(rel_posix, content, spec)
        || rejected_by_control_flow(path, rel_posix, content, spec)
}

fn rejected_by_boundaries(rel_posix: &str, content: &str, spec: &InvariantSpec) -> bool {
    let mut synthetic_files = BTreeSet::new();
    synthetic_files.insert(rel_posix.to_string());
    let mut edges = extract_file_edges(rel_posix, content, &synthetic_files);
    if let Some(prefix) = first_protected_prefix(spec) {
        if !rel_posix.starts_with(prefix) {
            edges.file = format!("{prefix}/{rel_posix}");
        }
    }
    !audit_boundaries(&spec.boundaries, &[edges]).is_empty()
}

fn first_protected_prefix(spec: &InvariantSpec) -> Option<&str> {
    let raw = spec.boundaries.first()?.protected_paths.first()?;
    let prefix = raw
        .trim_end_matches("**")
        .trim_end_matches('*')
        .trim_end_matches('/');
    (!prefix.is_empty()).then_some(prefix)
}

fn rejected_by_control_flow(
    path: &Path,
    rel_posix: &str,
    content: &str,
    spec: &InvariantSpec,
) -> bool {
    let Some(ir) = extract_single_file_ir(path, rel_posix, content, spec) else {
        return false;
    };
    let solver_rep = verify_petri_net(&ir, &spec.control_flow);
    !solver_rep.violated.is_empty() || !ir.static_violations.is_empty()
}
