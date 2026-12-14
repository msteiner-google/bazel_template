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

/// Runs all fail-closed negative mutant fixtures listed in `spec.mutants.paths`.
/// Every mutant MUST trigger at least one Z3 control-flow violation OR TCB boundary violation;
/// any mutant that silently passes is reported in `survived`.
pub fn run_mutant_suite(repo_root: &Path, spec: &InvariantSpec) -> MutantSuiteReport {
    let files = discover_files(repo_root, &spec.mutants.paths);
    let mut report = MutantSuiteReport::default();

    for path in files {
        let Ok(rel) = path.strip_prefix(repo_root) else {
            continue;
        };
        let rel_posix = rel.to_string_lossy().replace('\\', "/");
        if rel_posix.ends_with(".md") || rel_posix.ends_with(".txt") || rel_posix.ends_with("__init__.py") {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        report.total += 1;

        let mut was_rejected = false;

        // 1. Check boundary rules against the mutant (treating the mutant as if placed in a protected path)
        let mut synthetic_files = BTreeSet::new();
        synthetic_files.insert(rel_posix.clone());
        let mut edges = extract_file_edges(&rel_posix, &content, &synthetic_files);
        if let Some(first_protected) = spec
            .boundaries
            .first()
            .and_then(|b| b.protected_paths.first())
        {
            let prefix = first_protected
                .trim_end_matches("**")
                .trim_end_matches('*')
                .trim_end_matches('/');
            if !prefix.is_empty() && !rel_posix.starts_with(prefix) {
                edges.file = format!("{prefix}/{rel_posix}");
            }
        }
        if !audit_boundaries(&spec.boundaries, &[edges]).is_empty() {
            was_rejected = true;
        }

        // 2. Check Petri IR + Z3 verification against control_flow spec
        if !was_rejected {
            if let Some(ir) = extract_single_file_ir(&path, &rel_posix, &content, spec) {
                let solver_rep = verify_petri_net(&ir, &spec.control_flow);
                if !solver_rep.violated.is_empty() || !ir.static_violations.is_empty() {
                    was_rejected = true;
                }
            }
        }

        if was_rejected {
            report.rejected += 1;
        } else {
            report.survived.push(rel_posix);
        }
    }

    report
}
