pub mod boundary;
pub mod extractors;
pub mod mutants;
pub mod petri_ir;
pub mod receipt;
pub mod spec;
pub mod trace_conformance;
pub mod z3_ffi;
pub mod z3_solver;

use boundary::{ModuleEdges, audit_boundaries, scan_repo_module_edges};
use extractors::{detect_framework, extract_repo_ir};
use mutants::run_mutant_suite;
use petri_ir::PetriNetIr;
use receipt::{BoundaryViolation, ProvenClaim, VerificationReceipt, VerificationStatus, ViolatedClaim};
use sha2::{Digest, Sha256};
use spec::InvariantSpec;
use std::path::{Path, PathBuf};
use trace_conformance::check_trace_conformance;
use walkdir::{DirEntry, WalkDir};
use z3_solver::verify_petri_net;

pub const VERIFIER_VERSION: &str = "0.1.0";

const TIER_A_ONLY_FRAMEWORKS: &[&str] = &["langchain_py", "langchain_ts"];
const CACHE_IGNORED_DIRS: &[&str] = &[".git", "node_modules", "target", ".venv", "dist"];
const CACHE_EXCLUDED_SUFFIXES: &[&str] = &[
    "agent-verification-receipt.json",
    "local-audit.json",
    "CODEHEALTH_LOCAL.md",
];

pub struct VerificationEngine;

struct VerifyAccumulator {
    proven: Vec<ProvenClaim>,
    violated: Vec<ViolatedClaim>,
    assumed: Vec<String>,
    unverified: Vec<String>,
    taint_flags: Vec<String>,
    trace_conformance_passed: Option<bool>,
}

impl VerifyAccumulator {
    fn new(spec: &InvariantSpec) -> Self {
        Self {
            proven: Vec::new(),
            violated: Vec::new(),
            assumed: spec.assumptions.clone(),
            unverified: Vec::new(),
            taint_flags: Vec::new(),
            trace_conformance_passed: None,
        }
    }

    fn finalize_dedup(&mut self) {
        dedup_vec(&mut self.assumed);
        dedup_vec(&mut self.unverified);
        dedup_vec(&mut self.taint_flags);
    }
}

impl VerificationEngine {
    /// Verifies `repo_root` against an out-of-band `InvariantSpec`.
    /// When `precomputed_edges` is `None`, runs an unscoped 9-language repo scan internally.
    pub fn verify_repo(
        repo_root: &Path,
        spec: &InvariantSpec,
        precomputed_edges: Option<&[ModuleEdges]>,
        commit_sha: Option<String>,
    ) -> VerificationReceipt {
        let detected = detect_framework(repo_root, &spec.framework);
        let commit = commit_sha.unwrap_or_else(|| read_git_head(repo_root));
        let boundary_violations = run_boundary_audit(repo_root, spec, precomputed_edges);
        let tier_a_only = TIER_A_ONLY_FRAMEWORKS.contains(&detected.framework.as_str());

        let mut acc = VerifyAccumulator::new(spec);
        record_boundary_proof(spec, &boundary_violations, tier_a_only, &mut acc);
        if !tier_a_only {
            verify_tier_b(repo_root, &detected.framework, spec, &mut acc);
        }
        let guard_mutation_score_pct = apply_mutant_suite(repo_root, spec, &mut acc);

        acc.finalize_dedup();
        let tainted = !acc.taint_flags.is_empty();
        let status = determine_status(&acc, !boundary_violations.is_empty());

        VerificationReceipt {
            schema_version: "1.0".to_string(),
            policy_name: spec.policy_name.clone(),
            commit_sha: commit,
            framework: detected.framework,
            framework_version: detected.version,
            verifier_version: VERIFIER_VERSION.to_string(),
            status,
            tainted,
            proven: acc.proven,
            violated: acc.violated,
            assumed: acc.assumed,
            unverified: acc.unverified,
            taint_flags: acc.taint_flags,
            boundary_violations,
            guard_mutation_score_pct,
            trace_conformance_passed: acc.trace_conformance_passed,
        }
    }

    /// Computes a composite SHA-256 cache key over the spec YAML, all participating source files,
    /// mutants, and runtime trace files.
    pub fn compute_composite_cache_key(repo_root: &Path, spec_bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(VERIFIER_VERSION.as_bytes());
        hasher.update(b"\0spec\0");
        hasher.update(spec_bytes);

        for (rel, path) in collect_cache_files(repo_root) {
            if let Ok(bytes) = std::fs::read(&path) {
                hasher.update(b"\0file:");
                hasher.update(rel.as_bytes());
                hasher.update(b"\0");
                hasher.update(&bytes);
            }
        }
        hex::encode(hasher.finalize())
    }
}

fn run_boundary_audit(
    repo_root: &Path,
    spec: &InvariantSpec,
    precomputed_edges: Option<&[ModuleEdges]>,
) -> Vec<BoundaryViolation> {
    if let Some(edges) = precomputed_edges {
        return audit_boundaries(&spec.boundaries, edges);
    }
    let scanned = scan_repo_module_edges(repo_root);
    audit_boundaries(&spec.boundaries, &scanned)
}

fn record_boundary_proof(
    spec: &InvariantSpec,
    boundary_violations: &[BoundaryViolation],
    tier_a_only: bool,
    acc: &mut VerifyAccumulator,
) {
    if spec.boundaries.is_empty() || !boundary_violations.is_empty() {
        return;
    }
    let suffix = if tier_a_only { " (Tier A)" } else { "" };
    acc.proven.push(ProvenClaim {
        claim: "tcb_boundary_isolation".into(),
        solver: z3_ffi::z3_version_string(),
        method: "static_dsm".into(),
        scope: format!("{} boundary rule(s){suffix}", spec.boundaries.len()),
    });
}

fn verify_tier_b(
    repo_root: &Path,
    framework: &str,
    spec: &InvariantSpec,
    acc: &mut VerifyAccumulator,
) {
    let Some(ir) = extract_repo_ir(repo_root, framework, spec) else {
        record_missing_graph_if_needed(spec, acc);
        return;
    };

    let solver_rep = verify_petri_net(&ir, &spec.control_flow);
    acc.proven.extend(solver_rep.proven);
    acc.violated.extend(solver_rep.violated);
    acc.unverified.extend(ir.unverified_notes.clone());
    acc.unverified.extend(solver_rep.unverified);
    acc.assumed.extend(ir.assumed_notes.clone());
    acc.assumed.extend(solver_rep.assumed);
    acc.taint_flags.extend(ir.taint_flags.clone());

    apply_trace_conformance(repo_root, &ir, spec, acc);
}

fn record_missing_graph_if_needed(spec: &InvariantSpec, acc: &mut VerifyAccumulator) {
    if !spec.control_flow.loops.is_empty() || !spec.control_flow.side_effects.is_empty() {
        acc.unverified.push(
            "no workflow graph (StateGraph / ADK workflow / Petri YAML) discovered in repo"
                .to_string(),
        );
    }
}

fn apply_trace_conformance(
    repo_root: &Path,
    ir: &PetriNetIr,
    spec: &InvariantSpec,
    acc: &mut VerifyAccumulator,
) {
    let tc = check_trace_conformance(repo_root, &spec.trace_conformance.trace_globs, ir);
    if tc.files_checked > 0 {
        acc.trace_conformance_passed = Some(tc.passed);
        record_trace_failures(tc.passed, tc.failures, acc);
        return;
    }
    if !ir.executable_runtime {
        record_unexecuted_model_taint(spec.trace_conformance.require_conformance, acc);
    }
}

fn record_trace_failures(passed: bool, failures: Vec<String>, acc: &mut VerifyAccumulator) {
    if passed {
        return;
    }
    for reason in failures {
        acc.violated.push(ViolatedClaim {
            claim: "trace_conformance".into(),
            reason,
            counterexample_trace: vec![],
        });
    }
}

fn record_unexecuted_model_taint(require_conformance: bool, acc: &mut VerifyAccumulator) {
    push_unique(&mut acc.taint_flags, "unexecuted_model");
    if require_conformance {
        acc.violated.push(ViolatedClaim {
            claim: "trace_conformance_required".into(),
            reason: "require_conformance is true but no trace files matched trace_globs".into(),
            counterexample_trace: vec![],
        });
    }
}

fn apply_mutant_suite(
    repo_root: &Path,
    spec: &InvariantSpec,
    acc: &mut VerifyAccumulator,
) -> Option<f64> {
    let mutant_rep = run_mutant_suite(repo_root, spec);
    let score = mutant_rep.mutation_score_pct();
    if spec.mutants.require_all_rejected {
        for survived in mutant_rep.survived {
            acc.violated.push(ViolatedClaim {
                claim: format!("mutant_survived:{survived}"),
                reason: format!(
                    "fail-closed negative mutant '{survived}' passed verification instead of being rejected"
                ),
                counterexample_trace: vec![survived],
            });
        }
    }
    score
}

fn determine_status(acc: &VerifyAccumulator, has_boundary_violations: bool) -> VerificationStatus {
    if !acc.violated.is_empty() || has_boundary_violations {
        return VerificationStatus::Violated;
    }
    if !acc.taint_flags.is_empty() {
        return VerificationStatus::Tainted;
    }
    if acc.proven.is_empty() && acc.unverified.is_empty() {
        return VerificationStatus::Skipped;
    }
    if !acc.assumed.is_empty() {
        return VerificationStatus::ProvenWithAssumptions;
    }
    VerificationStatus::Proven
}

fn collect_cache_files(repo_root: &Path) -> Vec<(String, PathBuf)> {
    let mut files = Vec::new();
    for entry in WalkDir::new(repo_root)
        .into_iter()
        .filter_entry(is_cache_walk_entry)
        .flatten()
    {
        if let Some(item) = cache_entry_pair(&entry, repo_root) {
            files.push(item);
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

fn is_cache_walk_entry(entry: &DirEntry) -> bool {
    let name = entry.file_name().to_string_lossy();
    !CACHE_IGNORED_DIRS.contains(&name.as_ref())
}

fn cache_entry_pair(entry: &DirEntry, repo_root: &Path) -> Option<(String, PathBuf)> {
    if !entry.file_type().is_file() {
        return None;
    }
    let rel = entry.path().strip_prefix(repo_root).ok()?;
    let rel_posix = rel.to_string_lossy().replace('\\', "/");
    if is_cache_excluded_path(&rel_posix) {
        return None;
    }
    Some((rel_posix, entry.path().to_path_buf()))
}

fn is_cache_excluded_path(rel_posix: &str) -> bool {
    rel_posix.starts_with(".codehealth/cache/")
        || CACHE_EXCLUDED_SUFFIXES
            .iter()
            .any(|suffix| rel_posix.ends_with(suffix))
}

fn push_unique(v: &mut Vec<String>, item: &str) {
    if !v.iter().any(|x| x == item) {
        v.push(item.to_string());
    }
}

fn dedup_vec(v: &mut Vec<String>) {
    let mut seen = std::collections::BTreeSet::new();
    v.retain(|x| seen.insert(x.clone()));
}

fn read_git_head(repo_root: &Path) -> String {
    std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo_root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::InvariantSpec;

    #[test]
    fn verifies_clean_langgraph_repo_with_trace_and_mutants() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("agents")).unwrap();
        std::fs::create_dir_all(root.join("policy/guards")).unwrap();
        std::fs::create_dir_all(root.join("policy/mutants")).unwrap();
        std::fs::create_dir_all(root.join(".codehealth/traces")).unwrap();

        std::fs::write(
            root.join("policy/guards/refund.py"),
            "def allow_refund(amount: float) -> bool:\n    return amount <= 500.0\n",
        )
        .unwrap();

        std::fs::write(
            root.join("agents/graph.py"),
            r#"
from langgraph.graph import StateGraph, START, END

def verify_refund_policy(state):
    return {"policy_ok": True}

def human_approval(state):
    return {"approved": True}

def issue_refund(state):
    return {"refunded": True}

g = StateGraph(dict)
g.add_node("verify_refund_policy", verify_refund_policy)
g.add_node("human_approval", human_approval)
g.add_node("issue_refund", issue_refund)
g.add_edge(START, "verify_refund_policy")
g.add_edge("verify_refund_policy", "human_approval")
g.add_edge("human_approval", "issue_refund")
g.add_edge("issue_refund", END)
"#,
        )
        .unwrap();

        std::fs::write(
            root.join("policy/mutants/bad_tcb_import.py"),
            "import google.genai\ndef bad(): return True\n",
        )
        .unwrap();

        std::fs::write(
            root.join(".codehealth/traces/run1.jsonl"),
            r#"{"trace_id":"t1","events":["__start__","verify_refund_policy","human_approval","issue_refund"]}"#,
        )
        .unwrap();

        let spec = InvariantSpec::from_yaml_str(
            r#"
schema_version: "1.0"
policy_name: "refund-agent-safety"
framework: "auto"
boundaries:
  - name: "tcb"
    protected_paths: ["policy/guards/**"]
    forbid_imports_matching: ["agents/**", "google.genai*", "langgraph*"]
    forbid_calls_matching: ["__import__"]
control_flow:
  side_effects:
    - name: "at_most_one_refund_per_turn"
      tool: "issue_refund"
      max_executions_per_turn: 1
      preceded_by: ["verify_refund_policy", "human_approval"]
mutants:
  paths: ["policy/mutants/**"]
  require_all_rejected: true
trace_conformance:
  trace_globs: [".codehealth/traces/*.jsonl"]
  require_conformance: true
assumptions:
  - "issue_refund API is idempotent on idempotency_key"
"#,
        )
        .unwrap();

        let receipt = VerificationEngine::verify_repo(root, &spec, None, Some("deadbeef".into()));
        assert_eq!(receipt.framework, "langgraph_py");
        assert!(receipt.violated.is_empty(), "violated: {:?}", receipt.violated);
        assert!(receipt.boundary_violations.is_empty());
        assert!(!receipt.tainted, "taint_flags: {:?}", receipt.taint_flags);
        assert_eq!(receipt.status, VerificationStatus::ProvenWithAssumptions);
        assert_eq!(receipt.guard_mutation_score_pct, Some(100.0));
        assert_eq!(receipt.trace_conformance_passed, Some(true));
        assert!(receipt.is_passing(true));
    }

    #[test]
    fn verifies_adk_go_ts_java_and_langchain_tier_a() {
        let go_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            go_dir.path().join("agent.go"),
            r#"
package main
import "google.golang.org/adk/agent/workflowagents/sequentialagent"
func build() {
    _ = sequentialagent.New(sequentialagent.Config{
        SubAgents: []agent.Agent{verify_policy, issue_refund},
    })
}
"#,
        )
        .unwrap();
        let spec = InvariantSpec::from_yaml_str(
            r#"
schema_version: "1.0"
policy_name: "go-adk"
control_flow:
  side_effects:
    - name: "single_refund"
      tool: "issue_refund"
      max_executions_per_turn: 1
      preceded_by: ["verify_policy"]
assumptions:
  - "idempotent"
"#,
        )
        .unwrap();
        let r_go = VerificationEngine::verify_repo(go_dir.path(), &spec, None, None);
        assert_eq!(r_go.framework, "adk_go");
        assert!(r_go.violated.is_empty(), "go violated: {:?}", r_go.violated);
        assert!(r_go.tainted);
        assert!(r_go.taint_flags.contains(&"unexecuted_model".to_string()));

        // ADK TypeScript
        let ts_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            ts_dir.path().join("agent.ts"),
            r#"
import { SequentialAgent, LlmAgent } from '@google/adk';
const verify_policy = new LlmAgent({ name: 'verify_policy' });
const issue_refund = new LlmAgent({ name: 'issue_refund' });
export const root = new SequentialAgent({ name: 'root', subAgents: [verify_policy, issue_refund] });
"#,
        )
        .unwrap();
        let r_ts = VerificationEngine::verify_repo(ts_dir.path(), &spec, None, None);
        assert_eq!(r_ts.framework, "adk_ts");
        assert!(r_ts.violated.is_empty(), "ts violated: {:?}", r_ts.violated);

        // ADK Java
        let java_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            java_dir.path().join("Agent.java"),
            r#"
import com.google.adk.agents.SequentialAgent;
class Agent {
  void build() {
    SequentialAgent.builder().subAgents(List.of(verify_policy, issue_refund)).build();
  }
}
"#,
        )
        .unwrap();
        let r_java = VerificationEngine::verify_repo(java_dir.path(), &spec, None, None);
        assert_eq!(r_java.framework, "adk_java");
        assert!(r_java.violated.is_empty(), "java violated: {:?}", r_java.violated);

        // LangChain Tier A TCB boundary check
        let lc_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(lc_dir.path().join("trusted")).unwrap();
        std::fs::write(lc_dir.path().join("requirements.txt"), "langchain==0.3.0\n").unwrap();
        std::fs::write(
            lc_dir.path().join("trusted/guard.py"),
            "import langchain\ndef check(): return True\n",
        )
        .unwrap();
        let lc_spec = InvariantSpec::from_yaml_str(
            r#"
schema_version: "1.0"
policy_name: "lc-tier-a"
boundaries:
  - name: "tcb"
    protected_paths: ["trusted/**"]
    forbid_imports_matching: ["langchain*"]
"#,
        )
        .unwrap();
        let r_lc = VerificationEngine::verify_repo(lc_dir.path(), &lc_spec, None, None);
        assert_eq!(r_lc.framework, "langchain_py");
        assert_eq!(r_lc.status, VerificationStatus::Violated);
        assert_eq!(r_lc.boundary_violations.len(), 1);
    }
}
