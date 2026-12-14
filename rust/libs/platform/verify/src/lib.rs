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
use receipt::{VerificationReceipt, VerificationStatus, ViolatedClaim};
use sha2::{Digest, Sha256};
use spec::InvariantSpec;
use std::path::Path;
use trace_conformance::check_trace_conformance;
use z3_solver::verify_petri_net;

pub const VERIFIER_VERSION: &str = "0.1.0";

pub struct VerificationEngine;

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

        // 1. Tier A: Unscoped transitive TCB import & call-expression boundary audit
        let owned_edges;
        let edges = match precomputed_edges {
            Some(e) => e,
            None => {
                owned_edges = scan_repo_module_edges(repo_root);
                &owned_edges
            }
        };
        let boundary_violations = audit_boundaries(&spec.boundaries, edges);

        // 2. Tier B: Graph extraction -> Shared Petri IR -> Embedded Z3 proofs
        let mut proven = Vec::new();
        let mut violated = Vec::new();
        let mut assumed = spec.assumptions.clone();
        let mut unverified = Vec::new();
        let mut taint_flags = Vec::new();
        let mut trace_conformance_passed: Option<bool> = None;

        if matches!(detected.framework.as_str(), "langchain_py" | "langchain_ts") {
            if !spec.boundaries.is_empty() && boundary_violations.is_empty() {
                proven.push(receipt::ProvenClaim {
                    claim: "tcb_boundary_isolation".into(),
                    solver: z3_ffi::z3_version_string(),
                    method: "static_dsm".into(),
                    scope: format!("{} boundary rule(s) (Tier A)", spec.boundaries.len()),
                });
            }
        } else if let Some(ir) = extract_repo_ir(repo_root, &detected.framework, spec) {
            if !spec.boundaries.is_empty() && boundary_violations.is_empty() {
                proven.push(receipt::ProvenClaim {
                    claim: "tcb_boundary_isolation".into(),
                    solver: z3_ffi::z3_version_string(),
                    method: "static_dsm".into(),
                    scope: format!("{} boundary rule(s)", spec.boundaries.len()),
                });
            }

            let solver_rep = verify_petri_net(&ir, &spec.control_flow);
            proven.extend(solver_rep.proven);
            violated.extend(solver_rep.violated);
            unverified.extend(ir.unverified_notes.clone());
            unverified.extend(solver_rep.unverified);
            assumed.extend(ir.assumed_notes.clone());
            assumed.extend(solver_rep.assumed);
            taint_flags.extend(ir.taint_flags.clone());

            // 3. Runtime trace conformance (required to clear "unexecuted_model" taint on non-Petri runtimes)
            let tc = check_trace_conformance(
                repo_root,
                &spec.trace_conformance.trace_globs,
                &ir,
            );
            if tc.files_checked > 0 {
                trace_conformance_passed = Some(tc.passed);
                if !tc.passed {
                    for f in tc.failures {
                        violated.push(ViolatedClaim {
                            claim: "trace_conformance".into(),
                            reason: f,
                            counterexample_trace: vec![],
                        });
                    }
                }
            } else if !ir.executable_runtime {
                push_unique(&mut taint_flags, "unexecuted_model");
                if spec.trace_conformance.require_conformance {
                    violated.push(ViolatedClaim {
                        claim: "trace_conformance_required".into(),
                        reason: "require_conformance is true but no trace files matched trace_globs"
                            .into(),
                        counterexample_trace: vec![],
                    });
                }
            }
        } else {
            if !spec.boundaries.is_empty() && boundary_violations.is_empty() {
                proven.push(receipt::ProvenClaim {
                    claim: "tcb_boundary_isolation".into(),
                    solver: z3_ffi::z3_version_string(),
                    method: "static_dsm".into(),
                    scope: format!("{} boundary rule(s)", spec.boundaries.len()),
                });
            }
            if !spec.control_flow.loops.is_empty() || !spec.control_flow.side_effects.is_empty() {
                unverified.push(
                    "no workflow graph (StateGraph / ADK workflow / Petri YAML) discovered in repo"
                        .to_string(),
                );
            }
        }

        // 4. Fail-closed negative mutant suite
        let mutant_rep = run_mutant_suite(repo_root, spec);
        let guard_mutation_score_pct = mutant_rep.mutation_score_pct();
        if spec.mutants.require_all_rejected && !mutant_rep.survived.is_empty() {
            for survived in mutant_rep.survived {
                violated.push(ViolatedClaim {
                    claim: format!("mutant_survived:{survived}"),
                    reason: format!(
                        "fail-closed negative mutant '{survived}' passed verification instead of being rejected"
                    ),
                    counterexample_trace: vec![survived],
                });
            }
        }

        dedup_vec(&mut assumed);
        dedup_vec(&mut unverified);
        dedup_vec(&mut taint_flags);

        let tainted = !taint_flags.is_empty();
        let status = if !violated.is_empty() || !boundary_violations.is_empty() {
            VerificationStatus::Violated
        } else if tainted {
            VerificationStatus::Tainted
        } else if proven.is_empty() && unverified.is_empty() {
            VerificationStatus::Skipped
        } else if !assumed.is_empty() {
            VerificationStatus::ProvenWithAssumptions
        } else {
            VerificationStatus::Proven
        };

        VerificationReceipt {
            schema_version: "1.0".to_string(),
            policy_name: spec.policy_name.clone(),
            commit_sha: commit,
            framework: detected.framework,
            framework_version: detected.version,
            verifier_version: VERIFIER_VERSION.to_string(),
            status,
            tainted,
            proven,
            violated,
            assumed,
            unverified,
            taint_flags,
            boundary_violations,
            guard_mutation_score_pct,
            trace_conformance_passed,
        }
    }

    /// Computes a composite SHA-256 cache key over the spec YAML, all participating source files,
    /// mutants, and runtime trace files.
    pub fn compute_composite_cache_key(repo_root: &Path, spec_bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(VERIFIER_VERSION.as_bytes());
        hasher.update(b"\0spec\0");
        hasher.update(spec_bytes);

        let mut files = Vec::new();
        for entry in walkdir::WalkDir::new(repo_root)
            .into_iter()
            .filter_entry(|e| {
                let name = e.file_name().to_string_lossy();
                !matches!(name.as_ref(), ".git" | "node_modules" | "target" | ".venv" | "dist")
            })
            .flatten()
        {
            if entry.file_type().is_file() {
                if let Ok(rel) = entry.path().strip_prefix(repo_root) {
                    let s = rel.to_string_lossy().replace('\\', "/");
                    if !s.starts_with(".codehealth/cache/")
                        && !s.ends_with("agent-verification-receipt.json")
                        && !s.ends_with("local-audit.json")
                        && !s.ends_with("CODEHEALTH_LOCAL.md")
                    {
                        files.push((s, entry.path().to_path_buf()));
                    }
                }
            }
        }
        files.sort_by(|a, b| a.0.cmp(&b.0));
        for (rel, path) in files {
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
