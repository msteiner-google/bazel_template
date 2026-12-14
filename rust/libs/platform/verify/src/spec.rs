use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SpecError {
    #[error("failed to read spec file: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid YAML spec: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("spec validation error: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InvariantSpec {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub policy_name: String,
    #[serde(default = "default_framework")]
    pub framework: String,
    #[serde(default)]
    pub boundaries: Vec<BoundaryRule>,
    #[serde(default)]
    pub control_flow: ControlFlowSpec,
    #[serde(default)]
    pub mutants: MutantSpec,
    #[serde(default)]
    pub trace_conformance: TraceConformanceSpec,
    #[serde(default)]
    pub axioms: Vec<AxiomSpec>,
    #[serde(default)]
    pub assumptions: Vec<String>,
}

fn default_schema_version() -> String {
    "1.0".to_string()
}

fn default_framework() -> String {
    "auto".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BoundaryRule {
    pub name: String,
    pub protected_paths: Vec<String>,
    #[serde(default = "default_true")]
    pub check_transitive: bool,
    #[serde(default = "default_true")]
    pub fail_on_unresolved_internal: bool,
    #[serde(default)]
    pub forbid_imports_matching: Vec<String>,
    #[serde(default)]
    pub forbid_calls_matching: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ControlFlowSpec {
    #[serde(default)]
    pub defaults: ControlFlowDefaults,
    #[serde(default)]
    pub loops: Vec<LoopBoundSpec>,
    #[serde(default)]
    pub side_effects: Vec<SideEffectSpec>,
    #[serde(default)]
    pub allow_approximated_nodes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ControlFlowDefaults {
    #[serde(default = "default_true")]
    pub single_turn_in_flight: bool,
    #[serde(default = "default_true")]
    pub require_unknown_route_fallback: bool,
    #[serde(default = "default_true")]
    pub forbid_shared_state_races: bool,
    #[serde(default = "default_true")]
    pub forbid_silent_approximation: bool,
    #[serde(default = "default_true")]
    pub deadlock_free: bool,
}

impl Default for ControlFlowDefaults {
    fn default() -> Self {
        Self {
            single_turn_in_flight: true,
            require_unknown_route_fallback: true,
            forbid_shared_state_races: true,
            forbid_silent_approximation: true,
            deadlock_free: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LoopBoundSpec {
    pub name: String,
    pub target: String,
    pub max_iterations: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SideEffectSpec {
    pub name: String,
    pub tool: String,
    pub max_executions_per_turn: u32,
    #[serde(default)]
    pub preceded_by: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MutantSpec {
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default = "default_true")]
    pub require_all_rejected: bool,
}

impl Default for MutantSpec {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            require_all_rejected: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TraceConformanceSpec {
    #[serde(default)]
    pub trace_globs: Vec<String>,
    #[serde(default)]
    pub require_conformance: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AxiomKind {
    AtMostOnceGuard,
    OpaqueNodeContract,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AxiomSpec {
    pub target: String,
    pub kind: AxiomKind,
    pub mechanism: String,
    #[serde(default)]
    pub verified_by_test: Option<String>,
    #[serde(default)]
    pub writes: Vec<String>,
    #[serde(default)]
    pub routes: Vec<String>,
}

const VALID_FRAMEWORKS: &[&str] = &[
    "auto",
    "adk_python",
    "adk_java",
    "adk_go",
    "adk_ts",
    "langgraph_py",
    "langgraph_ts",
    "langchain_py",
    "langchain_ts",
];

impl InvariantSpec {
    pub fn from_yaml_str(raw: &str) -> Result<Self, SpecError> {
        let spec: Self = serde_yaml::from_str(raw)?;
        spec.validate()?;
        Ok(spec)
    }

    pub fn from_file(path: &Path) -> Result<Self, SpecError> {
        let raw = std::fs::read_to_string(path)?;
        Self::from_yaml_str(&raw)
    }

    pub fn validate(&self) -> Result<(), SpecError> {
        self.validate_header()?;
        self.validate_boundaries()?;
        self.validate_control_flow()
    }

    fn validate_header(&self) -> Result<(), SpecError> {
        if self.schema_version != "1.0" {
            return Err(SpecError::Validation(format!(
                "unsupported schema_version '{}' (expected '1.0')",
                self.schema_version
            )));
        }
        if self.policy_name.trim().is_empty() {
            return Err(SpecError::Validation(
                "policy_name must not be empty".to_string(),
            ));
        }
        if !VALID_FRAMEWORKS.contains(&self.framework.as_str()) {
            return Err(SpecError::Validation(format!(
                "unsupported framework '{}'",
                self.framework
            )));
        }
        Ok(())
    }

    fn validate_boundaries(&self) -> Result<(), SpecError> {
        let has_invalid = self
            .boundaries
            .iter()
            .any(|b| b.name.trim().is_empty() || b.protected_paths.is_empty());
        if has_invalid {
            return Err(SpecError::Validation(
                "boundary rule requires non-empty name and protected_paths".to_string(),
            ));
        }
        Ok(())
    }

    fn validate_control_flow(&self) -> Result<(), SpecError> {
        for l in &self.control_flow.loops {
            if l.max_iterations == 0 {
                return Err(SpecError::Validation(format!(
                    "loop '{}' max_iterations must be >= 1",
                    l.name
                )));
            }
        }
        for s in &self.control_flow.side_effects {
            if s.tool.trim().is_empty() {
                return Err(SpecError::Validation(format!(
                    "side_effect '{}' requires non-empty tool",
                    s.name
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_spec_yaml() {
        let yaml = r#"
schema_version: "1.0"
policy_name: "refund-agent-safety"
framework: "auto"
boundaries:
  - name: "policy_tcb_isolated_from_llm"
    protected_paths: ["policy/**", "trusted/**"]
    forbid_imports_matching: ["agents/**", "google.genai*", "subprocess"]
    forbid_calls_matching: ["__import__", "import()"]
control_flow:
  loops:
    - name: "bounded_clarification_loop"
      target: "clarify_user_intent"
      max_iterations: 3
  side_effects:
    - name: "at_most_one_refund_per_turn"
      tool: "issue_refund"
      max_executions_per_turn: 1
      preceded_by: ["verify_refund_policy", "human_approval"]
axioms:
  - target: "agents/tools/billing.py:issue_refund"
    kind: "at_most_once_guard"
    mechanism: "policy/guards/commit_policy.py:refund_lock"
    verified_by_test: "tests/test_lock.py::test_single_commit"
assumptions:
  - "issue_refund API is idempotent on idempotency_key"
"#;
        let spec = InvariantSpec::from_yaml_str(yaml).expect("valid spec");
        assert_eq!(spec.policy_name, "refund-agent-safety");
        assert_eq!(spec.boundaries.len(), 1);
        assert!(spec.boundaries[0].check_transitive);
        assert!(spec.boundaries[0].fail_on_unresolved_internal);
        assert_eq!(spec.control_flow.loops[0].max_iterations, 3);
        assert_eq!(spec.axioms.len(), 1);
        assert_eq!(spec.axioms[0].kind, AxiomKind::AtMostOnceGuard);
    }

    #[test]
    fn rejects_unknown_yaml_field() {
        let yaml = r#"
schema_version: "1.0"
policy_name: "test"
unexpected_key: true
"#;
        assert!(InvariantSpec::from_yaml_str(yaml).is_err());
    }
}
