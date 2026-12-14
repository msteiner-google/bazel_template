use crate::discovery::Language;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatementBlock {
    pub text: String,
    pub start_line: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FunctionMetric {
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
    pub sloc: usize,
    pub mccabe: usize,
    pub ccog: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileAnalysis {
    pub path: String,
    pub language: Language,
    pub is_test: bool,
    pub sloc: usize,
    #[serde(default)]
    pub inline_test_sloc: usize,
    pub functions: Vec<FunctionMetric>,
    pub imports: Vec<String>,
    pub defined_symbols: Vec<String>,
    pub referenced_identifiers: Vec<String>,
    pub statement_blocks: Vec<StatementBlock>,
    pub assertions: usize,
    pub satd_count: usize,
    pub agent_stub_count: usize,
    pub agent_defs: usize,
    pub agent_evals: usize,
    pub type_suppressions: usize,
    pub silent_failures: usize,
    pub secrets_count: usize,
}

impl Default for FileAnalysis {
    fn default() -> Self {
        Self {
            path: String::new(),
            language: Language::Other,
            is_test: false,
            sloc: 0,
            inline_test_sloc: 0,
            functions: Vec::new(),
            imports: Vec::new(),
            defined_symbols: Vec::new(),
            referenced_identifiers: Vec::new(),
            statement_blocks: Vec::new(),
            assertions: 0,
            satd_count: 0,
            agent_stub_count: 0,
            agent_defs: 0,
            agent_evals: 0,
            type_suppressions: 0,
            silent_failures: 0,
            secrets_count: 0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct AstAggregateMetrics {
    pub total_sloc: usize,
    pub ccog_high_risk_pct: f64,
    pub ccog_very_high_pct: f64,
    pub unit_size_high_risk_pct: f64,
    pub mccabe_high_risk_pct: f64,
    pub dead_symbol_pct: f64,
    pub assertion_density_100loc: f64,
    pub satd_per_kloc: f64,
    pub agent_stub_count: i64,
    pub agent_eval_coverage_pct: Option<f64>,
    pub type_suppression_per_kloc: Option<f64>,
    pub silent_failure_count: i64,
    pub high_ccog_fn_count: usize,
    pub high_size_fn_count: usize,
    pub total_satd: usize,
}
