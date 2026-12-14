pub mod agent_verify;
pub mod ast_engine;
mod ast_hygiene;
mod ast_imports;
mod ast_inline_tests;
mod ast_metrics;
mod ast_syntax;
pub mod ast_types;
pub mod cache;
pub mod clones;
pub mod config;
pub mod discovery;
pub mod doctor;
pub mod dsm;
pub mod git_mining;
pub mod pipeline;
pub mod report;
pub mod sast;
pub mod scoring;
pub mod summary;
pub mod wizard;

pub use agent_verify::{
    from_proto_receipt, resolve_spec_path, run_agent_verification, to_proto_receipt,
    verify_proto_roundtrip,
};
pub use ast_engine::{
    AstAggregateMetrics, FileAnalysis, FunctionMetric, aggregate_ast_metrics, analyze_files,
    analyze_source, compile_query, language_for, query_source_for,
};
pub use clones::{ClonePair, CloneResult, StatementBlock, compute_clone_density_pct, compute_clones};
pub use config::{
    AgentStackConfig, CodeHealthConfig, IdentityConfig, IdentityMode, ScopeConfig, config_path,
    load_or_default, normalize_contributor_id, sanitize_slug, save,
};
pub use discovery::{
    DiscoveredFile, Language, classify_language, discover_files, ensure_git_info_exclude,
    is_test_file,
};
pub use doctor::{
    AgentVerificationDoctor, DoctorFinding, DoctorReport, render_doctor_report, run_doctor,
};
pub use dsm::{DsmResult, compute_dsm};
pub use git_mining::{GitMiningResult, HotspotEntry, git_head_sha, is_git_repo, mine_git_history};
pub use pipeline::{
    ANALYZER_VERSION, AnalyzeOptions, AnalyzeOutput, run_analyze, run_backfill, run_verify,
};
pub use report::{
    FunctionOffender, LocalAuditReport, PriorityHotspotRow, ReportContext, ReportPaths,
    render_local_markdown, write_reports,
};
pub use sast::{SastAndSupplyChainResult, SecretFinding, parse_monorepo_coverage, scan_secrets_in_text};
pub use scoring::{ScoreInputs, ScoreSummary, compute_scores};
pub use summary::{
    AiSummary, HandoffOverride, clear_handoff_override, load_handoff_override,
    load_summary_for_head, set_handoff_override, set_summary,
};
pub use wizard::{InitConfigParams, init_config};
