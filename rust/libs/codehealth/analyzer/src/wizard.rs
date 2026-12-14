use crate::config::{
    self, AgentStackConfig, CodeHealthConfig, IdentityConfig, IdentityMode, ScopeConfig,
    sanitize_slug,
};
use crate::discovery::ensure_git_info_exclude;
use anyhow::Result;
use platform_sinks::SinkConfig;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct InitConfigParams {
    pub project_id: String,
    pub repo_slot: String,
    pub org_domains: Vec<String>,
    pub identity_mode: IdentityMode,
    pub scope_mode: Option<String>,
    pub include_globs: Vec<String>,
    pub exclude_globs: Vec<String>,
    pub spec_path: Option<String>,
    pub require_agent_proofs: bool,
    pub sink: Option<SinkConfig>,
}

impl Default for InitConfigParams {
    fn default() -> Self {
        Self {
            project_id: "project".into(),
            repo_slot: "main".into(),
            org_domains: Vec::new(),
            identity_mode: IdentityMode::LocalPart,
            scope_mode: None,
            include_globs: Vec::new(),
            exclude_globs: Vec::new(),
            spec_path: None,
            require_agent_proofs: false,
            sink: None,
        }
    }
}

/// Initializes `.codehealth/config.yaml` and ensures `.codehealth/` is excluded in `.git/info/exclude`.
pub fn init_config(repo_root: &Path, params: InitConfigParams) -> Result<PathBuf> {
    let scope_mode = params.scope_mode.unwrap_or_else(|| {
        if params.include_globs.is_empty() {
            "full_repo_agg".to_string()
        } else {
            "scoped_paths_only".to_string()
        }
    });

    let cfg = CodeHealthConfig {
        project_id: sanitize_slug(&params.project_id),
        repo_slot: sanitize_slug(&params.repo_slot),
        scope: ScopeConfig {
            mode: scope_mode,
            include_globs: params.include_globs,
            exclude_globs: params.exclude_globs,
        },
        identity: IdentityConfig {
            org_domains: params.org_domains,
            mode: params.identity_mode,
            ..Default::default()
        },
        agent_stack: AgentStackConfig {
            spec_path: params.spec_path,
            require_agent_proofs: params.require_agent_proofs,
            ..Default::default()
        },
        sink: params.sink,
    };

    let saved = config::save(repo_root, &cfg)?;
    let _ = ensure_git_info_exclude(repo_root);
    Ok(saved)
}
