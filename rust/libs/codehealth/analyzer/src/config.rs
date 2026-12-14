use anyhow::{Context, Result};
use hmac::{Hmac, Mac};
use platform_sinks::SinkConfig;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScopeConfig {
    #[serde(default = "default_scope_mode")]
    pub mode: String,
    #[serde(default)]
    pub include_globs: Vec<String>,
    #[serde(default)]
    pub exclude_globs: Vec<String>,
}

fn default_scope_mode() -> String {
    "full_repo_agg".to_string()
}

impl Default for ScopeConfig {
    fn default() -> Self {
        Self {
            mode: default_scope_mode(),
            include_globs: Vec::new(),
            exclude_globs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IdentityMode {
    #[default]
    LocalPart,
    Hashed,
    Disabled,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdentityConfig {
    #[serde(default)]
    pub org_domains: Vec<String>,
    #[serde(default)]
    pub mode: IdentityMode,
    #[serde(default = "default_hash_salt_env")]
    pub hash_salt_env: String,
    #[serde(default)]
    pub my_commit_emails: Vec<String>,
    #[serde(default)]
    pub my_user_id: Option<String>,
}

fn default_hash_salt_env() -> String {
    "CODEHEALTH_IDENTITY_SALT".to_string()
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            org_domains: Vec::new(),
            mode: IdentityMode::LocalPart,
            hash_salt_env: default_hash_salt_env(),
            my_commit_emails: Vec::new(),
            my_user_id: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentStackConfig {
    #[serde(default)]
    pub spec_path: Option<String>,
    #[serde(default)]
    pub blueprint_globs: Vec<String>,
    #[serde(default)]
    pub trace_globs: Vec<String>,
    #[serde(default)]
    pub require_agent_proofs: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CodeHealthConfig {
    pub project_id: String,
    #[serde(default = "default_repo_slot")]
    pub repo_slot: String,
    #[serde(default)]
    pub scope: ScopeConfig,
    #[serde(default)]
    pub identity: IdentityConfig,
    #[serde(default)]
    pub agent_stack: AgentStackConfig,
    #[serde(default)]
    pub sink: Option<SinkConfig>,
}

fn default_repo_slot() -> String {
    "main".to_string()
}

impl CodeHealthConfig {
    pub fn default_for_repo(repo_root: &Path) -> Self {
        let dir_name = repo_root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("project");
        Self {
            project_id: sanitize_slug(dir_name),
            repo_slot: default_repo_slot(),
            scope: ScopeConfig::default(),
            identity: IdentityConfig::default(),
            agent_stack: AgentStackConfig::default(),
            sink: None,
        }
    }
}

const SLUG_PUNCT: &[char] = &['_', '-'];
const USER_ID_PUNCT: &[char] = &['.', '_', '-'];

fn is_slug_char(ch: char, allowed_punct: &[char]) -> bool {
    ch.is_ascii_alphanumeric() || allowed_punct.contains(&ch)
}

fn collapse_slug_chars(raw: &str, allowed_punct: &[char]) -> String {
    let mut out = String::new();
    for ch in raw.to_ascii_lowercase().chars() {
        if is_slug_char(ch, allowed_punct) {
            out.push(ch);
            continue;
        }
        if !out.is_empty() && !out.ends_with('_') {
            out.push('_');
        }
    }
    let mut s = out.trim_matches(allowed_punct).to_string();
    s.truncate(128);
    s
}

/// Sanitizes an arbitrary identifier into a schema-valid slug matching `^[a-z0-9][a-z0-9_-]{0,127}$`.
pub fn sanitize_slug(raw: &str) -> String {
    let s = collapse_slug_chars(raw, SLUG_PUNCT);
    if s.is_empty() {
        "project".to_string()
    } else {
        s
    }
}

/// Sanitizes a contributor user_id into a bare slug matching `^[a-z0-9][a-z0-9._-]{0,127}$`.
fn sanitize_user_id(raw: &str) -> Option<String> {
    let s = collapse_slug_chars(raw, USER_ID_PUNCT);
    let starts_alnum = s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric);
    if starts_alnum { Some(s) } else { None }
}

/// Returns `<repo_root>/.codehealth/config.yaml`.
pub fn config_path(repo_root: &Path) -> PathBuf {
    repo_root.join(".codehealth").join("config.yaml")
}

/// Loads `.codehealth/config.yaml`, or returns sensible repo defaults when absent.
pub fn load_or_default(repo_root: &Path) -> Result<CodeHealthConfig> {
    let path = config_path(repo_root);
    if !path.exists() {
        return Ok(CodeHealthConfig::default_for_repo(repo_root));
    }
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let mut cfg: CodeHealthConfig = serde_yaml::from_str(&raw)
        .with_context(|| format!("failed to parse {}", path.display()))?;
    cfg.project_id = sanitize_slug(&cfg.project_id);
    cfg.repo_slot = sanitize_slug(&cfg.repo_slot);
    if !matches!(
        cfg.scope.mode.as_str(),
        "scoped_paths_only" | "full_repo_agg"
    ) {
        cfg.scope.mode = if cfg.scope.include_globs.is_empty() {
            "full_repo_agg".to_string()
        } else {
            "scoped_paths_only".to_string()
        };
    }
    Ok(cfg)
}

/// Saves `config` to `<repo_root>/.codehealth/config.yaml`.
pub fn save(repo_root: &Path, config: &CodeHealthConfig) -> Result<PathBuf> {
    let path = config_path(repo_root);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let yaml = serde_yaml::to_string(config).context("failed to serialize CodeHealthConfig")?;
    std::fs::write(&path, yaml)
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(path)
}

fn insert_domain(domains: &mut BTreeSet<String>, raw: &str) {
    let cleaned = raw.trim().trim_start_matches('@').to_ascii_lowercase();
    if !cleaned.is_empty() {
        domains.insert(cleaned);
    }
}

/// Collects effective org domains from `IdentityConfig` plus `CODEHEALTH_ORG_DOMAINS` env var.
pub fn effective_org_domains(cfg: &IdentityConfig) -> BTreeSet<String> {
    let mut domains = BTreeSet::new();
    for d in &cfg.org_domains {
        insert_domain(&mut domains, d);
    }
    if let Ok(env_val) = std::env::var("CODEHEALTH_ORG_DOMAINS") {
        for part in env_val.split([',', ';', ' ']) {
            insert_domain(&mut domains, part);
        }
    }
    domains
}

fn is_configured_self_email(cleaned_email: &str, cfg: &IdentityConfig) -> bool {
    cfg.my_commit_emails
        .iter()
        .any(|m| m.trim().eq_ignore_ascii_case(cleaned_email))
}

fn format_self_user_id(uid: &str, cfg: &IdentityConfig) -> Option<String> {
    let base = sanitize_user_id(uid)?;
    if cfg.mode == IdentityMode::Disabled {
        return None;
    }
    if cfg.mode == IdentityMode::Hashed {
        return Some(hash_identifier(&base, &cfg.hash_salt_env));
    }
    Some(base)
}

fn split_email_parts(cleaned: &str) -> Option<(&str, &str)> {
    let (local_part, domain) = cleaned.split_once('@')?;
    let local_part = local_part.trim();
    let domain = domain.trim();
    if local_part.is_empty() || domain.is_empty() {
        return None;
    }
    Some((local_part, domain))
}

/// Normalizes a commit email into a bare org-scoped `user_id` slug (never a raw email),
/// returning `None` when identity mode is `Disabled` or the email is outside configured org domains.
pub fn normalize_contributor_id(email: &str, cfg: &IdentityConfig) -> Option<String> {
    if cfg.mode == IdentityMode::Disabled {
        return None;
    }
    let cleaned = email.trim().to_ascii_lowercase();
    if cleaned.is_empty() {
        return None;
    }

    let is_my_email = is_configured_self_email(&cleaned, cfg);
    if let Some(uid) = cfg.my_user_id.as_deref().filter(|_| is_my_email) {
        return format_self_user_id(uid, cfg);
    }

    let (local_part, domain) = split_email_parts(&cleaned)?;
    let domains = effective_org_domains(cfg);
    if !is_my_email && !domains.contains(domain) {
        return None;
    }

    if cfg.mode == IdentityMode::Hashed {
        return Some(hash_identifier(&cleaned, &cfg.hash_salt_env));
    }
    // Strip `+tag` suffix from local part for consistent attribution
    let stripped_local = local_part.split('+').next().unwrap_or(local_part);
    sanitize_user_id(stripped_local)
}

fn hash_identifier(value: &str, salt_env: &str) -> String {
    let salt = if salt_env.trim().is_empty() {
        "codehealth-default-salt".to_string()
    } else {
        std::env::var(salt_env).unwrap_or_else(|_| "codehealth-default-salt".to_string())
    };
    let mut mac =
        HmacSha256::new_from_slice(salt.as_bytes()).expect("HMAC accepts any key size");
    mac.update(value.as_bytes());
    let digest = hex::encode(mac.finalize().into_bytes());
    format!("u_{}", &digest[..16])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_org_emails_and_filters_external() {
        let cfg = IdentityConfig {
            org_domains: vec!["acme.io".into()],
            mode: IdentityMode::LocalPart,
            ..Default::default()
        };
        assert_eq!(
            normalize_contributor_id("Alice+dev@acme.io", &cfg).as_deref(),
            Some("alice")
        );
        assert_eq!(normalize_contributor_id("bob@gmail.com", &cfg), None);

        let hashed = IdentityConfig {
            org_domains: vec!["acme.io".into()],
            mode: IdentityMode::Hashed,
            ..Default::default()
        };
        let id = normalize_contributor_id("alice@acme.io", &hashed).unwrap();
        assert!(id.starts_with("u_"));
        assert!(!id.contains('@'));

        let disabled = IdentityConfig {
            org_domains: vec!["acme.io".into()],
            mode: IdentityMode::Disabled,
            ..Default::default()
        };
        assert_eq!(normalize_contributor_id("alice@acme.io", &disabled), None);
    }

    #[test]
    fn saves_and_loads_config_yaml() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = CodeHealthConfig::default_for_repo(dir.path());
        save(dir.path(), &cfg).unwrap();
        let loaded = load_or_default(dir.path()).unwrap();
        assert_eq!(loaded, cfg);
    }
}
