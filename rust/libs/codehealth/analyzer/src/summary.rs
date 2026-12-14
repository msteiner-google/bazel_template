use crate::git_mining::git_head_sha;
use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AiSummary {
    pub head_sha: String,
    #[serde(default)]
    pub short_summary: Option<String>,
    #[serde(default)]
    pub findings_summary: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandoffOverride {
    pub head_sha: String,
    pub enabled: bool,
    pub rationale: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct SummaryStore {
    #[serde(default)]
    summary: Option<AiSummary>,
    #[serde(default)]
    handoff_override: Option<HandoffOverride>,
}

pub fn summary_path(repo_root: &Path) -> PathBuf {
    repo_root.join(".codehealth").join("ai-summary.json")
}

fn current_head_token(repo_root: &Path) -> String {
    git_head_sha(repo_root).unwrap_or_else(|| "no-git".to_string())
}

fn read_store(repo_root: &Path) -> SummaryStore {
    let path = summary_path(repo_root);
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn write_store(repo_root: &Path, store: &SummaryStore) -> Result<()> {
    let path = summary_path(repo_root);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let body = serde_json::to_string_pretty(store).context("serialize summary store")?;
    std::fs::write(&path, body).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

/// Stamps an AI-authored summary onto the current `HEAD` commit in `.codehealth/ai-summary.json`.
pub fn set_summary(
    repo_root: &Path,
    short_summary: Option<String>,
    findings_summary: Option<String>,
) -> Result<AiSummary> {
    if let Some(s) = &short_summary {
        if s.chars().count() > 280 {
            bail!("short_summary exceeds 280 characters");
        }
    }
    if let Some(f) = &findings_summary {
        if f.chars().count() > 8192 {
            bail!("findings_summary exceeds 8192 characters");
        }
    }
    let summary = AiSummary {
        head_sha: current_head_token(repo_root),
        short_summary,
        findings_summary,
        updated_at: Utc::now().to_rfc3339(),
    };
    let mut store = read_store(repo_root);
    store.summary = Some(summary.clone());
    write_store(repo_root, &store)?;
    Ok(summary)
}

/// Loads `.codehealth/ai-summary.json` only if its stamped `head_sha` matches the repo's current `HEAD`.
pub fn load_summary_for_head(repo_root: &Path) -> Option<AiSummary> {
    let head = current_head_token(repo_root);
    let store = read_store(repo_root);
    store.summary.filter(|s| s.head_sha == head)
}

/// Sets a rationale-backed Handoff Readiness Gate override stamped to the current `HEAD`.
pub fn set_handoff_override(repo_root: &Path, rationale: String) -> Result<HandoffOverride> {
    let trimmed = rationale.trim().to_string();
    if trimmed.is_empty() {
        bail!("handoff override rationale must not be empty");
    }
    if trimmed.chars().count() > 1024 {
        bail!("handoff override rationale exceeds 1024 characters");
    }
    let ov = HandoffOverride {
        head_sha: current_head_token(repo_root),
        enabled: true,
        rationale: trimmed,
        updated_at: Utc::now().to_rfc3339(),
    };
    let mut store = read_store(repo_root);
    store.handoff_override = Some(ov.clone());
    write_store(repo_root, &store)?;
    Ok(ov)
}

/// Clears any stored Handoff Readiness Gate override.
pub fn clear_handoff_override(repo_root: &Path) -> Result<()> {
    let mut store = read_store(repo_root);
    store.handoff_override = None;
    write_store(repo_root, &store)?;
    Ok(())
}

/// Loads the active `HandoffOverride` if enabled and stamped to the current `HEAD`.
pub fn load_handoff_override(repo_root: &Path) -> Option<HandoffOverride> {
    let head = current_head_token(repo_root);
    let store = read_store(repo_root);
    store
        .handoff_override
        .filter(|o| o.enabled && o.head_sha == head && !o.rationale.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_and_reloads_summary_and_override_for_head() {
        let dir = tempfile::tempdir().unwrap();
        set_summary(
            dir.path(),
            Some("Clean baseline".into()),
            Some("- No findings".into()),
        )
        .unwrap();
        let loaded = load_summary_for_head(dir.path()).unwrap();
        assert_eq!(loaded.short_summary.as_deref(), Some("Clean baseline"));

        set_handoff_override(dir.path(), "Approved by tech lead for pilot handoff".into()).unwrap();
        let ov = load_handoff_override(dir.path()).unwrap();
        assert!(ov.enabled);
        assert!(ov.rationale.contains("pilot handoff"));
    }
}
