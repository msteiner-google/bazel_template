use crate::ast_engine::FileAnalysis;
use crate::config::{IdentityConfig, normalize_contributor_id};
use crate::discovery::is_test_file;
use chrono::{DateTime, Datelike, Duration, Utc};
use codehealth_schema::OrgContributor;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HotspotEntry {
    pub path: String,
    pub commits_90d: usize,
    pub sloc: usize,
    pub max_ccog: usize,
    pub score: f64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct GitMiningResult {
    pub move_to_add_ratio: f64,
    pub short_term_churn_14d_pct: f64,
    pub red_hotspot_count: usize,
    pub red_hotspot_sloc_pct: f64,
    pub hotspots: Vec<HotspotEntry>,
    pub temporal_coupling_pct: f64,
    pub ai_authored_commit_pct: f64,
    pub p50_change_size_loc: i64,
    pub large_change_pct: f64,
    pub test_cochange_pct: f64,
    pub top1_author_share_90d_pct: f64,
    pub contributors: Vec<OrgContributor>,
    pub head_sha: Option<String>,
}

struct ParsedCommit {
    timestamp: DateTime<Utc>,
    author_email: String,
    message: String,
    files: Vec<CommitFileStat>,
}

struct CommitFileStat {
    path: String,
    added: usize,
    deleted: usize,
    is_rename: bool,
}

/// Returns the current `HEAD` commit SHA, or `None` if not a git repo or no commits exist.
pub fn git_head_sha(repo_root: &Path) -> Option<String> {
    let output = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo_root)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let sha = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if sha.is_empty() { None } else { Some(sha) }
}

/// Returns whether `repo_root` is inside a git repository.
pub fn is_git_repo(repo_root: &Path) -> bool {
    Command::new("git")
        .args(["rev-parse", "--is-inside-work-tree"])
        .current_dir(repo_root)
        .output()
        .ok()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Stage 3: Mines 90-day git history (first-parent) for M4/M5/M6/M8/M14 metrics and
/// full history for org-scoped contributor `active_weeks` (strictly sorted ISO Mondays).
pub fn mine_git_history(
    repo_root: &Path,
    analyses: &[FileAnalysis],
    identity_cfg: &IdentityConfig,
) -> GitMiningResult {
    let head_sha = git_head_sha(repo_root);
    if head_sha.is_none() {
        return GitMiningResult::default();
    }

    let commits_90d = parse_90d_commits(repo_root);
    let contributors = extract_full_history_contributors(repo_root, identity_cfg);

    let mut result = GitMiningResult {
        contributors,
        head_sha,
        ..Default::default()
    };

    if commits_90d.is_empty() {
        return result;
    }

    let now = Utc::now();
    let cutoff_14d = now - Duration::days(14);
    let total_sloc: usize = analyses.iter().filter(|a| !a.is_test).map(|a| a.sloc).sum();
    let analysis_by_path: HashMap<&str, &FileAnalysis> =
        analyses.iter().map(|a| (a.path.as_str(), a)).collect();

    let mut total_added = 0usize;
    let mut total_moved = 0usize;
    let mut churn_14d_lines = 0usize;
    let mut file_commits: HashMap<String, usize> = HashMap::new();
    let mut pair_cochanges: HashMap<(String, String), usize> = HashMap::new();
    let mut author_counts: HashMap<String, usize> = HashMap::new();
    let mut ai_commits = 0usize;
    let mut prod_change_sizes: Vec<usize> = Vec::new();
    let mut prod_commits_with_tests = 0usize;
    let mut prod_commits_total = 0usize;

    for c in &commits_90d {
        *author_counts.entry(c.author_email.clone()).or_insert(0) += 1;
        if is_ai_authored_message(&c.message) {
            ai_commits += 1;
        }

        let mut commit_prod_loc = 0usize;
        let mut touched_prod = false;
        let mut touched_test = false;
        let mut commit_prod_files: Vec<String> = Vec::new();

        for f in &c.files {
            total_added += f.added;
            if f.is_rename {
                total_moved += f.added.max(1);
            } else if f.deleted > 0 && f.added > 0 {
                // Approximate refactored/moved lines within the file
                total_moved += f.added.min(f.deleted) / 2;
            }

            if c.timestamp >= cutoff_14d {
                churn_14d_lines += f.added + f.deleted;
            }

            if is_lockfile(&f.path) {
                continue;
            }

            if is_test_file(&f.path) {
                touched_test = true;
            } else {
                touched_prod = true;
                commit_prod_loc += f.added + f.deleted;
                *file_commits.entry(f.path.clone()).or_insert(0) += 1;
                commit_prod_files.push(f.path.clone());
            }
        }

        if touched_prod {
            prod_commits_total += 1;
            prod_change_sizes.push(commit_prod_loc);
            if touched_test {
                prod_commits_with_tests += 1;
            }
        }

        // Temporal coupling pairs (cap per-commit file set at 30 to skip giant repo-wide reformats)
        if commit_prod_files.len() >= 2 && commit_prod_files.len() <= 30 {
            commit_prod_files.sort();
            commit_prod_files.dedup();
            for i in 0..commit_prod_files.len() {
                for j in (i + 1)..commit_prod_files.len() {
                    let pair = (commit_prod_files[i].clone(), commit_prod_files[j].clone());
                    *pair_cochanges.entry(pair).or_insert(0) += 1;
                }
            }
        }
    }

    let n_commits = commits_90d.len();
    result.move_to_add_ratio = if total_added == 0 {
        0.0
    } else {
        (total_moved as f64 / total_added as f64).max(0.0)
    };
    result.short_term_churn_14d_pct = if total_sloc == 0 {
        0.0
    } else {
        ((churn_14d_lines as f64 / total_sloc as f64) * 100.0).clamp(0.0, 100.0)
    };
    result.ai_authored_commit_pct =
        ((ai_commits as f64 / n_commits as f64) * 100.0).clamp(0.0, 100.0);

    // M6: Red Hotspots (high commit frequency * high cognitive complexity)
    let mut hotspots: Vec<HotspotEntry> = Vec::new();
    let mut red_sloc = 0usize;
    let mut red_count = 0usize;
    for (path, commits) in &file_commits {
        if let Some(a) = analysis_by_path.get(path.as_str()) {
            let max_ccog = a.functions.iter().map(|f| f.ccog).max().unwrap_or(0);
            let score = (*commits as f64) * (1.0 + max_ccog as f64) * ((a.sloc as f64).ln_1p());
            let is_red = *commits >= 3 && max_ccog >= 15;
            if is_red {
                red_count += 1;
                red_sloc += a.sloc;
            }
            hotspots.push(HotspotEntry {
                path: path.clone(),
                commits_90d: *commits,
                sloc: a.sloc,
                max_ccog,
                score,
            });
        }
    }
    hotspots.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    hotspots.truncate(15);

    result.red_hotspot_count = red_count;
    result.red_hotspot_sloc_pct = if total_sloc == 0 {
        0.0
    } else {
        ((red_sloc as f64 / total_sloc as f64) * 100.0).clamp(0.0, 100.0)
    };
    result.hotspots = hotspots;

    // M8: Temporal Coupling
    let active_pairs = pair_cochanges.len();
    let strongly_coupled = pair_cochanges
        .iter()
        .filter(|((a, b), count)| {
            let ca = file_commits.get(a).copied().unwrap_or(1);
            let cb = file_commits.get(b).copied().unwrap_or(1);
            let min_c = ca.min(cb).max(1);
            **count >= 3 && (**count as f64 / min_c as f64) >= 0.5
        })
        .count();
    result.temporal_coupling_pct = if active_pairs == 0 {
        0.0
    } else {
        ((strongly_coupled as f64 / active_pairs as f64) * 100.0).clamp(0.0, 100.0)
    };

    // M14: Change size & test co-change & top-1 author share
    if !prod_change_sizes.is_empty() {
        prod_change_sizes.sort_unstable();
        let mid = prod_change_sizes.len() / 2;
        result.p50_change_size_loc = prod_change_sizes[mid] as i64;
        let large = prod_change_sizes.iter().filter(|&&loc| loc > 800).count();
        result.large_change_pct =
            ((large as f64 / prod_change_sizes.len() as f64) * 100.0).clamp(0.0, 100.0);
    }
    result.test_cochange_pct = if prod_commits_total == 0 {
        0.0
    } else {
        ((prod_commits_with_tests as f64 / prod_commits_total as f64) * 100.0).clamp(0.0, 100.0)
    };
    let top1 = author_counts.values().copied().max().unwrap_or(0);
    result.top1_author_share_90d_pct =
        ((top1 as f64 / n_commits as f64) * 100.0).clamp(0.0, 100.0);

    result
}

fn parse_90d_commits(repo_root: &Path) -> Vec<ParsedCommit> {
    let output = Command::new("git")
        .args([
            "log",
            "--first-parent",
            "--since=90.days.ago",
            "-M",
            "--numstat",
            "--format=__CH_COMMIT__%x00%aI%x00%ae%x00%B%x00__CH_ENDMSG__",
        ])
        .current_dir(repo_root)
        .output();
    let Ok(output) = output else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }

    let raw = String::from_utf8_lossy(&output.stdout);
    let mut commits = Vec::new();

    for chunk in raw.split("__CH_COMMIT__\0").skip(1) {
        let Some((header_and_msg, numstat_part)) = chunk.split_once("\0__CH_ENDMSG__") else {
            continue;
        };
        let mut fields = header_and_msg.splitn(3, '\0');
        let ts_str = fields.next().unwrap_or("").trim();
        let author_email = fields.next().unwrap_or("").trim().to_ascii_lowercase();
        let message = fields.next().unwrap_or("").to_string();

        let Ok(dt) = DateTime::parse_from_rfc3339(ts_str) else {
            continue;
        };

        let mut files = Vec::new();
        for line in numstat_part.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() < 3 {
                continue;
            }
            let added = parts[0].trim().parse::<usize>().unwrap_or(0);
            let deleted = parts[1].trim().parse::<usize>().unwrap_or(0);
            let raw_path = parts[2].trim();
            let is_rename = raw_path.contains("=>");
            let clean_path = normalize_rename_path(raw_path);
            files.push(CommitFileStat {
                path: clean_path,
                added,
                deleted,
                is_rename,
            });
        }

        commits.push(ParsedCommit {
            timestamp: dt.with_timezone(&Utc),
            author_email,
            message,
            files,
        });
    }

    commits
}

fn normalize_rename_path(raw: &str) -> String {
    if !raw.contains("=>") {
        return raw.replace('\\', "/");
    }
    // Handle `dir/{old.py => new.py}` or `old.py => new.py`
    if let (Some(l), Some(r)) = (raw.find('{'), raw.find('}')) {
        if r > l {
            let prefix = &raw[..l];
            let suffix = &raw[r + 1..];
            let inner = &raw[l + 1..r];
            let new_part = inner.split("=>").nth(1).unwrap_or(inner).trim();
            return format!("{prefix}{new_part}{suffix}")
                .replace("//", "/")
                .replace('\\', "/");
        }
    }
    raw.split("=>")
        .nth(1)
        .unwrap_or(raw)
        .trim()
        .replace('\\', "/")
}

fn extract_full_history_contributors(
    repo_root: &Path,
    identity_cfg: &IdentityConfig,
) -> Vec<OrgContributor> {
    if identity_cfg.mode == crate::config::IdentityMode::Disabled {
        return Vec::new();
    }

    let output = Command::new("git")
        .args(["log", "--first-parent", "--format=%aI%x00%ae"])
        .current_dir(repo_root)
        .output();
    let Ok(output) = output else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }

    let mut by_user: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let raw = String::from_utf8_lossy(&output.stdout);
    for line in raw.lines() {
        let Some((ts, email)) = line.split_once('\0') else {
            continue;
        };
        let Some(user_id) = normalize_contributor_id(email, identity_cfg) else {
            continue;
        };
        if let Ok(dt) = DateTime::parse_from_rfc3339(ts.trim()) {
            let date = dt.date_naive();
            let days_from_mon = date.weekday().num_days_from_monday() as i64;
            let monday = date - Duration::days(days_from_mon);
            by_user
                .entry(user_id)
                .or_default()
                .insert(monday.format("%Y-%m-%d").to_string());
        }
    }

    by_user
        .into_iter()
        .map(|(user_id, weeks)| OrgContributor {
            user_id,
            active_weeks: weeks.into_iter().collect(),
        })
        .collect()
}

fn is_ai_authored_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("generated with ")
        || lower.contains("ai-generated")
        || (lower.contains("co-authored-by:")
            && (lower.contains("claude")
                || lower.contains("gemini")
                || lower.contains("copilot")
                || lower.contains("codex")
                || lower.contains("cursor")
                || lower.contains("openai")
                || lower.contains("anthropic")
                || lower.contains("[bot]")))
}

fn is_lockfile(path: &str) -> bool {
    let name = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    matches!(
        name,
        "Cargo.lock"
            | "pnpm-lock.yaml"
            | "package-lock.json"
            | "yarn.lock"
            | "uv.lock"
            | "poetry.lock"
            | "requirements_lock.txt"
            | "go.sum"
            | "Gemfile.lock"
    )
}
