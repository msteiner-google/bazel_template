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

const AI_MESSAGE_PHRASES: &[&str] = &["generated with ", "ai-generated"];

const AI_COAUTHOR_TOKENS: &[&str] = &[
    "claude",
    "gemini",
    "copilot",
    "codex",
    "cursor",
    "openai",
    "anthropic",
    "[bot]",
];

const LOCKFILE_NAMES: &[&str] = &[
    "Cargo.lock",
    "pnpm-lock.yaml",
    "package-lock.json",
    "yarn.lock",
    "uv.lock",
    "poetry.lock",
    "requirements_lock.txt",
    "go.sum",
    "Gemfile.lock",
];

#[derive(Default)]
struct CommitWindowStats {
    total_added: usize,
    total_moved: usize,
    churn_14d_lines: usize,
    file_commits: HashMap<String, usize>,
    pair_cochanges: HashMap<(String, String), usize>,
    author_counts: HashMap<String, usize>,
    ai_commits: usize,
    prod_change_sizes: Vec<usize>,
    prod_commits_with_tests: usize,
    prod_commits_total: usize,
}

#[derive(Default)]
struct CommitTouchSummary {
    prod_loc: usize,
    touched_prod: bool,
    touched_test: bool,
    prod_files: Vec<String>,
}

struct HotspotSummary {
    red_count: usize,
    red_sloc: usize,
    hotspots: Vec<HotspotEntry>,
}

fn run_git_stdout(repo_root: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(repo_root)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Returns the current `HEAD` commit SHA, or `None` if not a git repo or no commits exist.
pub fn git_head_sha(repo_root: &Path) -> Option<String> {
    let stdout = run_git_stdout(repo_root, &["rev-parse", "HEAD"])?;
    let sha = stdout.trim().to_string();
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

    let cutoff_14d = Utc::now() - Duration::days(14);
    let stats = accumulate_commits(&commits_90d, cutoff_14d);
    populate_mining_metrics(&mut result, stats, commits_90d.len(), analyses);
    result
}

fn accumulate_commits(commits: &[ParsedCommit], cutoff_14d: DateTime<Utc>) -> CommitWindowStats {
    let mut stats = CommitWindowStats::default();
    for commit in commits {
        record_commit(&mut stats, commit, cutoff_14d);
    }
    stats
}

fn record_commit(stats: &mut CommitWindowStats, commit: &ParsedCommit, cutoff_14d: DateTime<Utc>) {
    *stats
        .author_counts
        .entry(commit.author_email.clone())
        .or_insert(0) += 1;
    if is_ai_authored_message(&commit.message) {
        stats.ai_commits += 1;
    }

    let is_recent = commit.timestamp >= cutoff_14d;
    let mut touch = CommitTouchSummary::default();
    for file in &commit.files {
        record_commit_file(stats, &mut touch, file, is_recent);
    }

    if touch.touched_prod {
        stats.prod_commits_total += 1;
        stats.prod_change_sizes.push(touch.prod_loc);
        if touch.touched_test {
            stats.prod_commits_with_tests += 1;
        }
    }
    record_cochange_pairs(&mut stats.pair_cochanges, touch.prod_files);
}

fn record_commit_file(
    stats: &mut CommitWindowStats,
    touch: &mut CommitTouchSummary,
    file: &CommitFileStat,
    is_recent: bool,
) {
    stats.total_added += file.added;
    stats.total_moved += estimate_moved_lines(file);
    if is_recent {
        stats.churn_14d_lines += file.added + file.deleted;
    }
    if is_lockfile(&file.path) {
        return;
    }
    if is_test_file(&file.path) {
        touch.touched_test = true;
        return;
    }
    touch.touched_prod = true;
    touch.prod_loc += file.added + file.deleted;
    *stats.file_commits.entry(file.path.clone()).or_insert(0) += 1;
    touch.prod_files.push(file.path.clone());
}

fn estimate_moved_lines(file: &CommitFileStat) -> usize {
    if file.is_rename {
        return file.added.max(1);
    }
    if file.deleted > 0 && file.added > 0 {
        // Approximate refactored/moved lines within the file
        return file.added.min(file.deleted) / 2;
    }
    0
}

// Temporal coupling pairs (cap per-commit file set at 30 to skip giant repo-wide reformats)
fn record_cochange_pairs(
    pair_cochanges: &mut HashMap<(String, String), usize>,
    mut files: Vec<String>,
) {
    if files.len() < 2 || files.len() > 30 {
        return;
    }
    files.sort();
    files.dedup();
    for (i, left) in files.iter().enumerate() {
        for right in &files[i + 1..] {
            let pair = (left.clone(), right.clone());
            *pair_cochanges.entry(pair).or_insert(0) += 1;
        }
    }
}

fn populate_mining_metrics(
    result: &mut GitMiningResult,
    stats: CommitWindowStats,
    n_commits: usize,
    analyses: &[FileAnalysis],
) {
    let total_sloc: usize = analyses.iter().filter(|a| !a.is_test).map(|a| a.sloc).sum();
    result.move_to_add_ratio = if stats.total_added == 0 {
        0.0
    } else {
        (stats.total_moved as f64 / stats.total_added as f64).max(0.0)
    };
    result.short_term_churn_14d_pct = clamped_pct(stats.churn_14d_lines, total_sloc);
    result.ai_authored_commit_pct = clamped_pct(stats.ai_commits, n_commits);

    let hotspot_summary = compute_hotspots(&stats.file_commits, analyses);
    result.red_hotspot_count = hotspot_summary.red_count;
    result.red_hotspot_sloc_pct = clamped_pct(hotspot_summary.red_sloc, total_sloc);
    result.hotspots = hotspot_summary.hotspots;

    result.temporal_coupling_pct =
        compute_temporal_coupling_pct(&stats.pair_cochanges, &stats.file_commits);
    let (p50, large_pct) = compute_change_size_stats(stats.prod_change_sizes);
    result.p50_change_size_loc = p50;
    result.large_change_pct = large_pct;
    result.test_cochange_pct =
        clamped_pct(stats.prod_commits_with_tests, stats.prod_commits_total);
    let top1 = stats.author_counts.values().copied().max().unwrap_or(0);
    result.top1_author_share_90d_pct = clamped_pct(top1, n_commits);
}

fn clamped_pct(num: usize, denom: usize) -> f64 {
    if denom == 0 {
        return 0.0;
    }
    ((num as f64 / denom as f64) * 100.0).clamp(0.0, 100.0)
}

// M6: Red Hotspots (high commit frequency * high cognitive complexity)
fn compute_hotspots(
    file_commits: &HashMap<String, usize>,
    analyses: &[FileAnalysis],
) -> HotspotSummary {
    let analysis_by_path: HashMap<&str, &FileAnalysis> =
        analyses.iter().map(|a| (a.path.as_str(), a)).collect();
    let mut hotspots = Vec::new();
    let mut red_sloc = 0usize;
    let mut red_count = 0usize;

    for (path, &commits) in file_commits {
        let Some(analysis) = analysis_by_path.get(path.as_str()) else {
            continue;
        };
        let entry = build_hotspot_entry(path, commits, analysis);
        if commits >= 3 && entry.max_ccog >= 15 {
            red_count += 1;
            red_sloc += analysis.sloc;
        }
        hotspots.push(entry);
    }

    hotspots.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    hotspots.truncate(15);

    HotspotSummary {
        red_count,
        red_sloc,
        hotspots,
    }
}

fn build_hotspot_entry(path: &str, commits: usize, analysis: &FileAnalysis) -> HotspotEntry {
    let max_ccog = analysis.functions.iter().map(|f| f.ccog).max().unwrap_or(0);
    let score = (commits as f64) * (1.0 + max_ccog as f64) * (analysis.sloc as f64).ln_1p();
    HotspotEntry {
        path: path.to_string(),
        commits_90d: commits,
        sloc: analysis.sloc,
        max_ccog,
        score,
    }
}

// M8: Temporal Coupling
fn compute_temporal_coupling_pct(
    pair_cochanges: &HashMap<(String, String), usize>,
    file_commits: &HashMap<String, usize>,
) -> f64 {
    let strongly_coupled = pair_cochanges
        .iter()
        .filter(|((a, b), count)| is_strongly_coupled(a, b, **count, file_commits))
        .count();
    clamped_pct(strongly_coupled, pair_cochanges.len())
}

fn is_strongly_coupled(
    a: &str,
    b: &str,
    count: usize,
    file_commits: &HashMap<String, usize>,
) -> bool {
    let ca = file_commits.get(a).copied().unwrap_or(1);
    let cb = file_commits.get(b).copied().unwrap_or(1);
    let min_c = ca.min(cb).max(1);
    count >= 3 && (count as f64 / min_c as f64) >= 0.5
}

// M14: Change size distribution
fn compute_change_size_stats(mut sizes: Vec<usize>) -> (i64, f64) {
    if sizes.is_empty() {
        return (0, 0.0);
    }
    sizes.sort_unstable();
    let p50 = sizes[sizes.len() / 2] as i64;
    let large = sizes.iter().filter(|&&loc| loc > 800).count();
    (p50, clamped_pct(large, sizes.len()))
}

fn parse_90d_commits(repo_root: &Path) -> Vec<ParsedCommit> {
    let Some(raw) = run_git_stdout(
        repo_root,
        &[
            "log",
            "--first-parent",
            "--since=90.days.ago",
            "-M",
            "--numstat",
            "--format=__CH_COMMIT__%x00%aI%x00%ae%x00%B%x00__CH_ENDMSG__",
        ],
    ) else {
        return Vec::new();
    };
    raw.split("__CH_COMMIT__\0")
        .skip(1)
        .filter_map(parse_commit_chunk)
        .collect()
}

fn parse_commit_chunk(chunk: &str) -> Option<ParsedCommit> {
    let (header_and_msg, numstat_part) = chunk.split_once("\0__CH_ENDMSG__")?;
    let mut fields = header_and_msg.splitn(3, '\0');
    let ts_str = fields.next().unwrap_or("").trim();
    let author_email = fields.next().unwrap_or("").trim().to_ascii_lowercase();
    let message = fields.next().unwrap_or("").to_string();
    let dt = DateTime::parse_from_rfc3339(ts_str).ok()?;
    let files = numstat_part.lines().filter_map(parse_numstat_line).collect();

    Some(ParsedCommit {
        timestamp: dt.with_timezone(&Utc),
        author_email,
        message,
        files,
    })
}

fn parse_numstat_line(line: &str) -> Option<CommitFileStat> {
    if line.trim().is_empty() {
        return None;
    }
    let parts: Vec<&str> = line.split('\t').collect();
    if parts.len() < 3 {
        return None;
    }
    let added = parts[0].trim().parse::<usize>().unwrap_or(0);
    let deleted = parts[1].trim().parse::<usize>().unwrap_or(0);
    let raw_path = parts[2].trim();
    Some(CommitFileStat {
        path: normalize_rename_path(raw_path),
        added,
        deleted,
        is_rename: raw_path.contains("=>"),
    })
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
    let Some(raw) = run_git_stdout(repo_root, &["log", "--first-parent", "--format=%aI%x00%ae"])
    else {
        return Vec::new();
    };

    let mut by_user: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for line in raw.lines() {
        if let Some((user_id, monday)) = parse_contributor_week(line, identity_cfg) {
            by_user.entry(user_id).or_default().insert(monday);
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

fn parse_contributor_week(line: &str, identity_cfg: &IdentityConfig) -> Option<(String, String)> {
    let (ts, email) = line.split_once('\0')?;
    let user_id = normalize_contributor_id(email, identity_cfg)?;
    let dt = DateTime::parse_from_rfc3339(ts.trim()).ok()?;
    let date = dt.date_naive();
    let days_from_mon = date.weekday().num_days_from_monday() as i64;
    let monday = date - Duration::days(days_from_mon);
    Some((user_id, monday.format("%Y-%m-%d").to_string()))
}

fn is_ai_authored_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    if AI_MESSAGE_PHRASES.iter().any(|&p| lower.contains(p)) {
        return true;
    }
    lower.contains("co-authored-by:") && AI_COAUTHOR_TOKENS.iter().any(|&t| lower.contains(t))
}

fn is_lockfile(path: &str) -> bool {
    let name = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    LOCKFILE_NAMES.contains(&name)
}
