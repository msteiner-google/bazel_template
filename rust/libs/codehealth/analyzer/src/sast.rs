use crate::discovery::DiscoveredFile;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

const SECRET_IGNORE_MARKERS: &[&str] = &["codehealth:ignore-secret", "pragma: allowlist secret"];

const SECRET_RULE_SPECS: &[(&str, &str)] = &[
    ("github_pat", r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
    (
        "github_fine_grained_pat",
        r"\bgithub_pat_[A-Za-z0-9_]{22,}\b",
    ),
    ("aws_access_key", r"\bAKIA[0-9A-Z]{16}\b"),
    ("gcp_api_key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("slack_token", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    (
        "private_key_header",
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    ),
];

const PLACEHOLDER_SECRETS: &[&str] = &[
    "example",
    "placeholder",
    "changeme",
    "your_",
    "dummy",
    "fake",
    "test_",
    "sample",
    "replace_me",
    "xxxxxxxx",
    "00000000",
    "12345678",
];

const MANIFEST_FILENAMES: &[&str] = &[
    "Cargo.toml",
    "package.json",
    "requirements.txt",
    "requirements.in",
    "pyproject.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
];

// Known slopsquatting / LLM-hallucinated placeholder package patterns
const HALLUCINATED_PKG_PATTERNS: &[&str] = &[
    "huggingface-cli-utils",
    "python-openai-utils",
    "langchain-magic",
    "aws-s3-helper-pro",
    "fastapi-auth-magic",
    "react-super-hooks-ai",
    "google-cloud-magic",
];

const LCOV_CANDIDATES: &[&str] = &["lcov.info", "coverage/lcov.info", ".codehealth/lcov.info"];

const COBERTURA_CANDIDATES: &[&str] = &[
    "coverage.xml",
    "cobertura.xml",
    "coverage/coverage.xml",
    ".codehealth/coverage.xml",
];

const LCOV_KEYS: &[&str] = &["BRF", "BRH", "LF", "LH"];

const SEMGREP_HIGH_SEVERITIES: &[&str] = &["ERROR", "HIGH", "CRITICAL"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretFinding {
    pub path: String,
    pub line: usize,
    pub rule: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SastAndSupplyChainResult {
    pub hallucinated_pkg_count: i64,
    pub osv_vuln_count: i64,
    pub restricted_license_count: i64,
    pub branch_coverage_pct: Option<f64>,
    pub sast_high_per_kloc: Option<f64>,
    pub secrets_count: i64,
    pub secret_findings: Vec<SecretFinding>,
}

struct SecretRule {
    name: &'static str,
    re: Regex,
}

fn secret_rules() -> &'static [SecretRule] {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        SECRET_RULE_SPECS
            .iter()
            .map(|&(name, pattern)| SecretRule {
                name,
                re: Regex::new(pattern).unwrap(),
            })
            .collect()
    })
}

fn generic_secret_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(?:api_key|secret_key|access_token|private_key|auth_token|client_secret|db_password)\s*[:=]\s*["']([A-Za-z0-9+/=._-]{20,})["']"#,
        )
        .unwrap()
    })
}

fn restricted_license_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:license\s*[:=]\s*["']?[^"'\n]*\b(AGPL|GPL|SSPL)\b)"#).unwrap()
    })
}

/// Scans `text` for hardcoded secrets via provider regexes and high-entropy credential assignments.
pub fn scan_secrets_in_text(rel_path: &str, text: &str) -> Vec<SecretFinding> {
    text.lines()
        .enumerate()
        .filter_map(|(idx, line)| scan_secret_line(rel_path, idx + 1, line))
        .collect()
}

fn scan_secret_line(rel_path: &str, line_no: usize, line: &str) -> Option<SecretFinding> {
    let trimmed = line.trim();
    if SECRET_IGNORE_MARKERS.iter().any(|m| trimmed.contains(m)) {
        return None;
    }
    let rule = match_secret_rule(line).or_else(|| match_generic_secret(line))?;
    Some(SecretFinding {
        path: rel_path.to_string(),
        line: line_no,
        rule: rule.to_string(),
    })
}

fn match_secret_rule(line: &str) -> Option<&'static str> {
    secret_rules()
        .iter()
        .find(|rule| rule.re.is_match(line))
        .map(|rule| rule.name)
}

fn match_generic_secret(line: &str) -> Option<&'static str> {
    let cap = generic_secret_re().captures(line)?;
    let candidate = cap.get(1)?.as_str();
    if !is_placeholder_secret(candidate) && shannon_entropy(candidate) >= 3.5 {
        return Some("high_entropy_credential");
    }
    None
}

fn is_placeholder_secret(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    PLACEHOLDER_SECRETS.iter().any(|p| lower.contains(p))
}

fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<u8, usize> = HashMap::new();
    for &b in s.as_bytes() {
        *counts.entry(b).or_insert(0) += 1;
    }
    let len = s.len() as f64;
    let mut ent = 0.0;
    for &c in counts.values() {
        let p = c as f64 / len;
        ent -= p * p.log2();
    }
    ent
}

/// Stage 4: Runs M9 (supply chain / licenses / OSV), M10 (coverage parser), M11 (SAST + secrets).
pub fn run_stage4(
    repo_root: &Path,
    files: &[DiscoveredFile],
    total_sloc: usize,
    no_sast: bool,
) -> SastAndSupplyChainResult {
    let (hallucinated_pkg_count, osv_vuln_count, restricted_license_count) =
        check_supply_chain(repo_root, files);
    let branch_coverage_pct = parse_monorepo_coverage(repo_root);
    let sast_high_per_kloc = if no_sast {
        None
    } else {
        run_external_sast(repo_root, files, total_sloc)
    };
    let secret_findings = scan_files_for_secrets(files);
    let secrets_count = secret_findings.len() as i64;

    SastAndSupplyChainResult {
        hallucinated_pkg_count,
        osv_vuln_count,
        restricted_license_count,
        branch_coverage_pct,
        sast_high_per_kloc,
        secrets_count,
        secret_findings,
    }
}

fn scan_files_for_secrets(files: &[DiscoveredFile]) -> Vec<SecretFinding> {
    let mut findings = Vec::new();
    for f in files {
        if let Ok(text) = std::fs::read_to_string(&f.abs_path) {
            findings.extend(scan_secrets_in_text(&f.rel_path, &text));
        }
    }
    findings
}

/// M9: Inspects manifests & lockfiles for hallucinated packages, cached OSV advisories,
/// and SPDX restricted licenses (GPL / AGPL / SSPL).
fn check_supply_chain(repo_root: &Path, files: &[DiscoveredFile]) -> (i64, i64, i64) {
    let mut hallucinated = 0i64;
    let mut restricted_licenses = 0i64;

    for f in files {
        if !is_manifest_file(&f.rel_path) {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(&f.abs_path) {
            let (h, r) = inspect_manifest_text(&text);
            hallucinated += h;
            restricted_licenses += r;
        }
    }

    let osv_vulns = read_osv_cache_vuln_count(repo_root);
    (hallucinated, osv_vulns, restricted_licenses)
}

fn is_manifest_file(rel_path: &str) -> bool {
    Path::new(rel_path)
        .file_name()
        .and_then(|n| n.to_str())
        .map(|name| MANIFEST_FILENAMES.contains(&name))
        .unwrap_or(false)
}

fn inspect_manifest_text(text: &str) -> (i64, i64) {
    let lower = text.to_ascii_lowercase();
    let hallucinated = HALLUCINATED_PKG_PATTERNS
        .iter()
        .filter(|pat| lower.contains(**pat))
        .count() as i64;
    let license_re = restricted_license_re();
    let restricted_licenses = text
        .lines()
        .filter(|line| is_restricted_license_line(license_re, line))
        .count() as i64;
    (hallucinated, restricted_licenses)
}

fn is_restricted_license_line(license_re: &Regex, line: &str) -> bool {
    license_re.is_match(line) && !line.to_ascii_uppercase().contains("LGPL")
}

fn read_osv_cache_vuln_count(repo_root: &Path) -> i64 {
    let osv_cache = repo_root.join(".codehealth").join("osv-cache.json");
    std::fs::read_to_string(&osv_cache)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .map(|val| extract_osv_vuln_count(&val))
        .unwrap_or(0)
}

fn extract_osv_vuln_count(val: &serde_json::Value) -> i64 {
    if let Some(n) = val.get("vuln_count").and_then(|v| v.as_i64()) {
        return n.max(0);
    }
    val.get("vulns")
        .and_then(|v| v.as_array())
        .map(|arr| arr.len() as i64)
        .unwrap_or(0)
}

/// M10: Parses monorepo branch coverage from `lcov.info` or Cobertura `coverage.xml` if present.
pub fn parse_monorepo_coverage(repo_root: &Path) -> Option<f64> {
    find_first_coverage(repo_root, LCOV_CANDIDATES, parse_lcov)
        .or_else(|| find_first_coverage(repo_root, COBERTURA_CANDIDATES, parse_cobertura_xml))
}

fn find_first_coverage(
    repo_root: &Path,
    rel_paths: &[&str],
    parser: fn(&str) -> Option<f64>,
) -> Option<f64> {
    rel_paths.iter().find_map(|rel| {
        std::fs::read_to_string(repo_root.join(rel))
            .ok()
            .and_then(|text| parser(&text))
    })
}

fn parse_lcov(text: &str) -> Option<f64> {
    let mut counts = [0u64; 4];
    for line in text.lines() {
        accumulate_lcov_line(&mut counts, line);
    }
    if counts[0] > 0 {
        return Some(ratio_pct(counts[1], counts[0]));
    }
    if counts[2] > 0 {
        return Some(ratio_pct(counts[3], counts[2]));
    }
    None
}

fn accumulate_lcov_line(counts: &mut [u64; 4], line: &str) {
    let Some((prefix, val)) = line.split_once(':') else {
        return;
    };
    if let Some(idx) = LCOV_KEYS.iter().position(|k| *k == prefix) {
        counts[idx] += val.trim().parse::<u64>().unwrap_or(0);
    }
}

fn ratio_pct(hit: u64, found: u64) -> f64 {
    ((hit as f64 / found as f64) * 100.0).clamp(0.0, 100.0)
}

fn parse_cobertura_xml(text: &str) -> Option<f64> {
    extract_cobertura_rate_pct(text, "branch-rate")
        .or_else(|| extract_cobertura_rate_pct(text, "line-rate"))
}

fn extract_cobertura_rate_pct(text: &str, attr: &str) -> Option<f64> {
    let pattern = format!(r#"{attr}\s*=\s*"([0-9.]+)""#);
    let re = Regex::new(&pattern).ok()?;
    let cap = re.captures(text)?;
    let rate = cap[1].parse::<f64>().ok()?;
    let pct = if rate <= 1.0 { rate * 100.0 } else { rate };
    Some(pct.clamp(0.0, 100.0))
}

/// M11: Runs `semgrep` or `bandit` if installed on PATH, with file-hash caching in `.codehealth/cache/sast/`.
/// Returns `None` (uncached!) if neither scanner is installed on PATH.
fn run_external_sast(
    repo_root: &Path,
    files: &[DiscoveredFile],
    total_sloc: usize,
) -> Option<f64> {
    let scanner = select_sast_scanner()?;
    let cache_path = compute_sast_cache_path(repo_root, scanner, files);
    if let Some(high_count) = read_cached_sast_count(&cache_path) {
        return Some(sast_rate_per_kloc(high_count, total_sloc));
    }

    let high_count = if scanner == "semgrep" {
        run_semgrep(repo_root)?
    } else {
        run_bandit(repo_root)?
    };
    write_cached_sast_count(&cache_path, high_count);
    Some(sast_rate_per_kloc(high_count, total_sloc))
}

fn select_sast_scanner() -> Option<&'static str> {
    if command_on_path("semgrep") {
        return Some("semgrep");
    }
    if command_on_path("bandit") {
        return Some("bandit");
    }
    None
}

fn compute_sast_cache_path(
    repo_root: &Path,
    scanner: &str,
    files: &[DiscoveredFile],
) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(scanner.as_bytes());
    hasher.update(b"\0");
    for f in files {
        hash_imperative_source_file(&mut hasher, f);
    }
    let cache_key = hex::encode(hasher.finalize());
    repo_root
        .join(".codehealth")
        .join("cache")
        .join("sast")
        .join(format!("{cache_key}.json"))
}

fn hash_imperative_source_file(hasher: &mut Sha256, f: &DiscoveredFile) {
    if !f.language.is_imperative() || f.is_test {
        return;
    }
    if let Ok(bytes) = std::fs::read(&f.abs_path) {
        hasher.update(f.rel_path.as_bytes());
        hasher.update(b"\0");
        hasher.update(&bytes);
    }
}

fn read_cached_sast_count(cache_path: &Path) -> Option<usize> {
    let raw = std::fs::read_to_string(cache_path).ok()?;
    serde_json::from_str::<usize>(&raw).ok()
}

fn write_cached_sast_count(cache_path: &Path, high_count: usize) {
    if let Some(parent) = cache_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(
        cache_path,
        serde_json::to_string(&high_count).unwrap_or_default(),
    );
}

fn sast_rate_per_kloc(high_count: usize, total_sloc: usize) -> f64 {
    let kloc = (total_sloc.max(1) as f64) / 1000.0;
    (high_count as f64 / kloc).max(0.0)
}

fn command_on_path(bin: &str) -> bool {
    let Ok(path_var) = std::env::var("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(bin).is_file())
}

fn run_json_scanner(
    repo_root: &Path,
    bin: &str,
    args: &[&str],
    is_high: fn(&serde_json::Value) -> bool,
) -> Option<usize> {
    let output = Command::new(bin)
        .args(args)
        .current_dir(repo_root)
        .output()
        .ok()?;
    let val: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
    let results = val.get("results")?.as_array()?;
    Some(results.iter().filter(|r| is_high(r)).count())
}

fn is_semgrep_high(item: &serde_json::Value) -> bool {
    item.pointer("/extra/severity")
        .and_then(|s| s.as_str())
        .map(|s| SEMGREP_HIGH_SEVERITIES.iter().any(|lvl| s.eq_ignore_ascii_case(lvl)))
        .unwrap_or(false)
}

fn is_bandit_high(item: &serde_json::Value) -> bool {
    item.get("issue_severity")
        .and_then(|s| s.as_str())
        .map(|s| s.eq_ignore_ascii_case("HIGH"))
        .unwrap_or(false)
}

fn run_semgrep(repo_root: &Path) -> Option<usize> {
    run_json_scanner(
        repo_root,
        "semgrep",
        &["--config", "auto", "--json", "--quiet", "."],
        is_semgrep_high,
    )
}

fn run_bandit(repo_root: &Path) -> Option<usize> {
    run_json_scanner(
        repo_root,
        "bandit",
        &["-r", ".", "-f", "json", "-q"],
        is_bandit_high,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_programmatically_built_secrets_and_ignores_benign_strings() {
        let gh_token = ["ghp", "_", "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"].concat();
        let aws_key = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let sample = format!(
            "token = \"{gh_token}\"\naws = \"{aws_key}\"\napi_key = \"your_example_placeholder_key_here\"\nnormal = \"hello world\"\n"
        );
        let findings = scan_secrets_in_text("src/app.py", &sample);
        assert_eq!(findings.len(), 2, "findings: {findings:?}");
        assert_eq!(findings[0].rule, "github_pat");
        assert_eq!(findings[1].rule, "aws_access_key");
    }

    #[test]
    fn parses_lcov_and_cobertura() {
        let lcov = "SF:src/a.py\nBRF:20\nBRH:15\nend_of_record\n";
        assert_eq!(parse_lcov(lcov), Some(75.0));

        let xml = r#"<coverage branch-rate="0.825" line-rate="0.9"></coverage>"#;
        assert_eq!(parse_cobertura_xml(xml), Some(82.5));
    }
}
