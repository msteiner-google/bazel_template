use crate::discovery::DiscoveredFile;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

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
        vec![
            SecretRule {
                name: "github_pat",
                re: Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{36}\b").unwrap(),
            },
            SecretRule {
                name: "github_fine_grained_pat",
                re: Regex::new(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b").unwrap(),
            },
            SecretRule {
                name: "aws_access_key",
                re: Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap(),
            },
            SecretRule {
                name: "gcp_api_key",
                re: Regex::new(r"\bAIza[0-9A-Za-z_-]{35}\b").unwrap(),
            },
            SecretRule {
                name: "slack_token",
                re: Regex::new(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b").unwrap(),
            },
            SecretRule {
                name: "private_key_header",
                re: Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----").unwrap(),
            },
        ]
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

/// Scans `text` for hardcoded secrets via provider regexes and high-entropy credential assignments.
pub fn scan_secrets_in_text(rel_path: &str, text: &str) -> Vec<SecretFinding> {
    let mut findings = Vec::new();
    let rules = secret_rules();
    let gen_re = generic_secret_re();

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.contains("codehealth:ignore-secret") || trimmed.contains("pragma: allowlist secret") {
            continue;
        }

        let mut matched_line = false;
        for rule in rules {
            if rule.re.is_match(line) {
                findings.push(SecretFinding {
                    path: rel_path.to_string(),
                    line: line_no,
                    rule: rule.name.to_string(),
                });
                matched_line = true;
                break;
            }
        }
        if matched_line {
            continue;
        }

        if let Some(cap) = gen_re.captures(line) {
            if let Some(val) = cap.get(1) {
                let candidate = val.as_str();
                if !is_placeholder_secret(candidate) && shannon_entropy(candidate) >= 3.5 {
                    findings.push(SecretFinding {
                        path: rel_path.to_string(),
                        line: line_no,
                        rule: "high_entropy_credential".to_string(),
                    });
                }
            }
        }
    }

    findings
}

fn is_placeholder_secret(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let placeholders = [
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
    placeholders.iter().any(|p| lower.contains(p))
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

    let mut secret_findings = Vec::new();
    for f in files {
        if let Ok(text) = std::fs::read_to_string(&f.abs_path) {
            secret_findings.extend(scan_secrets_in_text(&f.rel_path, &text));
        }
    }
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

/// M9: Inspects manifests & lockfiles for hallucinated packages, cached OSV advisories,
/// and SPDX restricted licenses (GPL / AGPL / SSPL).
fn check_supply_chain(repo_root: &Path, files: &[DiscoveredFile]) -> (i64, i64, i64) {
    let mut hallucinated = 0i64;
    let mut osv_vulns = 0i64;
    let mut restricted_licenses = 0i64;

    // Known slopsquatting / LLM-hallucinated placeholder package patterns
    let hallucinated_patterns: &[&str] = &[
        "huggingface-cli-utils",
        "python-openai-utils",
        "langchain-magic",
        "aws-s3-helper-pro",
        "fastapi-auth-magic",
        "react-super-hooks-ai",
        "google-cloud-magic",
    ];
    let license_re =
        Regex::new(r#"(?i)(?:license\s*[:=]\s*["']?[^"'\n]*\b(AGPL|GPL|SSPL)\b)"#).unwrap();

    for f in files {
        let name = Path::new(&f.rel_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        let is_manifest = matches!(
            name,
            "Cargo.toml"
                | "package.json"
                | "requirements.txt"
                | "requirements.in"
                | "pyproject.toml"
                | "go.mod"
                | "pom.xml"
                | "build.gradle"
                | "build.gradle.kts"
        );
        if !is_manifest {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&f.abs_path) else {
            continue;
        };
        let lower = text.to_ascii_lowercase();
        for pat in hallucinated_patterns {
            if lower.contains(pat) {
                hallucinated += 1;
            }
        }
        for line in text.lines() {
            if license_re.is_match(line) && !line.to_ascii_uppercase().contains("LGPL") {
                restricted_licenses += 1;
            }
        }
    }

    // Check local OSV cache file if present (`.codehealth/osv-cache.json`)
    let osv_cache = repo_root.join(".codehealth").join("osv-cache.json");
    if let Ok(raw) = std::fs::read_to_string(&osv_cache) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(n) = val.get("vuln_count").and_then(|v| v.as_i64()) {
                osv_vulns += n.max(0);
            } else if let Some(arr) = val.get("vulns").and_then(|v| v.as_array()) {
                osv_vulns += arr.len() as i64;
            }
        }
    }

    (hallucinated, osv_vulns, restricted_licenses)
}

/// M10: Parses monorepo branch coverage from `lcov.info` or Cobertura `coverage.xml` if present.
pub fn parse_monorepo_coverage(repo_root: &Path) -> Option<f64> {
    for lcov_rel in ["lcov.info", "coverage/lcov.info", ".codehealth/lcov.info"] {
        let p = repo_root.join(lcov_rel);
        if let Ok(text) = std::fs::read_to_string(&p) {
            if let Some(pct) = parse_lcov(&text) {
                return Some(pct);
            }
        }
    }

    for xml_rel in [
        "coverage.xml",
        "cobertura.xml",
        "coverage/coverage.xml",
        ".codehealth/coverage.xml",
    ] {
        let p = repo_root.join(xml_rel);
        if let Ok(text) = std::fs::read_to_string(&p) {
            if let Some(pct) = parse_cobertura_xml(&text) {
                return Some(pct);
            }
        }
    }

    None
}

fn parse_lcov(text: &str) -> Option<f64> {
    let mut brf: u64 = 0;
    let mut brh: u64 = 0;
    let mut lf: u64 = 0;
    let mut lh: u64 = 0;

    for line in text.lines() {
        if let Some(v) = line.strip_prefix("BRF:") {
            brf += v.trim().parse::<u64>().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("BRH:") {
            brh += v.trim().parse::<u64>().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("LF:") {
            lf += v.trim().parse::<u64>().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("LH:") {
            lh += v.trim().parse::<u64>().unwrap_or(0);
        }
    }

    if brf > 0 {
        Some(((brh as f64 / brf as f64) * 100.0).clamp(0.0, 100.0))
    } else if lf > 0 {
        Some(((lh as f64 / lf as f64) * 100.0).clamp(0.0, 100.0))
    } else {
        None
    }
}

fn parse_cobertura_xml(text: &str) -> Option<f64> {
    let br_re = Regex::new(r#"branch-rate\s*=\s*"([0-9.]+)""#).ok()?;
    if let Some(cap) = br_re.captures(text) {
        if let Ok(rate) = cap[1].parse::<f64>() {
            let pct = if rate <= 1.0 { rate * 100.0 } else { rate };
            return Some(pct.clamp(0.0, 100.0));
        }
    }
    let lr_re = Regex::new(r#"line-rate\s*=\s*"([0-9.]+)""#).ok()?;
    if let Some(cap) = lr_re.captures(text) {
        if let Ok(rate) = cap[1].parse::<f64>() {
            let pct = if rate <= 1.0 { rate * 100.0 } else { rate };
            return Some(pct.clamp(0.0, 100.0));
        }
    }
    None
}

/// M11: Runs `semgrep` or `bandit` if installed on PATH, with file-hash caching in `.codehealth/cache/sast/`.
/// Returns `None` (uncached!) if neither scanner is installed on PATH.
fn run_external_sast(
    repo_root: &Path,
    files: &[DiscoveredFile],
    total_sloc: usize,
) -> Option<f64> {
    let has_semgrep = command_on_path("semgrep");
    let has_bandit = command_on_path("bandit");
    if !has_semgrep && !has_bandit {
        return None;
    }

    // Compute cache key over scanner choice + file contents
    let mut hasher = Sha256::new();
    hasher.update(if has_semgrep {
        b"semgrep\0".as_slice()
    } else {
        b"bandit\0".as_slice()
    });
    for f in files {
        if f.language.is_imperative() && !f.is_test {
            if let Ok(bytes) = std::fs::read(&f.abs_path) {
                hasher.update(f.rel_path.as_bytes());
                hasher.update(b"\0");
                hasher.update(&bytes);
            }
        }
    }
    let cache_key = hex::encode(hasher.finalize());
    let cache_path = repo_root
        .join(".codehealth")
        .join("cache")
        .join("sast")
        .join(format!("{cache_key}.json"));

    if let Ok(raw) = std::fs::read_to_string(&cache_path) {
        if let Ok(high_count) = serde_json::from_str::<usize>(&raw) {
            let kloc = (total_sloc.max(1) as f64) / 1000.0;
            return Some((high_count as f64 / kloc).max(0.0));
        }
    }

    let high_count = if has_semgrep {
        run_semgrep(repo_root)?
    } else {
        run_bandit(repo_root)?
    };

    if let Some(parent) = cache_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&cache_path, serde_json::to_string(&high_count).unwrap_or_default());

    let kloc = (total_sloc.max(1) as f64) / 1000.0;
    Some((high_count as f64 / kloc).max(0.0))
}

fn command_on_path(bin: &str) -> bool {
    let Ok(path_var) = std::env::var("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return true;
        }
    }
    false
}

fn run_semgrep(repo_root: &Path) -> Option<usize> {
    let output = Command::new("semgrep")
        .args(["--config", "auto", "--json", "--quiet", "."])
        .current_dir(repo_root)
        .output()
        .ok()?;
    let val: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
    let results = val.get("results")?.as_array()?;
    let count = results
        .iter()
        .filter(|r| {
            r.pointer("/extra/severity")
                .and_then(|s| s.as_str())
                .map(|s| matches!(s.to_ascii_uppercase().as_str(), "ERROR" | "HIGH" | "CRITICAL"))
                .unwrap_or(false)
        })
        .count();
    Some(count)
}

fn run_bandit(repo_root: &Path) -> Option<usize> {
    let output = Command::new("bandit")
        .args(["-r", ".", "-f", "json", "-q"])
        .current_dir(repo_root)
        .output()
        .ok()?;
    let val: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
    let results = val.get("results")?.as_array()?;
    let count = results
        .iter()
        .filter(|r| {
            r.get("issue_severity")
                .and_then(|s| s.as_str())
                .map(|s| s.eq_ignore_ascii_case("HIGH"))
                .unwrap_or(false)
        })
        .count();
    Some(count)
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
