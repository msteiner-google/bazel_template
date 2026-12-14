use crate::ast_engine::FileAnalysis;
use platform_verify::receipt::VerificationReceipt;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const FILE_CACHE_SCHEMA_VERSION: &str = "v3";

/// Computes a hex-encoded SHA-256 hash over file bytes (and relative path + cache schema version).
pub fn blob_sha256(rel_path: &str, bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(FILE_CACHE_SCHEMA_VERSION.as_bytes());
    hasher.update(b"\0");
    hasher.update(rel_path.as_bytes());
    hasher.update(b"\0");
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn file_cache_path(repo_root: &Path, blob_sha: &str) -> PathBuf {
    repo_root
        .join(".codehealth")
        .join("cache")
        .join("files")
        .join(format!("{blob_sha}.json"))
}

fn receipt_cache_path(repo_root: &Path, composite_key: &str) -> PathBuf {
    repo_root
        .join(".codehealth")
        .join("cache")
        .join("receipts")
        .join(format!("{composite_key}.json"))
}

/// Loads a memoized `FileAnalysis` from `.codehealth/cache/files/<blob_sha>.json`.
pub fn load_file_cache(repo_root: &Path, blob_sha: &str) -> Option<FileAnalysis> {
    let path = file_cache_path(repo_root, blob_sha);
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Persists a `FileAnalysis` to `.codehealth/cache/files/<blob_sha>.json`.
pub fn save_file_cache(repo_root: &Path, blob_sha: &str, analysis: &FileAnalysis) {
    let path = file_cache_path(repo_root, blob_sha);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string(analysis) {
        let _ = std::fs::write(path, json);
    }
}

/// Loads a memoized `VerificationReceipt` from `.codehealth/cache/receipts/<composite_key>.json`.
pub fn load_receipt_cache(repo_root: &Path, composite_key: &str) -> Option<VerificationReceipt> {
    let path = receipt_cache_path(repo_root, composite_key);
    VerificationReceipt::read_json(&path).ok()
}

/// Persists a `VerificationReceipt` to `.codehealth/cache/receipts/<composite_key>.json`.
pub fn save_receipt_cache(repo_root: &Path, composite_key: &str, receipt: &VerificationReceipt) {
    let path = receipt_cache_path(repo_root, composite_key);
    let _ = receipt.write_json(&path);
}
