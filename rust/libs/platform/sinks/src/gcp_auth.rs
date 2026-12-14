use chrono::{DateTime, Duration as ChronoDuration, Utc};
use reqwest::Client;
use serde::Deserialize;
use std::time::Duration;
use tokio::sync::RwLock;
use tracing::debug;

use crate::SinkError;

const DEFAULT_METADATA_URL: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";
const ENV_ACCESS_TOKEN: &str = "CLOUDSDK_AUTH_ACCESS_TOKEN";
const METADATA_TIMEOUT_SECS: u64 = 2;
const GCLOUD_TIMEOUT_SECS: u64 = 10;
const REFRESH_MARGIN_SECS: i64 = 60;
const GCLOUD_CACHE_TTL_SECS: i64 = 300;
const MAX_CACHE_TTL_SECS: i64 = 3600;

#[derive(Debug, Clone)]
struct CachedToken {
    token: String,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct MetadataTokenResponse {
    access_token: String,
    #[serde(default = "default_expires_in")]
    expires_in: i64,
}

fn default_expires_in() -> i64 {
    GCLOUD_CACHE_TTL_SECS
}

/// Resolves GCP OAuth2 bearer tokens using:
/// 1. `CLOUDSDK_AUTH_ACCESS_TOKEN` environment variable
/// 2. GCP Compute Metadata Server (short timeout, with `Metadata-Flavor: Google`)
/// 3. `gcloud auth print-access-token` CLI subprocess fallback
///
/// Tokens fetched from metadata or `gcloud` are cached briefly in memory.
pub struct GcpTokenProvider {
    client: Client,
    metadata_url: String,
    static_token: Option<String>,
    cache: RwLock<Option<CachedToken>>,
}

impl std::fmt::Debug for GcpTokenProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GcpTokenProvider")
            .field("metadata_url", &self.metadata_url)
            .field("has_static_token", &self.static_token.is_some())
            .finish()
    }
}

fn fresh_cached_token(cached: &Option<CachedToken>, now: DateTime<Utc>) -> Option<String> {
    cached
        .as_ref()
        .filter(|entry| entry.expires_at > now + ChronoDuration::seconds(REFRESH_MARGIN_SECS))
        .map(|entry| entry.token.clone())
}

impl GcpTokenProvider {
    pub fn new() -> Result<Self, SinkError> {
        Self::with_metadata_url(DEFAULT_METADATA_URL)
    }

    pub fn with_metadata_url(metadata_url: impl Into<String>) -> Result<Self, SinkError> {
        let client = Client::builder()
            .timeout(Duration::from_secs(METADATA_TIMEOUT_SECS))
            .build()
            .map_err(|e| SinkError::Config(format!("failed to build GCP auth HTTP client: {e}")))?;

        Ok(Self {
            client,
            metadata_url: metadata_url.into(),
            static_token: None,
            cache: RwLock::new(None),
        })
    }

    /// Creates a provider backed by a fixed token (useful for testing or explicit injection).
    pub fn with_static_token(token: impl Into<String>) -> Self {
        Self {
            client: Client::new(),
            metadata_url: DEFAULT_METADATA_URL.to_string(),
            static_token: Some(token.into()),
            cache: RwLock::new(None),
        }
    }

    fn resolve_direct_token(&self) -> Option<String> {
        if let Some(ref token) = self.static_token {
            return Some(token.clone());
        }
        std::env::var(ENV_ACCESS_TOKEN)
            .ok()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
    }

    async fn fetch_fresh_token(&self) -> Result<CachedToken, SinkError> {
        let metadata_err = match self.fetch_from_metadata_server().await {
            Ok(cached) => {
                debug!("acquired GCP access token from metadata server");
                return Ok(cached);
            }
            Err(err) => err,
        };

        self.fetch_from_gcloud()
            .await
            .inspect(|_| debug!("acquired GCP access token from gcloud CLI"))
            .map_err(|gcloud_err| {
                SinkError::Transient(format!(
                    "failed to acquire GCP access token: metadata server error ({metadata_err}); gcloud fallback error ({gcloud_err})"
                ))
            })
    }

    pub async fn access_token(&self) -> Result<String, SinkError> {
        if let Some(token) = self.resolve_direct_token() {
            return Ok(token);
        }

        let cached_read = fresh_cached_token(&*self.cache.read().await, Utc::now());
        if let Some(token) = cached_read {
            return Ok(token);
        }

        let mut guard = self.cache.write().await;
        if let Some(token) = fresh_cached_token(&guard, Utc::now()) {
            return Ok(token);
        }

        let cached = self.fetch_fresh_token().await?;
        let token = cached.token.clone();
        *guard = Some(cached);
        Ok(token)
    }

    async fn fetch_from_metadata_server(&self) -> Result<CachedToken, String> {
        let resp = self
            .client
            .get(&self.metadata_url)
            .header("Metadata-Flavor", "Google")
            .send()
            .await
            .map_err(|e| format!("request failed: {e}"))?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("HTTP {status}: {body}"));
        }

        let payload: MetadataTokenResponse = resp
            .json()
            .await
            .map_err(|e| format!("invalid token JSON: {e}"))?;

        let token = payload.access_token.trim().to_string();
        if token.is_empty() {
            return Err("metadata server returned empty access_token".to_string());
        }

        let ttl = payload.expires_in.clamp(1, MAX_CACHE_TTL_SECS);
        Ok(CachedToken {
            token,
            expires_at: Utc::now() + ChronoDuration::seconds(ttl),
        })
    }

    async fn fetch_from_gcloud(&self) -> Result<CachedToken, String> {
        let handle = tokio::task::spawn_blocking(|| {
            std::process::Command::new("gcloud")
                .args(["auth", "print-access-token"])
                .output()
        });

        let output = tokio::time::timeout(Duration::from_secs(GCLOUD_TIMEOUT_SECS), handle)
            .await
            .map_err(|_| format!("timed out after {GCLOUD_TIMEOUT_SECS}s"))?
            .map_err(|e| format!("spawn_blocking join error: {e}"))?
            .map_err(|e| format!("failed to execute gcloud: {e}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(format!("gcloud exited with {}: {stderr}", output.status));
        }

        let token = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if token.is_empty() {
            return Err("gcloud returned empty token".to_string());
        }

        Ok(CachedToken {
            token,
            expires_at: Utc::now() + ChronoDuration::seconds(GCLOUD_CACHE_TTL_SECS),
        })
    }
}
