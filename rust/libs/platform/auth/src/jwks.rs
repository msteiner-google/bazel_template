use std::time::Duration;

use jsonwebtoken::Algorithm;
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, JwkSet};
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock};
use tracing::debug;

use crate::AuthError;

const JWKS_HTTP_TIMEOUT_SECS: u64 = 10;

#[derive(Debug, Deserialize)]
struct OidcDiscoveryDocument {
    jwks_uri: String,
}

#[derive(Debug)]
enum JwksSource {
    StaticUrl(String),
    OidcDiscovery {
        issuer_url: String,
        resolved_jwks_url: RwLock<Option<String>>,
    },
}

/// Thread-safe JWKS cache supporting direct JWKS URLs and OIDC discovery.
///
/// Refreshes the cached `JwkSet` at most once per miss when an unknown `kid`
/// is encountered, serialized via an internal refresh mutex to avoid a
/// thundering herd on key rotation.
#[derive(Debug)]
pub(crate) struct JwksCache {
    http_client: reqwest::Client,
    source: JwksSource,
    cache: RwLock<Option<JwkSet>>,
    refresh_lock: Mutex<()>,
}

impl JwksCache {
    pub(crate) fn from_static_url(jwks_url: String) -> Result<Self, AuthError> {
        let http_client = build_http_client()?;
        Ok(Self {
            http_client,
            source: JwksSource::StaticUrl(jwks_url),
            cache: RwLock::new(None),
            refresh_lock: Mutex::new(()),
        })
    }

    pub(crate) fn from_oidc_discovery(issuer_url: String) -> Result<Self, AuthError> {
        let http_client = build_http_client()?;
        Ok(Self {
            http_client,
            source: JwksSource::OidcDiscovery {
                issuer_url,
                resolved_jwks_url: RwLock::new(None),
            },
            cache: RwLock::new(None),
            refresh_lock: Mutex::new(()),
        })
    }

    /// Look up a matching JWK for `(kid, alg)`, refreshing the JWKS once if the
    /// cache is empty or the `kid` is not found.
    pub(crate) async fn get_jwk(
        &self,
        kid: Option<&str>,
        alg: Algorithm,
    ) -> Result<Jwk, AuthError> {
        // Fast path: check cached JWKS under read lock.
        if let Some(ref jwk_set) = *self.cache.read().await {
            if let Some(jwk) = select_jwk(jwk_set, kid, alg) {
                return Ok(jwk.clone());
            }
        }

        // Slow path: serialize refresh to avoid thundering herd on rotation.
        let _guard = self.refresh_lock.lock().await;

        // Re-check in case a concurrent caller already refreshed the cache.
        if let Some(ref jwk_set) = *self.cache.read().await {
            if let Some(jwk) = select_jwk(jwk_set, kid, alg) {
                return Ok(jwk.clone());
            }
        }

        let fresh_set = self.fetch_jwks().await?;
        let matched = select_jwk(&fresh_set, kid, alg).cloned();
        *self.cache.write().await = Some(fresh_set);

        matched.ok_or_else(|| match kid {
            Some(k) => AuthError::InvalidToken(format!(
                "no compatible JWK found for kid '{k}' and algorithm {alg:?}"
            )),
            None => AuthError::InvalidToken(format!(
                "no unambiguous compatible JWK found for algorithm {alg:?}"
            )),
        })
    }

    async fn resolve_jwks_url(&self) -> Result<String, AuthError> {
        match &self.source {
            JwksSource::StaticUrl(url) => Ok(url.clone()),
            JwksSource::OidcDiscovery {
                issuer_url,
                resolved_jwks_url,
            } => {
                if let Some(ref url) = *resolved_jwks_url.read().await {
                    return Ok(url.clone());
                }

                let discovery_url = format!(
                    "{}/.well-known/openid-configuration",
                    issuer_url.trim_end_matches('/')
                );
                debug!(discovery_url = %discovery_url, "fetching OIDC discovery document");

                let response = self
                    .http_client
                    .get(&discovery_url)
                    .send()
                    .await
                    .map_err(|e| {
                        AuthError::JwksFetch(format!(
                            "OIDC discovery request to {discovery_url} failed: {e}"
                        ))
                    })?
                    .error_for_status()
                    .map_err(|e| {
                        AuthError::JwksFetch(format!(
                            "OIDC discovery endpoint {discovery_url} returned error status: {e}"
                        ))
                    })?;

                let doc: OidcDiscoveryDocument = response.json().await.map_err(|e| {
                    AuthError::JwksFetch(format!(
                        "failed to parse OIDC discovery document from {discovery_url}: {e}"
                    ))
                })?;

                let jwks_uri = doc.jwks_uri.trim().to_string();
                if jwks_uri.is_empty() {
                    return Err(AuthError::JwksFetch(format!(
                        "OIDC discovery document from {discovery_url} had an empty jwks_uri"
                    )));
                }

                *resolved_jwks_url.write().await = Some(jwks_uri.clone());
                Ok(jwks_uri)
            }
        }
    }

    async fn fetch_jwks(&self) -> Result<JwkSet, AuthError> {
        let jwks_url = self.resolve_jwks_url().await?;
        debug!(jwks_url = %jwks_url, "fetching JWKS");

        let response = self
            .http_client
            .get(&jwks_url)
            .send()
            .await
            .map_err(|e| {
                AuthError::JwksFetch(format!("JWKS request to {jwks_url} failed: {e}"))
            })?
            .error_for_status()
            .map_err(|e| {
                AuthError::JwksFetch(format!(
                    "JWKS endpoint {jwks_url} returned error status: {e}"
                ))
            })?;

        response.json::<JwkSet>().await.map_err(|e| {
            AuthError::JwksFetch(format!("failed to parse JWKS JSON from {jwks_url}: {e}"))
        })
    }
}

fn build_http_client() -> Result<reqwest::Client, AuthError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(JWKS_HTTP_TIMEOUT_SECS))
        .build()
        .map_err(|e| AuthError::Config(format!("failed to construct HTTP client: {e}")))
}

fn jwk_matches_algorithm(jwk: &Jwk, alg: Algorithm) -> bool {
    match alg {
        Algorithm::RS256 => matches!(jwk.algorithm, AlgorithmParameters::RSA(_)),
        Algorithm::ES256 => matches!(jwk.algorithm, AlgorithmParameters::EllipticCurve(_)),
        _ => false,
    }
}

fn select_jwk<'a>(set: &'a JwkSet, kid: Option<&str>, alg: Algorithm) -> Option<&'a Jwk> {
    match kid {
        Some(kid) => set
            .find(kid)
            .filter(|jwk| jwk_matches_algorithm(jwk, alg)),
        None => {
            let mut matching = set.keys.iter().filter(|jwk| jwk_matches_algorithm(jwk, alg));
            let first = matching.next()?;
            if matching.next().is_some() {
                // Ambiguous JWKS without a kid header.
                None
            } else {
                Some(first)
            }
        }
    }
}
