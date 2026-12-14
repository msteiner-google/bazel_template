use std::sync::Arc;

use async_trait::async_trait;
use axum::http::HeaderMap;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;

pub mod iap;
mod jwks;
pub mod none;
pub mod oidc;
pub mod proxy_header;

pub use iap::IapAuthenticator;
pub use none::NoneAuthenticator;
pub use oidc::OidcAuthenticator;
pub use proxy_header::ProxyHeaderAuthenticator;

pub const DEFAULT_OIDC_USER_ID_CLAIM: &str = "email";
pub const DEFAULT_IAP_JWKS_URL: &str = "https://www.gstatic.com/iap/verify/public_key-jwk";
pub const DEFAULT_PROXY_HEADER: &str = "X-Forwarded-User";

fn default_claim() -> String {
    DEFAULT_OIDC_USER_ID_CLAIM.to_string()
}

fn default_iap_jwks_url() -> String {
    DEFAULT_IAP_JWKS_URL.to_string()
}

fn default_proxy_header() -> String {
    DEFAULT_PROXY_HEADER.to_string()
}

/// Verified caller identity returned by an [`Authenticator`].
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AuthenticatedUser {
    pub user_id: String,
    pub email: Option<String>,
    pub provider: &'static str,
}

/// Errors produced during authentication setup or request verification.
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("invalid authentication token: {0}")]
    InvalidToken(String),

    #[error("email domain not allowed: {0}")]
    DomainNotAllowed(String),

    #[error("failed to fetch JWKS: {0}")]
    JwksFetch(String),

    #[error("invalid auth configuration: {0}")]
    Config(String),
}

/// Pluggable request authenticator for Axum services.
#[async_trait]
pub trait Authenticator: Send + Sync {
    fn provider(&self) -> &'static str;

    async fn authenticate(
        &self,
        headers: &HeaderMap,
    ) -> Result<Option<AuthenticatedUser>, AuthError>;
}

/// Strategy for normalizing a raw identity claim (typically an email address)
/// into a canonical `user_id` slug.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityNormalizeMode {
    #[default]
    LocalPart,
    Hashed,
}

/// Serializable configuration for constructing an [`Authenticator`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum AuthConfig {
    Oidc {
        #[serde(default)]
        issuer_url: Option<String>,
        #[serde(default)]
        jwks_url: Option<String>,
        audience: String,
        #[serde(default)]
        allowed_domains: Vec<String>,
        #[serde(default = "default_claim")]
        user_id_claim: String,
        #[serde(default)]
        identity_mode: IdentityNormalizeMode,
        #[serde(default)]
        identity_salt_env: Option<String>,
    },
    Iap {
        audience: String,
        #[serde(default = "default_iap_jwks_url")]
        jwks_url: String,
        #[serde(default)]
        allowed_domains: Vec<String>,
        #[serde(default)]
        identity_mode: IdentityNormalizeMode,
        #[serde(default)]
        identity_salt_env: Option<String>,
    },
    ProxyHeader {
        #[serde(default = "default_proxy_header")]
        header_name: String,
        #[serde(default)]
        allowed_domains: Vec<String>,
        #[serde(default)]
        identity_mode: IdentityNormalizeMode,
        #[serde(default)]
        identity_salt_env: Option<String>,
    },
    None {
        #[serde(default)]
        dev_user_id: Option<String>,
    },
}

/// Normalize a raw identity string (email or username) into a canonical `user_id`
/// matching `^[a-z0-9][a-z0-9._-]{0,127}$`.
///
/// - Extracts the lowercased local-part before `@` when `@` is present.
/// - In [`IdentityNormalizeMode::LocalPart`], sanitizes the local-part into a bare slug.
/// - In [`IdentityNormalizeMode::Hashed`], computes HMAC-SHA256 using `salt` (or `""`
///   when `None`) over the lowercased local-part and returns the first 32 lowercase hex chars.
pub fn normalize_user_id(raw: &str, mode: IdentityNormalizeMode, salt: Option<&str>) -> String {
    let trimmed = raw.trim();
    let local_part = trimmed
        .split_once('@')
        .map_or(trimmed, |(local, _)| local.trim());
    let canonical = local_part.to_ascii_lowercase();

    match mode {
        IdentityNormalizeMode::LocalPart => sanitize_slug(&canonical),
        IdentityNormalizeMode::Hashed => {
            type HmacSha256 = Hmac<Sha256>;
            let mut mac = HmacSha256::new_from_slice(salt.unwrap_or("").as_bytes())
                .expect("HMAC-SHA256 accepts keys of any length");
            mac.update(canonical.as_bytes());
            let digest = mac.finalize().into_bytes();
            let full_hex = hex::encode(digest);
            full_hex[..32].to_string()
        }
    }
}

fn sanitize_slug(input: &str) -> String {
    let mapped: String = input
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = mapped.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
    trimmed.chars().take(128).collect()
}

/// Enforce an optional case-insensitive email domain allowlist.
///
/// When `allowed_domains` is empty, all identities are allowed. When non-empty,
/// `email` must be `Some` and contain a valid domain matching at least one
/// configured entry.
pub fn check_allowed_domain(
    email: Option<&str>,
    allowed_domains: &[String],
) -> Result<(), AuthError> {
    let normalized_allowed: Vec<&str> = allowed_domains
        .iter()
        .map(|d| d.trim().trim_start_matches('@'))
        .filter(|d| !d.is_empty())
        .collect();

    if normalized_allowed.is_empty() {
        return Ok(());
    }

    let email = email
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AuthError::DomainNotAllowed("email is required when allowed_domains is configured".into())
        })?;

    let Some((local, domain)) = email.split_once('@') else {
        return Err(AuthError::DomainNotAllowed(format!(
            "missing domain in email '{email}'"
        )));
    };

    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return Err(AuthError::DomainNotAllowed(format!(
            "malformed email '{email}'"
        )));
    }

    if normalized_allowed
        .iter()
        .any(|allowed| domain.eq_ignore_ascii_case(allowed))
    {
        Ok(())
    } else {
        Err(AuthError::DomainNotAllowed(domain.to_ascii_lowercase()))
    }
}

pub(crate) fn resolve_identity_salt(
    mode: IdentityNormalizeMode,
    salt_env: Option<&str>,
) -> Result<Option<String>, AuthError> {
    match mode {
        IdentityNormalizeMode::LocalPart => Ok(None),
        IdentityNormalizeMode::Hashed => {
            let var_name = salt_env
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AuthError::Config(
                        "identity_salt_env must be configured when identity_mode is hashed"
                            .to_string(),
                    )
                })?;

            let value = std::env::var(var_name).map_err(|_| {
                AuthError::Config(format!(
                    "environment variable '{var_name}' for identity salt is not set"
                ))
            })?;

            if value.is_empty() {
                return Err(AuthError::Config(format!(
                    "environment variable '{var_name}' for identity salt is empty"
                )));
            }

            Ok(Some(value))
        }
    }
}

fn resolve_config_salt(config: &AuthConfig) -> Result<Option<String>, AuthError> {
    let (mode, salt_env) = match config {
        AuthConfig::Oidc {
            identity_mode,
            identity_salt_env,
            ..
        }
        | AuthConfig::Iap {
            identity_mode,
            identity_salt_env,
            ..
        }
        | AuthConfig::ProxyHeader {
            identity_mode,
            identity_salt_env,
            ..
        } => (*identity_mode, identity_salt_env.as_deref()),
        AuthConfig::None { .. } => return Ok(None),
    };
    resolve_identity_salt(mode, salt_env)
}

fn build_oidc_authenticator(
    config: &AuthConfig,
    salt: Option<String>,
) -> Result<OidcAuthenticator, AuthError> {
    let AuthConfig::Oidc {
        issuer_url,
        jwks_url,
        audience,
        allowed_domains,
        user_id_claim,
        identity_mode,
        ..
    } = config
    else {
        return Err(AuthError::Config("expected OIDC auth config".into()));
    };
    OidcAuthenticator::new(
        issuer_url.clone(),
        jwks_url.clone(),
        audience.clone(),
        allowed_domains.clone(),
        user_id_claim.clone(),
        *identity_mode,
        salt,
    )
}

fn build_iap_authenticator(
    config: &AuthConfig,
    salt: Option<String>,
) -> Result<IapAuthenticator, AuthError> {
    let AuthConfig::Iap {
        audience,
        jwks_url,
        allowed_domains,
        identity_mode,
        ..
    } = config
    else {
        return Err(AuthError::Config("expected IAP auth config".into()));
    };
    IapAuthenticator::new(
        audience.clone(),
        jwks_url.clone(),
        allowed_domains.clone(),
        *identity_mode,
        salt,
    )
}

/// Build an [`Authenticator`] instance from an [`AuthConfig`].
pub fn build_authenticator(config: &AuthConfig) -> Result<Arc<dyn Authenticator>, AuthError> {
    let salt = resolve_config_salt(config)?;
    match config {
        AuthConfig::Oidc { .. } => Ok(Arc::new(build_oidc_authenticator(config, salt)?)),
        AuthConfig::Iap { .. } => Ok(Arc::new(build_iap_authenticator(config, salt)?)),
        AuthConfig::ProxyHeader {
            header_name,
            allowed_domains,
            identity_mode,
            ..
        } => {
            let auth = ProxyHeaderAuthenticator::new(
                header_name,
                allowed_domains.clone(),
                *identity_mode,
                salt,
            )?;
            Ok(Arc::new(auth))
        }
        AuthConfig::None { dev_user_id } => {
            Ok(Arc::new(NoneAuthenticator::new(dev_user_id.clone())))
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use axum::extract::State;
    use axum::routing::get;
    use axum::{Json, Router};
    use jsonwebtoken::{Algorithm, EncodingKey, Header};
    use serde::Serialize;
    use serde_json::{Value, json};
    use tokio::net::TcpListener;
    use tokio::sync::RwLock;
    use tokio::task::JoinHandle;

    pub(crate) const TEST_KEY_1_KID: &str = "test-key-1";
    // Raw PKCS#8 base64 body for an ephemeral test-only P-256 keypair (PEM headers assembled at runtime).
    pub(crate) const TEST_KEY_1_PEM: &str = "\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgu+BynEhhLhk2v1B0\n\
9TRv9ejwjOxo1Cq56iX5A5On2HihRANCAATkh+MW/91rK5P3A640CgfWPw8etzZm\n\
iux/78vpxwUCXsa145OCK2Xf4hdWSrvoajQU2hCnl4lEHF2ueP39I3Fz";

    pub(crate) const TEST_KEY_2_KID: &str = "test-key-2";
    // Raw PKCS#8 base64 body for a second ephemeral test-only P-256 keypair.
    pub(crate) const TEST_KEY_2_PEM: &str = "\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFT7Rb8j6QNDEVZuW\n\
zn/Zt1g0yn4VodiPOy9OmMINdZChRANCAARuo4a7WjF4Rr65sfMK+FadfnZgXBPP\n\
fptrljIG/AvnCA7ugLEfc7HGE0rNkp6amzXYSAaPWuAK3O3A9i4BtRep";

    pub(crate) fn jwk_key_1() -> Value {
        json!({
            "kty": "EC",
            "crv": "P-256",
            "use": "sig",
            "alg": "ES256",
            "kid": TEST_KEY_1_KID,
            "x": "5IfjFv_dayuT9wOuNAoH1j8PHrc2Zorsf-_L6ccFAl4",
            "y": "xrXjk4IrZd_iF1ZKu-hqNBTaEKeXiUQcXa54_f0jcXM"
        })
    }

    pub(crate) fn jwk_key_2() -> Value {
        json!({
            "kty": "EC",
            "crv": "P-256",
            "use": "sig",
            "alg": "ES256",
            "kid": TEST_KEY_2_KID,
            "x": "bqOGu1oxeEa-ubHzCvhWnX52YFwTz36ba5YyBvwL5wg",
            "y": "Du6AsR9zscYTSs2SnpqbNdhIBo9a4Arc7cD2LgG1F6k"
        })
    }

    pub(crate) fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before UNIX_EPOCH")
            .as_secs()
    }

    pub(crate) fn sign_es256<T: Serialize>(kid: Option<&str>, pem_or_b64: &str, claims: &T) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = kid.map(ToString::to_string);
        let assembled = if pem_or_b64.contains("BEGIN") {
            pem_or_b64.to_string()
        } else {
            [
                "-----BEGIN ",
                "PRIVATE KEY-----\n",
                pem_or_b64,
                "\n-----END ",
                "PRIVATE KEY-----",
            ]
            .concat()
        };
        let key = EncodingKey::from_ec_pem(assembled.as_bytes()).expect("valid EC PKCS#8 test key");
        jsonwebtoken::encode(&header, claims, &key).expect("encode ES256 test JWT")
    }

    #[derive(Clone)]
    struct MockServerState {
        base_url: String,
        jwks: Arc<RwLock<Value>>,
        jwks_requests: Arc<AtomicUsize>,
        discovery_requests: Arc<AtomicUsize>,
    }

    pub(crate) struct MockJwksServer {
        pub(crate) base_url: String,
        jwks: Arc<RwLock<Value>>,
        jwks_requests: Arc<AtomicUsize>,
        discovery_requests: Arc<AtomicUsize>,
        handle: JoinHandle<()>,
    }

    impl MockJwksServer {
        pub(crate) async fn start(initial_keys: Vec<Value>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind local test server");
            let addr = listener.local_addr().expect("local addr");
            let base_url = format!("http://{addr}");

            let jwks = Arc::new(RwLock::new(json!({ "keys": initial_keys })));
            let jwks_requests = Arc::new(AtomicUsize::new(0));
            let discovery_requests = Arc::new(AtomicUsize::new(0));

            let state = MockServerState {
                base_url: base_url.clone(),
                jwks: Arc::clone(&jwks),
                jwks_requests: Arc::clone(&jwks_requests),
                discovery_requests: Arc::clone(&discovery_requests),
            };

            let app = Router::new()
                .route(
                    "/.well-known/openid-configuration",
                    get(|State(state): State<MockServerState>| async move {
                        state.discovery_requests.fetch_add(1, Ordering::SeqCst);
                        Json(json!({
                            "issuer": state.base_url,
                            "jwks_uri": format!("{}/jwks", state.base_url),
                        }))
                    }),
                )
                .route(
                    "/jwks",
                    get(|State(state): State<MockServerState>| async move {
                        state.jwks_requests.fetch_add(1, Ordering::SeqCst);
                        let body = state.jwks.read().await.clone();
                        Json(body)
                    }),
                )
                .with_state(state);

            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });

            Self {
                base_url,
                jwks,
                jwks_requests,
                discovery_requests,
                handle,
            }
        }

        pub(crate) fn jwks_url(&self) -> String {
            format!("{}/jwks", self.base_url)
        }

        pub(crate) async fn set_keys(&self, keys: Vec<Value>) {
            *self.jwks.write().await = json!({ "keys": keys });
        }

        pub(crate) fn jwks_request_count(&self) -> usize {
            self.jwks_requests.load(Ordering::SeqCst)
        }

        pub(crate) fn discovery_request_count(&self) -> usize {
            self.discovery_requests.load(Ordering::SeqCst)
        }
    }

    impl Drop for MockJwksServer {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_valid_user_id_slug(s: &str) -> bool {
        let bytes = s.as_bytes();
        if bytes.is_empty() || bytes.len() > 128 {
            return false;
        }
        let first = bytes[0];
        if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
            return false;
        }
        bytes[1..].iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
    }

    #[test]
    fn normalize_user_id_local_part() {
        assert_eq!(
            normalize_user_id("Alice.Smith@Example.COM", IdentityNormalizeMode::LocalPart, None),
            "alice.smith"
        );
        assert_eq!(
            normalize_user_id("  Bob_123  ", IdentityNormalizeMode::LocalPart, None),
            "bob_123"
        );
        assert_eq!(
            normalize_user_id("alice+tag@example.com", IdentityNormalizeMode::LocalPart, None),
            "alice-tag"
        );
        assert_eq!(
            normalize_user_id("___leading@example.com", IdentityNormalizeMode::LocalPart, None),
            "leading"
        );

        let long_id = format!("{}@example.com", "a".repeat(200));
        let normalized = normalize_user_id(&long_id, IdentityNormalizeMode::LocalPart, None);
        assert_eq!(normalized.len(), 128);
        assert!(is_valid_user_id_slug(&normalized));
    }

    #[test]
    fn normalize_user_id_hashed_is_deterministic_and_valid_slug() {
        let h1 = normalize_user_id(
            "Alice.Smith@Example.COM",
            IdentityNormalizeMode::Hashed,
            Some("salt-a"),
        );
        let h2 = normalize_user_id("alice.smith", IdentityNormalizeMode::Hashed, Some("salt-a"));
        let h3 = normalize_user_id(
            "Alice.Smith@Example.COM",
            IdentityNormalizeMode::Hashed,
            Some("salt-b"),
        );

        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
        assert_eq!(h1.len(), 32);
        assert!(is_valid_user_id_slug(&h1));
        assert!(
            h1.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        );
    }

    #[test]
    fn check_allowed_domain_rules() {
        // Empty allowlist permits missing or arbitrary email.
        assert!(check_allowed_domain(None, &[]).is_ok());
        assert!(check_allowed_domain(Some("user@any.org"), &[]).is_ok());

        let domains = vec!["Example.COM".to_string(), "corp.internal".to_string()];
        assert!(check_allowed_domain(Some("alice@example.com"), &domains).is_ok());
        assert!(check_allowed_domain(Some("bob@CORP.INTERNAL"), &domains).is_ok());

        assert!(matches!(
            check_allowed_domain(Some("eve@evil.org"), &domains),
            Err(AuthError::DomainNotAllowed(_))
        ));
        assert!(matches!(
            check_allowed_domain(None, &domains),
            Err(AuthError::DomainNotAllowed(_))
        ));
        assert!(matches!(
            check_allowed_domain(Some("not-an-email"), &domains),
            Err(AuthError::DomainNotAllowed(_))
        ));
        assert!(matches!(
            check_allowed_domain(Some("a@b@example.com"), &domains),
            Err(AuthError::DomainNotAllowed(_))
        ));
    }

    #[test]
    fn auth_config_serde_defaults_and_build() {
        let oidc_cfg: AuthConfig = serde_json::from_str(
            r#"{
                "provider": "oidc",
                "issuer_url": "https://issuer.example.com",
                "audience": "my-client"
            }"#,
        )
        .unwrap();
        match &oidc_cfg {
            AuthConfig::Oidc {
                user_id_claim,
                identity_mode,
                ..
            } => {
                assert_eq!(user_id_claim, "email");
                assert_eq!(*identity_mode, IdentityNormalizeMode::LocalPart);
            }
            _ => panic!("expected Oidc variant"),
        }
        assert_eq!(build_authenticator(&oidc_cfg).unwrap().provider(), "oidc");

        let iap_cfg: AuthConfig = serde_json::from_str(
            r#"{
                "provider": "iap",
                "audience": "/projects/123/global/backendServices/456"
            }"#,
        )
        .unwrap();
        match &iap_cfg {
            AuthConfig::Iap { jwks_url, .. } => {
                assert_eq!(jwks_url, DEFAULT_IAP_JWKS_URL);
            }
            _ => panic!("expected Iap variant"),
        }
        assert_eq!(build_authenticator(&iap_cfg).unwrap().provider(), "iap");

        let proxy_cfg: AuthConfig = serde_json::from_str(r#"{"provider": "proxy_header"}"#).unwrap();
        match &proxy_cfg {
            AuthConfig::ProxyHeader { header_name, .. } => {
                assert_eq!(header_name, DEFAULT_PROXY_HEADER);
            }
            _ => panic!("expected ProxyHeader variant"),
        }
        assert_eq!(
            build_authenticator(&proxy_cfg).unwrap().provider(),
            "proxy_header"
        );

        let none_cfg: AuthConfig =
            serde_json::from_str(r#"{"provider": "none", "dev_user_id": "alice"}"#).unwrap();
        assert_eq!(build_authenticator(&none_cfg).unwrap().provider(), "none");
    }

    #[test]
    fn build_authenticator_rejects_invalid_configs() {
        let missing_urls = AuthConfig::Oidc {
            issuer_url: None,
            jwks_url: None,
            audience: "aud".to_string(),
            allowed_domains: vec![],
            user_id_claim: "email".to_string(),
            identity_mode: IdentityNormalizeMode::LocalPart,
            identity_salt_env: None,
        };
        assert!(matches!(
            build_authenticator(&missing_urls),
            Err(AuthError::Config(_))
        ));

        let hashed_without_salt_env = AuthConfig::ProxyHeader {
            header_name: "X-Forwarded-User".to_string(),
            allowed_domains: vec![],
            identity_mode: IdentityNormalizeMode::Hashed,
            identity_salt_env: None,
        };
        assert!(matches!(
            build_authenticator(&hashed_without_salt_env),
            Err(AuthError::Config(_))
        ));
    }
}
