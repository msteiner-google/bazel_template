use anyhow::{Context, Result, bail};
use codehealth_sources::CodeHealthSourceConfig;
use platform_auth::{AuthConfig, IdentityNormalizeMode};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct DashboardConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_static_dir")]
    pub static_dir: String,
    #[serde(default = "default_cache_ttl")]
    pub cache_ttl_seconds: u64,
    pub source: CodeHealthSourceConfig,
    pub auth: AuthConfig,
}

fn default_host() -> String {
    "0.0.0.0".to_string()
}

fn default_port() -> u16 {
    8080
}

fn default_static_dir() -> String {
    "/app/static".to_string()
}

fn default_cache_ttl() -> u64 {
    60
}

fn parse_csv_env(name: &str) -> Vec<String> {
    std::env::var(name)
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_identity_mode() -> IdentityNormalizeMode {
    match std::env::var("IDENTITY_MODE")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "hashed" => IdentityNormalizeMode::Hashed,
        _ => IdentityNormalizeMode::LocalPart,
    }
}

fn load_dashboard_yaml() -> Result<Option<DashboardConfig>> {
    let path = std::env::var("DASHBOARD_CONFIG_PATH").unwrap_or_default();
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(trimmed)
        .with_context(|| format!("failed to read DASHBOARD_CONFIG_PATH '{trimmed}'"))?;
    serde_yaml::from_str(&raw)
        .with_context(|| format!("invalid YAML in '{trimmed}'"))
        .map(Some)
}

fn source_from_env() -> Result<CodeHealthSourceConfig> {
    let source_type =
        std::env::var("DASHBOARD_SOURCE_TYPE").unwrap_or_else(|_| "jsonl".to_string());
    match source_type.as_str() {
        "jsonl" => Ok(CodeHealthSourceConfig::Jsonl {
            path: std::env::var("JSONL_SOURCE_PATH")
                .or_else(|_| std::env::var("JSONL_SINK_PATH"))
                .unwrap_or_else(|_| "/data/snapshots.jsonl".to_string()),
        }),
        "bigquery" => Ok(CodeHealthSourceConfig::Bigquery {
            project_id: std::env::var("BQ_PROJECT_ID")
                .context("BQ_PROJECT_ID required for bigquery source")?,
            dataset_prefix: std::env::var("BQ_DATASET_PREFIX")
                .unwrap_or_else(|_| "codehealth".to_string()),
            endpoint_override: std::env::var("BQ_ENDPOINT_OVERRIDE").ok(),
        }),
        "http" => Ok(CodeHealthSourceConfig::Http {
            url: std::env::var("HTTP_SOURCE_URL")
                .context("HTTP_SOURCE_URL required for http source")?,
            bearer_token_env: std::env::var("HTTP_SOURCE_TOKEN_ENV").ok(),
        }),
        other => bail!("unsupported DASHBOARD_SOURCE_TYPE '{other}'"),
    }
}

struct AuthIdentityParams {
    allowed_domains: Vec<String>,
    identity_mode: IdentityNormalizeMode,
    identity_salt_env: Option<String>,
}

fn auth_identity_params() -> AuthIdentityParams {
    let identity_mode = parse_identity_mode();
    let identity_salt_env = matches!(identity_mode, IdentityNormalizeMode::Hashed)
        .then(|| "CODEHEALTH_IDENTITY_SALT".to_string());
    AuthIdentityParams {
        allowed_domains: parse_csv_env("AUTH_ALLOWED_DOMAINS"),
        identity_mode,
        identity_salt_env,
    }
}

fn iap_auth_from_env(params: AuthIdentityParams) -> Result<AuthConfig> {
    Ok(AuthConfig::Iap {
        audience: std::env::var("IAP_AUDIENCE")
            .context("IAP_AUDIENCE required for iap auth provider")?,
        jwks_url: std::env::var("IAP_JWKS_URL").unwrap_or_else(|_| {
            "https://www.gstatic.com/iap/verify/public_key-jwk".to_string()
        }),
        allowed_domains: params.allowed_domains,
        identity_mode: params.identity_mode,
        identity_salt_env: params.identity_salt_env,
    })
}

fn oidc_auth_from_env(params: AuthIdentityParams) -> Result<AuthConfig> {
    Ok(AuthConfig::Oidc {
        issuer_url: std::env::var("OIDC_ISSUER_URL").ok(),
        jwks_url: std::env::var("OIDC_JWKS_URL").ok(),
        audience: std::env::var("OIDC_AUDIENCE")
            .context("OIDC_AUDIENCE required for oidc auth provider")?,
        allowed_domains: params.allowed_domains,
        user_id_claim: std::env::var("OIDC_USER_ID_CLAIM")
            .unwrap_or_else(|_| "email".to_string()),
        identity_mode: params.identity_mode,
        identity_salt_env: params.identity_salt_env,
    })
}

fn auth_from_env() -> Result<AuthConfig> {
    let params = auth_identity_params();
    let provider = std::env::var("AUTH_PROVIDER").unwrap_or_else(|_| "none".to_string());
    if provider == "none" {
        return Ok(AuthConfig::None {
            dev_user_id: std::env::var("DEV_USER_ID")
                .ok()
                .filter(|s| !s.trim().is_empty()),
        });
    }
    if provider == "proxy_header" {
        return Ok(AuthConfig::ProxyHeader {
            header_name: std::env::var("AUTH_PROXY_HEADER")
                .unwrap_or_else(|_| "X-Forwarded-User".to_string()),
            allowed_domains: params.allowed_domains,
            identity_mode: params.identity_mode,
            identity_salt_env: params.identity_salt_env,
        });
    }
    if provider == "iap" {
        return iap_auth_from_env(params);
    }
    if provider == "oidc" {
        return oidc_auth_from_env(params);
    }
    bail!("unsupported AUTH_PROVIDER '{provider}'")
}

fn env_parsed<T: std::str::FromStr>(name: &str, default: impl FnOnce() -> T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|s| s.parse::<T>().ok())
        .unwrap_or_else(default)
}

impl DashboardConfig {
    pub fn from_env_or_file() -> Result<Self> {
        if let Some(cfg) = load_dashboard_yaml()? {
            return Ok(cfg);
        }

        Ok(Self {
            host: std::env::var("HOST").unwrap_or_else(|_| default_host()),
            port: env_parsed("PORT", default_port),
            static_dir: std::env::var("STATIC_DIR").unwrap_or_else(|_| default_static_dir()),
            cache_ttl_seconds: env_parsed("CACHE_TTL_SECONDS", default_cache_ttl),
            source: source_from_env()?,
            auth: auth_from_env()?,
        })
    }
}
