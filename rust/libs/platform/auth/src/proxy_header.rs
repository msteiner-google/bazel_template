use async_trait::async_trait;
use axum::http::HeaderMap;
use axum::http::header::HeaderName;

use crate::{
    AuthError, AuthenticatedUser, Authenticator, IdentityNormalizeMode, check_allowed_domain,
    normalize_user_id,
};

/// Opt-in authenticator for deployments strictly behind a trusted reverse proxy
/// that strips client-supplied headers and injects a verified user header.
#[derive(Debug, Clone)]
pub struct ProxyHeaderAuthenticator {
    header_name: HeaderName,
    allowed_domains: Vec<String>,
    identity_mode: IdentityNormalizeMode,
    identity_salt: Option<String>,
}

impl ProxyHeaderAuthenticator {
    pub fn new(
        header_name: &str,
        allowed_domains: Vec<String>,
        identity_mode: IdentityNormalizeMode,
        identity_salt: Option<String>,
    ) -> Result<Self, AuthError> {
        let trimmed = header_name.trim();
        if trimmed.is_empty() {
            return Err(AuthError::Config(
                "proxy header name must not be empty".to_string(),
            ));
        }
        let header_name = trimmed.parse::<HeaderName>().map_err(|e| {
            AuthError::Config(format!("invalid proxy header name '{trimmed}': {e}"))
        })?;

        Ok(Self {
            header_name,
            allowed_domains,
            identity_mode,
            identity_salt,
        })
    }
}

#[async_trait]
impl Authenticator for ProxyHeaderAuthenticator {
    fn provider(&self) -> &'static str {
        "proxy_header"
    }

    async fn authenticate(
        &self,
        headers: &HeaderMap,
    ) -> Result<Option<AuthenticatedUser>, AuthError> {
        let Some(raw_header) = headers.get(&self.header_name) else {
            return Ok(None);
        };

        let raw_value = raw_header
            .to_str()
            .map_err(|_| {
                AuthError::InvalidToken(format!(
                    "header '{}' contains non-UTF-8 bytes",
                    self.header_name
                ))
            })?
            .trim();

        if raw_value.is_empty() {
            return Ok(None);
        }

        let email = if raw_value.contains('@') {
            Some(raw_value.to_string())
        } else {
            None
        };

        check_allowed_domain(email.as_deref(), &self.allowed_domains)?;

        let user_id = normalize_user_id(
            raw_value,
            self.identity_mode,
            self.identity_salt.as_deref(),
        );
        if user_id.is_empty() {
            return Err(AuthError::InvalidToken(format!(
                "header '{}' normalized to an empty user_id",
                self.header_name
            )));
        }

        Ok(Some(AuthenticatedUser {
            user_id,
            email,
            provider: self.provider(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use axum::http::header::{HeaderName, HeaderValue};

    use super::*;

    fn headers_with(name: &str, value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            name.parse::<HeaderName>().unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
        headers
    }

    #[tokio::test]
    async fn missing_or_empty_header_returns_none() {
        let auth = ProxyHeaderAuthenticator::new(
            "X-Forwarded-User",
            vec![],
            IdentityNormalizeMode::LocalPart,
            None,
        )
        .unwrap();
        assert_eq!(auth.provider(), "proxy_header");

        assert_eq!(auth.authenticate(&HeaderMap::new()).await.unwrap(), None);

        let empty = headers_with("x-forwarded-user", "   ");
        assert_eq!(auth.authenticate(&empty).await.unwrap(), None);
    }

    #[tokio::test]
    async fn extracts_email_and_normalizes_local_part() {
        let auth = ProxyHeaderAuthenticator::new(
            "X-Forwarded-User",
            vec!["example.com".to_string()],
            IdentityNormalizeMode::LocalPart,
            None,
        )
        .unwrap();

        let headers = headers_with("X-Forwarded-User", "Alice.Smith@Example.COM");
        let user = auth.authenticate(&headers).await.unwrap().unwrap();

        assert_eq!(user.user_id, "alice.smith");
        assert_eq!(user.email.as_deref(), Some("Alice.Smith@Example.COM"));
        assert_eq!(user.provider, "proxy_header");
    }

    #[tokio::test]
    async fn extracts_bare_username_without_domain_allowlist() {
        let auth = ProxyHeaderAuthenticator::new(
            "X-Auth-Request-User",
            vec![],
            IdentityNormalizeMode::LocalPart,
            None,
        )
        .unwrap();

        let headers = headers_with("x-auth-request-user", "Bob_Dev");
        let user = auth.authenticate(&headers).await.unwrap().unwrap();

        assert_eq!(user.user_id, "bob_dev");
        assert_eq!(user.email, None);
        assert_eq!(user.provider, "proxy_header");
    }

    #[tokio::test]
    async fn rejects_disallowed_email_domain_and_missing_domain_when_allowlist_set() {
        let auth = ProxyHeaderAuthenticator::new(
            "X-Forwarded-User",
            vec!["corp.example".to_string()],
            IdentityNormalizeMode::LocalPart,
            None,
        )
        .unwrap();

        let wrong_domain = headers_with("X-Forwarded-User", "alice@other.example");
        let err = auth.authenticate(&wrong_domain).await.unwrap_err();
        assert!(matches!(err, AuthError::DomainNotAllowed(_)));

        let bare_user = headers_with("X-Forwarded-User", "alice");
        let err = auth.authenticate(&bare_user).await.unwrap_err();
        assert!(matches!(err, AuthError::DomainNotAllowed(_)));
    }

    #[tokio::test]
    async fn hashes_identity_deterministically_with_hmac() {
        let auth = ProxyHeaderAuthenticator::new(
            "X-Forwarded-User",
            vec!["example.com".to_string()],
            IdentityNormalizeMode::Hashed,
            Some("secret-salt".to_string()),
        )
        .unwrap();

        let headers = headers_with("X-Forwarded-User", "Alice@Example.com");
        let user = auth.authenticate(&headers).await.unwrap().unwrap();

        let expected = normalize_user_id("alice", IdentityNormalizeMode::Hashed, Some("secret-salt"));
        assert_eq!(user.user_id, expected);
        assert_eq!(user.user_id.len(), 32);
        assert!(
            user.user_id
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        );
        assert_eq!(user.email.as_deref(), Some("Alice@Example.com"));
        assert_eq!(user.provider, "proxy_header");
    }
}
