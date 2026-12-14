use async_trait::async_trait;
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Map, Value};

use crate::jwks::JwksCache;
use crate::{
    AuthError, AuthenticatedUser, Authenticator, IdentityNormalizeMode, check_allowed_domain,
    normalize_user_id,
};

/// OIDC Bearer JWT authenticator verifying RS256 and ES256 tokens against a JWKS
/// endpoint (configured directly via `jwks_url` or discovered from `issuer_url`).
#[derive(Debug)]
pub struct OidcAuthenticator {
    issuer_url: Option<String>,
    audience: String,
    allowed_domains: Vec<String>,
    user_id_claim: String,
    identity_mode: IdentityNormalizeMode,
    identity_salt: Option<String>,
    jwks: JwksCache,
}

impl OidcAuthenticator {
    pub fn new(
        issuer_url: Option<String>,
        jwks_url: Option<String>,
        audience: String,
        allowed_domains: Vec<String>,
        user_id_claim: String,
        identity_mode: IdentityNormalizeMode,
        identity_salt: Option<String>,
    ) -> Result<Self, AuthError> {
        let issuer_url = issuer_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let jwks_url = jwks_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let audience = audience.trim().to_string();
        let user_id_claim = user_id_claim.trim().to_string();

        if audience.is_empty() {
            return Err(AuthError::Config("OIDC audience must not be empty".into()));
        }
        if user_id_claim.is_empty() {
            return Err(AuthError::Config(
                "OIDC user_id_claim must not be empty".into(),
            ));
        }

        let jwks = build_jwks_cache(jwks_url.as_deref(), issuer_url.as_deref())?;

        Ok(Self {
            issuer_url,
            audience,
            allowed_domains,
            user_id_claim,
            identity_mode,
            identity_salt,
            jwks,
        })
    }

    async fn verify_jwt(&self, token: &str) -> Result<Map<String, Value>, AuthError> {
        let header = jsonwebtoken::decode_header(token)
            .map_err(|e| AuthError::InvalidToken(format!("malformed JWT header: {e}")))?;

        if !matches!(header.alg, Algorithm::RS256 | Algorithm::ES256) {
            return Err(AuthError::InvalidToken(format!(
                "unsupported OIDC JWT algorithm: {:?}",
                header.alg
            )));
        }

        let jwk = self
            .jwks
            .get_jwk(header.kid.as_deref(), header.alg)
            .await?;

        let decoding_key = DecodingKey::from_jwk(&jwk).map_err(|e| {
            AuthError::InvalidToken(format!("failed to build decoding key from JWK: {e}"))
        })?;

        let mut validation = Validation::new(header.alg);
        validation.validate_exp = true;
        validation.validate_aud = true;
        validation.set_audience(&[&self.audience]);
        if let Some(ref issuer) = self.issuer_url {
            validation.set_issuer(&[issuer.as_str()]);
        }

        let token_data =
            jsonwebtoken::decode::<Map<String, Value>>(token, &decoding_key, &validation)
                .map_err(|e| AuthError::InvalidToken(format!("OIDC JWT verification failed: {e}")))?;
        Ok(token_data.claims)
    }

    fn user_from_claims(&self, claims: &Map<String, Value>) -> Result<AuthenticatedUser, AuthError> {
        let raw_user_id = claims
            .get(&self.user_id_claim)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AuthError::InvalidToken(format!(
                    "OIDC JWT missing required string claim '{}'",
                    self.user_id_claim
                ))
            })?;

        let email = claims
            .get("email")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| raw_user_id.contains('@').then(|| raw_user_id.to_string()));

        check_allowed_domain(email.as_deref(), &self.allowed_domains)?;

        let user_id = normalize_user_id(
            raw_user_id,
            self.identity_mode,
            self.identity_salt.as_deref(),
        );
        if user_id.is_empty() {
            return Err(AuthError::InvalidToken(format!(
                "OIDC claim '{}' normalized to an empty user_id",
                self.user_id_claim
            )));
        }

        Ok(AuthenticatedUser {
            user_id,
            email,
            provider: self.provider(),
        })
    }
}

fn build_jwks_cache(
    jwks_url: Option<&str>,
    issuer_url: Option<&str>,
) -> Result<JwksCache, AuthError> {
    if let Some(url) = jwks_url {
        return JwksCache::from_static_url(url.to_string());
    }
    if let Some(issuer) = issuer_url {
        return JwksCache::from_oidc_discovery(issuer.to_string());
    }
    Err(AuthError::Config(
        "OIDC requires either jwks_url or issuer_url".into(),
    ))
}

fn extract_bearer_token(headers: &HeaderMap) -> Result<Option<&str>, AuthError> {
    let Some(raw_auth) = headers.get(AUTHORIZATION) else {
        return Ok(None);
    };

    let raw_auth = raw_auth.to_str().map_err(|_| {
        AuthError::InvalidToken("Authorization header contains non-UTF-8 bytes".into())
    })?;

    let Some((scheme, token)) = raw_auth.trim().split_once(' ') else {
        return Err(AuthError::InvalidToken(
            "Authorization header must use Bearer scheme".into(),
        ));
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(AuthError::InvalidToken(format!(
            "unsupported Authorization scheme '{scheme}'"
        )));
    }
    let token = token.trim();
    if token.is_empty() {
        return Err(AuthError::InvalidToken("empty Bearer token".into()));
    }
    Ok(Some(token))
}

#[async_trait]
impl Authenticator for OidcAuthenticator {
    fn provider(&self) -> &'static str {
        "oidc"
    }

    async fn authenticate(
        &self,
        headers: &HeaderMap,
    ) -> Result<Option<AuthenticatedUser>, AuthError> {
        let Some(token) = extract_bearer_token(headers)? else {
            return Ok(None);
        };
        let claims = self.verify_jwt(token).await?;
        self.user_from_claims(&claims).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use axum::http::header::HeaderValue;
    use jsonwebtoken::{Algorithm, EncodingKey, Header};
    use serde_json::json;

    use super::*;
    use crate::test_support::{
        MockJwksServer, TEST_KEY_1_KID, TEST_KEY_1_PEM, TEST_KEY_2_KID, TEST_KEY_2_PEM,
        jwk_key_1, jwk_key_2, now_secs, sign_es256,
    };

    fn bearer_headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        headers
    }

    #[tokio::test]
    async fn missing_header_returns_none_and_malformed_returns_invalid_token() {
        let auth = OidcAuthenticator::new(
            Some("https://issuer.example.com".into()),
            Some("https://issuer.example.com/jwks".into()),
            "my-aud".into(),
            vec![],
            "email".into(),
            IdentityNormalizeMode::LocalPart,
            None,
        )
        .unwrap();
        assert_eq!(auth.provider(), "oidc");

        assert_eq!(auth.authenticate(&HeaderMap::new()).await.unwrap(), None);

        let err = auth
            .authenticate(&bearer_headers("not-a-valid-jwt"))
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::InvalidToken(_)));

        let mut basic = HeaderMap::new();
        basic.insert(AUTHORIZATION, HeaderValue::from_static("Basic dXNlcjpwYXNz"));
        assert!(matches!(
            auth.authenticate(&basic).await.unwrap_err(),
            AuthError::InvalidToken(_)
        ));

        // Reject symmetric HS256 tokens before ever fetching JWKS.
        let hs256_token = jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &json!({"sub": "alice", "exp": now_secs() + 300}),
            &EncodingKey::from_secret(b"secret"),
        )
        .unwrap();
        assert!(matches!(
            auth.authenticate(&bearer_headers(&hs256_token))
                .await
                .unwrap_err(),
            AuthError::InvalidToken(_)
        ));
    }

    #[tokio::test]
    async fn verifies_es256_jwt_with_discovery_caching_and_kid_rotation() {
        let server = MockJwksServer::start(vec![jwk_key_1()]).await;
        let auth = OidcAuthenticator::new(
            Some(server.base_url.clone()),
            None, // triggers OIDC discovery
            "dashboard-client".into(),
            vec!["example.com".into()],
            "email".into(),
            IdentityNormalizeMode::LocalPart,
            None,
        )
        .unwrap();

        let exp = now_secs() + 300;
        let token1 = sign_es256(
            Some(TEST_KEY_1_KID),
            TEST_KEY_1_PEM,
            &json!({
                "iss": server.base_url,
                "aud": "dashboard-client",
                "exp": exp,
                "email": "Alice.Dev@Example.com",
                "sub": "user-123"
            }),
        );

        let user = auth
            .authenticate(&bearer_headers(&token1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(user.user_id, "alice.dev");
        assert_eq!(user.email.as_deref(), Some("Alice.Dev@Example.com"));
        assert_eq!(user.provider, "oidc");
        assert_eq!(server.discovery_request_count(), 1);
        assert_eq!(server.jwks_request_count(), 1);

        // Second request with same kid uses cached JWKS without another HTTP fetch.
        let _ = auth
            .authenticate(&bearer_headers(&token1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(server.jwks_request_count(), 1);

        // Rotate keys on server and send a JWT signed with test-key-2.
        server.set_keys(vec![jwk_key_1(), jwk_key_2()]).await;
        let token2 = sign_es256(
            Some(TEST_KEY_2_KID),
            TEST_KEY_2_PEM,
            &json!({
                "iss": server.base_url,
                "aud": "dashboard-client",
                "exp": exp,
                "email": "bob@example.com"
            }),
        );
        let user2 = auth
            .authenticate(&bearer_headers(&token2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(user2.user_id, "bob");
        assert_eq!(server.discovery_request_count(), 1);
        assert_eq!(server.jwks_request_count(), 2);

        // Wrong audience fails.
        let bad_aud = sign_es256(
            Some(TEST_KEY_1_KID),
            TEST_KEY_1_PEM,
            &json!({
                "iss": server.base_url,
                "aud": "wrong-client",
                "exp": exp,
                "email": "alice@example.com"
            }),
        );
        assert!(matches!(
            auth.authenticate(&bearer_headers(&bad_aud))
                .await
                .unwrap_err(),
            AuthError::InvalidToken(_)
        ));

        // Expired token fails.
        let expired = sign_es256(
            Some(TEST_KEY_1_KID),
            TEST_KEY_1_PEM,
            &json!({
                "iss": server.base_url,
                "aud": "dashboard-client",
                "exp": 1_000_000_000u64,
                "email": "alice@example.com"
            }),
        );
        assert!(matches!(
            auth.authenticate(&bearer_headers(&expired))
                .await
                .unwrap_err(),
            AuthError::InvalidToken(_)
        ));

        // Disallowed domain fails with DomainNotAllowed.
        let wrong_domain = sign_es256(
            Some(TEST_KEY_1_KID),
            TEST_KEY_1_PEM,
            &json!({
                "iss": server.base_url,
                "aud": "dashboard-client",
                "exp": exp,
                "email": "mallory@untrusted.org"
            }),
        );
        assert!(matches!(
            auth.authenticate(&bearer_headers(&wrong_domain))
                .await
                .unwrap_err(),
            AuthError::DomainNotAllowed(_)
        ));
    }

    #[tokio::test]
    async fn supports_custom_claim_and_hashed_identity_mode() {
        let server = MockJwksServer::start(vec![jwk_key_1()]).await;
        let auth = OidcAuthenticator::new(
            None,
            Some(server.jwks_url()),
            "dashboard-client".into(),
            vec![],
            "preferred_username".into(),
            IdentityNormalizeMode::Hashed,
            Some("oidc-salt".into()),
        )
        .unwrap();

        let token = sign_es256(
            Some(TEST_KEY_1_KID),
            TEST_KEY_1_PEM,
            &json!({
                "aud": "dashboard-client",
                "exp": now_secs() + 300,
                "preferred_username": "Carol.Eng",
                "email": "carol.eng@example.com"
            }),
        );

        let user = auth
            .authenticate(&bearer_headers(&token))
            .await
            .unwrap()
            .unwrap();
        let expected = normalize_user_id(
            "carol.eng",
            IdentityNormalizeMode::Hashed,
            Some("oidc-salt"),
        );
        assert_eq!(user.user_id, expected);
        assert_eq!(user.email.as_deref(), Some("carol.eng@example.com"));
        assert_eq!(user.provider, "oidc");
    }
}
