use async_trait::async_trait;
use axum::http::HeaderMap;
use axum::http::header::HeaderName;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::Deserialize;

use crate::jwks::JwksCache;
use crate::{
    AuthError, AuthenticatedUser, Authenticator, IdentityNormalizeMode, check_allowed_domain,
    normalize_user_id,
};

pub const IAP_JWT_HEADER: &str = "X-Goog-IAP-JWT-Assertion";
pub const IAP_ISSUER: &str = "https://cloud.google.com/iap";

const IAP_JWT_HEADER_NAME: HeaderName = HeaderName::from_static("x-goog-iap-jwt-assertion");

#[derive(Debug, Deserialize)]
struct IapClaims {
    email: Option<String>,
    sub: Option<String>,
}

/// Google Cloud Identity-Aware Proxy (IAP) authenticator.
///
/// Strictly verifies the ES256-signed `X-Goog-IAP-JWT-Assertion` header against
/// the configured IAP JWKS endpoint, enforcing `iss == "https://cloud.google.com/iap"`,
/// `aud == audience`, `exp`, and optional `allowed_domains`.
///
/// Never reads or trusts raw `X-Goog-Authenticated-User-Email` headers.
#[derive(Debug)]
pub struct IapAuthenticator {
    audience: String,
    allowed_domains: Vec<String>,
    identity_mode: IdentityNormalizeMode,
    identity_salt: Option<String>,
    jwks: JwksCache,
}

impl IapAuthenticator {
    pub fn new(
        audience: String,
        jwks_url: String,
        allowed_domains: Vec<String>,
        identity_mode: IdentityNormalizeMode,
        identity_salt: Option<String>,
    ) -> Result<Self, AuthError> {
        let audience = audience.trim().to_string();
        let jwks_url = jwks_url.trim().to_string();

        if audience.is_empty() {
            return Err(AuthError::Config("IAP audience must not be empty".into()));
        }
        if jwks_url.is_empty() {
            return Err(AuthError::Config("IAP jwks_url must not be empty".into()));
        }

        let jwks = JwksCache::from_static_url(jwks_url)?;

        Ok(Self {
            audience,
            allowed_domains,
            identity_mode,
            identity_salt,
            jwks,
        })
    }

    async fn verify_assertion(&self, token: &str) -> Result<IapClaims, AuthError> {
        let header = jsonwebtoken::decode_header(token)
            .map_err(|e| AuthError::InvalidToken(format!("malformed IAP JWT header: {e}")))?;

        if header.alg != Algorithm::ES256 {
            return Err(AuthError::InvalidToken(format!(
                "IAP JWT must use ES256, got {:?}",
                header.alg
            )));
        }

        let jwk = self
            .jwks
            .get_jwk(header.kid.as_deref(), Algorithm::ES256)
            .await?;

        let decoding_key = DecodingKey::from_jwk(&jwk).map_err(|e| {
            AuthError::InvalidToken(format!("failed to build decoding key from JWK: {e}"))
        })?;

        let mut validation = Validation::new(Algorithm::ES256);
        validation.validate_exp = true;
        validation.validate_aud = true;
        validation.set_issuer(&[IAP_ISSUER]);
        validation.set_audience(&[&self.audience]);

        let token_data = jsonwebtoken::decode::<IapClaims>(token, &decoding_key, &validation)
            .map_err(|e| AuthError::InvalidToken(format!("IAP JWT verification failed: {e}")))?;
        Ok(token_data.claims)
    }

    fn user_from_claims(&self, claims: IapClaims) -> Result<AuthenticatedUser, AuthError> {
        let email = claims
            .email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        check_allowed_domain(email.as_deref(), &self.allowed_domains)?;

        let sub = claims
            .sub
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let raw_identity = email.as_deref().or(sub).ok_or_else(|| {
            AuthError::InvalidToken("IAP JWT missing both 'email' and 'sub' claims".into())
        })?;

        let user_id = normalize_user_id(
            raw_identity,
            self.identity_mode,
            self.identity_salt.as_deref(),
        );
        if user_id.is_empty() {
            return Err(AuthError::InvalidToken(
                "IAP JWT identity normalized to an empty user_id".into(),
            ));
        }

        Ok(AuthenticatedUser {
            user_id,
            email,
            provider: self.provider(),
        })
    }
}

fn extract_iap_assertion(headers: &HeaderMap) -> Result<Option<&str>, AuthError> {
    let Some(raw_assertion) = headers.get(&IAP_JWT_HEADER_NAME) else {
        return Ok(None);
    };

    let token = raw_assertion
        .to_str()
        .map_err(|_| {
            AuthError::InvalidToken(format!(
                "{IAP_JWT_HEADER} header contains non-UTF-8 bytes"
            ))
        })?
        .trim();

    if token.is_empty() {
        return Err(AuthError::InvalidToken(format!(
            "empty {IAP_JWT_HEADER} header"
        )));
    }
    Ok(Some(token))
}

#[async_trait]
impl Authenticator for IapAuthenticator {
    fn provider(&self) -> &'static str {
        "iap"
    }

    async fn authenticate(
        &self,
        headers: &HeaderMap,
    ) -> Result<Option<AuthenticatedUser>, AuthError> {
        let Some(token) = extract_iap_assertion(headers)? else {
            return Ok(None);
        };
        let claims = self.verify_assertion(token).await?;
        self.user_from_claims(claims).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use axum::http::header::{HeaderName, HeaderValue};
    use jsonwebtoken::{Algorithm, EncodingKey, Header};
    use serde_json::json;

    use super::*;
    use crate::DEFAULT_IAP_JWKS_URL;
    use crate::test_support::{
        MockJwksServer, TEST_KEY_1_KID, TEST_KEY_1_PEM, TEST_KEY_2_KID, TEST_KEY_2_PEM,
        jwk_key_1, jwk_key_2, now_secs, sign_es256,
    };

    fn iap_headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            IAP_JWT_HEADER_NAME,
            HeaderValue::from_str(token).unwrap(),
        );
        headers
    }

    #[tokio::test]
    async fn missing_assertion_returns_none_and_ignores_spoofed_email_header() {
        let auth = IapAuthenticator::new(
            "/projects/123/global/backendServices/456".into(),
            DEFAULT_IAP_JWKS_URL.into(),
            vec![],
            IdentityNormalizeMode::LocalPart,
            None,
        )
        .unwrap();
        assert_eq!(auth.provider(), "iap");

        assert_eq!(auth.authenticate(&HeaderMap::new()).await.unwrap(), None);

        // Must never trust raw X-Goog-Authenticated-User-Email without a verified assertion.
        let mut spoofed = HeaderMap::new();
        spoofed.insert(
            HeaderName::from_static("x-goog-authenticated-user-email"),
            HeaderValue::from_static("accounts.google.com:attacker@example.com"),
        );
        assert_eq!(auth.authenticate(&spoofed).await.unwrap(), None);
    }

    #[tokio::test]
    async fn malformed_or_non_es256_token_returns_invalid_token() {
        let auth = IapAuthenticator::new(
            "/projects/123/global/backendServices/456".into(),
            DEFAULT_IAP_JWKS_URL.into(),
            vec![],
            IdentityNormalizeMode::LocalPart,
            None,
        )
        .unwrap();

        assert!(matches!(
            auth.authenticate(&iap_headers("garbage.jwt")).await.unwrap_err(),
            AuthError::InvalidToken(_)
        ));

        let hs256 = jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &json!({"iss": IAP_ISSUER, "aud": "/projects/123/global/backendServices/456", "exp": now_secs() + 300}),
            &EncodingKey::from_secret(b"secret"),
        )
        .unwrap();
        assert!(matches!(
            auth.authenticate(&iap_headers(&hs256)).await.unwrap_err(),
            AuthError::InvalidToken(_)
        ));
    }

    #[tokio::test]
    async fn verifies_es256_iap_assertion_issuer_audience_domain_and_key_rotation() {
        let server = MockJwksServer::start(vec![jwk_key_1()]).await;
        let audience = "/projects/123/global/backendServices/456".to_string();
        let auth = IapAuthenticator::new(
            audience.clone(),
            server.jwks_url(),
            vec!["google.com".into()],
            IdentityNormalizeMode::LocalPart,
            None,
        )
        .unwrap();

        let exp = now_secs() + 300;
        let valid_token = sign_es256(
            Some(TEST_KEY_1_KID),
            TEST_KEY_1_PEM,
            &json!({
                "iss": IAP_ISSUER,
                "aud": audience,
                "exp": exp,
                "email": "Alice@google.com",
                "sub": "accounts.google.com:112233"
            }),
        );

        let user = auth
            .authenticate(&iap_headers(&valid_token))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(user.user_id, "alice");
        assert_eq!(user.email.as_deref(), Some("Alice@google.com"));
        assert_eq!(user.provider, "iap");
        assert_eq!(server.jwks_request_count(), 1);

        // Rotate IAP key and verify refresh-on-unknown-kid.
        server.set_keys(vec![jwk_key_2()]).await;
        let rotated_token = sign_es256(
            Some(TEST_KEY_2_KID),
            TEST_KEY_2_PEM,
            &json!({
                "iss": IAP_ISSUER,
                "aud": audience,
                "exp": exp,
                "email": "bob@google.com"
            }),
        );
        let user2 = auth
            .authenticate(&iap_headers(&rotated_token))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(user2.user_id, "bob");
        assert_eq!(server.jwks_request_count(), 2);

        // Wrong issuer is rejected.
        let wrong_iss = sign_es256(
            Some(TEST_KEY_2_KID),
            TEST_KEY_2_PEM,
            &json!({
                "iss": "https://evil.example.com",
                "aud": audience,
                "exp": exp,
                "email": "alice@google.com"
            }),
        );
        assert!(matches!(
            auth.authenticate(&iap_headers(&wrong_iss)).await.unwrap_err(),
            AuthError::InvalidToken(_)
        ));

        // Wrong audience is rejected.
        let wrong_aud = sign_es256(
            Some(TEST_KEY_2_KID),
            TEST_KEY_2_PEM,
            &json!({
                "iss": IAP_ISSUER,
                "aud": "/projects/999/global/backendServices/000",
                "exp": exp,
                "email": "alice@google.com"
            }),
        );
        assert!(matches!(
            auth.authenticate(&iap_headers(&wrong_aud)).await.unwrap_err(),
            AuthError::InvalidToken(_)
        ));

        // Disallowed domain is rejected.
        let wrong_domain = sign_es256(
            Some(TEST_KEY_2_KID),
            TEST_KEY_2_PEM,
            &json!({
                "iss": IAP_ISSUER,
                "aud": audience,
                "exp": exp,
                "email": "alice@external.example"
            }),
        );
        assert!(matches!(
            auth.authenticate(&iap_headers(&wrong_domain))
                .await
                .unwrap_err(),
            AuthError::DomainNotAllowed(_)
        ));
    }
}
