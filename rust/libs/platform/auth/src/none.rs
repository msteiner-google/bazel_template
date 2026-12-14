use async_trait::async_trait;
use axum::http::HeaderMap;

use crate::{AuthError, AuthenticatedUser, Authenticator};

/// Development / single-user authenticator that performs no cryptographic verification.
///
/// When `dev_user_id` is configured, every request authenticates as that user
/// with `email: None` and `provider: "none"`. Otherwise every request returns `Ok(None)`.
#[derive(Debug, Clone)]
pub struct NoneAuthenticator {
    dev_user_id: Option<String>,
}

impl NoneAuthenticator {
    pub fn new(dev_user_id: Option<String>) -> Self {
        let dev_user_id = dev_user_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self { dev_user_id }
    }
}

#[async_trait]
impl Authenticator for NoneAuthenticator {
    fn provider(&self) -> &'static str {
        "none"
    }

    async fn authenticate(&self, _headers: &HeaderMap) -> Result<Option<AuthenticatedUser>, AuthError> {
        Ok(self.dev_user_id.as_ref().map(|user_id| AuthenticatedUser {
            user_id: user_id.clone(),
            email: None,
            provider: self.provider(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderMap;

    use super::*;

    #[tokio::test]
    async fn returns_dev_user_when_configured() {
        let auth = NoneAuthenticator::new(Some("local-dev".to_string()));
        assert_eq!(auth.provider(), "none");

        let user = auth
            .authenticate(&HeaderMap::new())
            .await
            .expect("none auth should not fail")
            .expect("dev user should be present");

        assert_eq!(user.user_id, "local-dev");
        assert_eq!(user.email, None);
        assert_eq!(user.provider, "none");
    }

    #[tokio::test]
    async fn returns_none_when_dev_user_absent_or_blank() {
        let auth_none = NoneAuthenticator::new(None);
        assert_eq!(auth_none.authenticate(&HeaderMap::new()).await.unwrap(), None);

        let auth_blank = NoneAuthenticator::new(Some("   ".to_string()));
        assert_eq!(
            auth_blank.authenticate(&HeaderMap::new()).await.unwrap(),
            None
        );
    }
}
