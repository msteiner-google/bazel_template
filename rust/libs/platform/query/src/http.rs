//! Reusable `reqwest` (`rustls-tls`) JSON GET client with bearer auth and exponential backoff.

use std::time::Duration;

use reqwest::StatusCode;
use serde::de::DeserializeOwned;

use crate::QueryError;

const DEFAULT_MAX_RETRIES: u32 = 3;
const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_millis(200);
const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(5);

enum AttemptOutcome<T> {
    Done(Result<T, QueryError>),
    Retry(Duration),
}

/// Reusable HTTP GET JSON client with optional bearer token auth and retry on `429`/`5xx`/transport errors.
#[derive(Debug, Clone)]
pub struct HttpJsonClient {
    client: reqwest::Client,
    bearer_token_env: Option<String>,
    max_retries: u32,
    initial_backoff: Duration,
    max_backoff: Duration,
}

impl HttpJsonClient {
    /// Creates a new `HttpJsonClient` with the specified per-request timeout.
    pub fn new(timeout: Duration) -> Result<Self, QueryError> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| QueryError::Config(format!("failed to build HTTP client: {e}")))?;

        Ok(Self {
            client,
            bearer_token_env: None,
            max_retries: DEFAULT_MAX_RETRIES,
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
        })
    }

    /// Configures an environment variable name whose value is sent as `Authorization: Bearer <token>`.
    pub fn with_bearer_token_env(mut self, env_var: impl Into<String>) -> Self {
        self.bearer_token_env = Some(env_var.into());
        self
    }

    /// Sets the maximum number of retry attempts after the initial request fails.
    pub fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }

    /// Sets the initial and maximum exponential backoff durations.
    pub fn with_backoff(mut self, initial_backoff: Duration, max_backoff: Duration) -> Self {
        self.initial_backoff = initial_backoff;
        self.max_backoff = max_backoff;
        self
    }

    /// Executes an HTTP GET against `url` and deserializes the JSON body into `T`.
    pub async fn get_json<T: DeserializeOwned>(&self, url: &str) -> Result<T, QueryError> {
        self.get_json_with_headers(url, &[]).await
    }

    /// Executes an HTTP GET against `url` with extra headers and deserializes the JSON body into `T`.
    pub async fn get_json_with_headers<T: DeserializeOwned>(
        &self,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<T, QueryError> {
        let bearer_token = self.resolve_bearer_token()?;

        for attempt in 0..=self.max_retries {
            let request = self.build_get_request(url, bearer_token.as_deref(), headers);
            match self.execute_attempt(url, request, attempt).await {
                AttemptOutcome::Done(result) => return result,
                AttemptOutcome::Retry(delay) => tokio::time::sleep(delay).await,
            }
        }

        unreachable!("retry loop always returns on final attempt")
    }

    fn build_get_request(
        &self,
        url: &str,
        bearer_token: Option<&str>,
        headers: &[(&str, &str)],
    ) -> reqwest::RequestBuilder {
        let mut request = self.client.get(url);
        if let Some(token) = bearer_token {
            request = request.bearer_auth(token);
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request
    }

    async fn execute_attempt<T: DeserializeOwned>(
        &self,
        url: &str,
        request: reqwest::RequestBuilder,
        attempt: u32,
    ) -> AttemptOutcome<T> {
        let response = match request.send().await {
            Ok(resp) => resp,
            Err(err) => {
                return self.handle_retryable_http_error(
                    url,
                    attempt,
                    err,
                    "",
                    "HTTP transport error; retrying",
                );
            }
        };
        if response.status().is_success() {
            return self.handle_success_response(url, attempt, response).await;
        }
        self.handle_error_response(url, attempt, response).await
    }

    async fn handle_success_response<T: DeserializeOwned>(
        &self,
        url: &str,
        attempt: u32,
        response: reqwest::Response,
    ) -> AttemptOutcome<T> {
        let bytes = match response.bytes().await {
            Ok(b) => b,
            Err(err) => {
                return self.handle_retryable_http_error(
                    url,
                    attempt,
                    err,
                    " body read",
                    "HTTP response body read failed; retrying",
                );
            }
        };
        let decoded = serde_json::from_slice::<T>(&bytes)
            .map_err(|e| QueryError::Decode(format!("failed to decode JSON from {url}: {e}")));
        AttemptOutcome::Done(decoded)
    }

    async fn handle_error_response<T>(
        &self,
        url: &str,
        attempt: u32,
        response: reqwest::Response,
    ) -> AttemptOutcome<T> {
        let status = response.status();
        let retry_after = parse_retry_after(&response);
        let body = response.text().await.unwrap_or_default();

        if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
            return self.handle_retryable_status(url, status, attempt, retry_after, &body);
        }
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return AttemptOutcome::Done(Err(QueryError::Auth(format!(
                "GET {url} returned HTTP {status}: {body}"
            ))));
        }
        AttemptOutcome::Done(Err(QueryError::Upstream(format!(
            "GET {url} returned HTTP {status}: {body}"
        ))))
    }

    fn handle_retryable_http_error<T>(
        &self,
        url: &str,
        attempt: u32,
        err: reqwest::Error,
        err_context: &str,
        log_msg: &str,
    ) -> AttemptOutcome<T> {
        if attempt < self.max_retries {
            let delay = self.backoff_delay(attempt, None);
            tracing::warn!(
                url = %url,
                attempt = attempt + 1,
                max_attempts = self.max_retries + 1,
                delay_ms = delay.as_millis() as u64,
                error = %err,
                "{}",
                log_msg
            );
            return AttemptOutcome::Retry(delay);
        }
        AttemptOutcome::Done(Err(QueryError::Http(format!(
            "GET {url}{err_context} failed after {} attempts: {err}",
            attempt + 1
        ))))
    }

    fn handle_retryable_status<T>(
        &self,
        url: &str,
        status: StatusCode,
        attempt: u32,
        retry_after: Option<Duration>,
        body: &str,
    ) -> AttemptOutcome<T> {
        if attempt < self.max_retries {
            let delay = self.backoff_delay(attempt, retry_after);
            tracing::warn!(
                url = %url,
                status = %status,
                attempt = attempt + 1,
                max_attempts = self.max_retries + 1,
                delay_ms = delay.as_millis() as u64,
                "retryable HTTP status; backing off"
            );
            return AttemptOutcome::Retry(delay);
        }
        AttemptOutcome::Done(Err(QueryError::Upstream(format!(
            "GET {url} returned HTTP {status} after {} attempts: {body}",
            attempt + 1
        ))))
    }

    fn resolve_bearer_token(&self) -> Result<Option<String>, QueryError> {
        let Some(ref env_var) = self.bearer_token_env else {
            return Ok(None);
        };
        let value = std::env::var(env_var).map_err(|_| {
            QueryError::Auth(format!("bearer token env var `{env_var}` is not set"))
        })?;
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(QueryError::Auth(format!(
                "bearer token env var `{env_var}` is empty"
            )));
        }
        Ok(Some(trimmed.to_string()))
    }

    fn backoff_delay(&self, attempt: u32, retry_after: Option<Duration>) -> Duration {
        if let Some(ra) = retry_after {
            return ra.min(self.max_backoff);
        }
        let factor = 1u32.checked_shl(attempt.min(16)).unwrap_or(u32::MAX);
        self.initial_backoff
            .saturating_mul(factor)
            .min(self.max_backoff)
    }
}

fn parse_retry_after(response: &reqwest::Response) -> Option<Duration> {
    let raw = response.headers().get("retry-after")?.to_str().ok()?;
    let secs = raw.trim().parse::<u64>().ok()?;
    Some(Duration::from_secs(secs))
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use serde_json::json;

    use super::*;
    use crate::test_support::{MockHttpServer, MockResponse};

    struct ScopedEnvVar {
        key: &'static str,
    }

    impl ScopedEnvVar {
        fn set(key: &'static str, value: &str) -> Self {
            // SAFETY: each test uses a unique environment variable name.
            unsafe {
                std::env::set_var(key, value);
            }
            Self { key }
        }
    }

    impl Drop for ScopedEnvVar {
        fn drop(&mut self) {
            // SAFETY: each test uses a unique environment variable name.
            unsafe {
                std::env::remove_var(self.key);
            }
        }
    }

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct FeedPayload {
        status: String,
        items: Vec<u32>,
    }

    #[tokio::test]
    async fn retries_on_503_and_sends_bearer_token() {
        const TOKEN_ENV: &str = "PLATFORM_QUERY_TEST_HTTP_BEARER_503";
        let _token_guard = ScopedEnvVar::set(TOKEN_ENV, "secret-feed-token");

        let server = MockHttpServer::start(2, |idx, _req| {
            if idx == 0 {
                MockResponse::json(503, json!({ "error": "temporarily unavailable" }).to_string())
            } else {
                MockResponse::json(
                    200,
                    json!({ "status": "ok", "items": [1, 2, 3] }).to_string(),
                )
            }
        });

        let client = HttpJsonClient::new(Duration::from_secs(5))
            .expect("build HttpJsonClient")
            .with_bearer_token_env(TOKEN_ENV)
            .with_max_retries(2)
            .with_backoff(Duration::from_millis(5), Duration::from_millis(50));

        let url = format!("{}/api/feed", server.base_url());
        let payload: FeedPayload = client
            .get_json(&url)
            .await
            .expect("GET should succeed after 503 retry");

        assert_eq!(
            payload,
            FeedPayload {
                status: "ok".to_string(),
                items: vec![1, 2, 3],
            }
        );

        let captured = server.finish();
        assert_eq!(captured.len(), 2);
        for req in &captured {
            assert_eq!(req.method, "GET");
            assert_eq!(req.path, "/api/feed");
            assert_eq!(
                req.headers.get("authorization").map(String::as_str),
                Some("Bearer secret-feed-token")
            );
        }
    }

    #[tokio::test]
    async fn missing_bearer_token_env_returns_auth_error() {
        const MISSING_ENV: &str = "PLATFORM_QUERY_TEST_HTTP_MISSING_TOKEN_XYZ";
        let client = HttpJsonClient::new(Duration::from_secs(5))
            .expect("build client")
            .with_bearer_token_env(MISSING_ENV);

        let err = client
            .get_json::<FeedPayload>("http://127.0.0.1:9/never-called")
            .await
            .expect_err("missing env var must fail with Auth error");
        assert!(matches!(err, QueryError::Auth(_)));
    }

    #[tokio::test]
    async fn does_not_retry_on_401() {
        let server = MockHttpServer::start(1, |_idx, _req| {
            MockResponse::json(401, json!({ "error": "unauthorized" }).to_string())
        });

        let client = HttpJsonClient::new(Duration::from_secs(5))
            .expect("build client")
            .with_max_retries(3)
            .with_backoff(Duration::from_millis(5), Duration::from_millis(20));

        let url = format!("{}/protected", server.base_url());
        let err = client
            .get_json::<FeedPayload>(&url)
            .await
            .expect_err("401 must fail immediately");
        assert!(matches!(err, QueryError::Auth(_)));

        let captured = server.finish();
        assert_eq!(captured.len(), 1);
    }
}
