use async_trait::async_trait;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method, StatusCode};
use std::collections::BTreeMap;
use std::time::Duration;
use tracing::warn;

use crate::{OutboundRecord, PayloadEncoding, PublishReceipt, RecordSink, SinkError, SinkHealth};

const DEFAULT_BASE_BACKOFF_MS: u64 = 100;
const MAX_BACKOFF_MS: u64 = 5_000;
const IDEMPOTENCY_HEADER: &str = "x-idempotency-key";

/// Publishes records to an arbitrary HTTP endpoint with idempotency headers,
/// optional bearer token from an environment variable, and exponential backoff
/// retries on `429`, `5xx`, and transport errors.
pub struct HttpSink {
    url: String,
    method: Method,
    encoding: PayloadEncoding,
    bearer_token_env: Option<String>,
    extra_headers: HeaderMap,
    max_retries: u32,
    base_backoff_ms: u64,
    client: Client,
}

struct PreparedRequest<'a> {
    idempotency_key: &'a str,
    idempotency_header: HeaderValue,
    content_type: &'static str,
    body: Vec<u8>,
    bearer_token: Option<String>,
}

enum RetryDecision {
    Retry {
        error: SinkError,
        status: Option<StatusCode>,
        transport_error: Option<String>,
    },
    Fatal(SinkError),
}

fn validate_url(url: String) -> Result<String, SinkError> {
    let trimmed = url.trim().to_string();
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return Err(SinkError::Config(format!(
            "http sink url must start with http:// or https://, got `{trimmed}`"
        )));
    }
    Ok(trimmed)
}

fn parse_extra_headers(extra_headers: BTreeMap<String, String>) -> Result<HeaderMap, SinkError> {
    let mut headers = HeaderMap::new();
    for (name, value) in extra_headers {
        let header_name = HeaderName::from_bytes(name.trim().as_bytes())
            .map_err(|e| SinkError::Config(format!("invalid extra header name `{name}`: {e}")))?;
        let header_value = HeaderValue::from_str(&value).map_err(|e| {
            SinkError::Config(format!("invalid extra header value for `{name}`: {e}"))
        })?;
        headers.insert(header_name, header_value);
    }
    Ok(headers)
}

fn validate_bearer_env(bearer_token_env: &Option<String>) -> Result<(), SinkError> {
    if bearer_token_env
        .as_deref()
        .is_some_and(|v| v.trim().is_empty())
    {
        return Err(SinkError::Config(
            "http sink bearer_token_env cannot be empty when specified".into(),
        ));
    }
    Ok(())
}

fn extract_remote_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-request-id")
        .or_else(|| headers.get("x-message-id"))
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string)
}

impl HttpSink {
    pub fn new(
        url: String,
        method: String,
        encoding: PayloadEncoding,
        bearer_token_env: Option<String>,
        extra_headers: BTreeMap<String, String>,
        timeout_seconds: u64,
        max_retries: u32,
    ) -> Result<Self, SinkError> {
        let trimmed_url = validate_url(url)?;
        if timeout_seconds == 0 {
            return Err(SinkError::Config(
                "http sink timeout_seconds must be greater than 0".into(),
            ));
        }
        validate_bearer_env(&bearer_token_env)?;

        let parsed_method = Method::from_bytes(method.trim().to_ascii_uppercase().as_bytes())
            .map_err(|e| SinkError::Config(format!("invalid HTTP method `{method}`: {e}")))?;
        let headers = parse_extra_headers(extra_headers)?;
        let client = Client::builder()
            .timeout(Duration::from_secs(timeout_seconds))
            .build()
            .map_err(|e| SinkError::Config(format!("failed to build HTTP client: {e}")))?;

        Ok(Self {
            url: trimmed_url,
            method: parsed_method,
            encoding,
            bearer_token_env,
            extra_headers: headers,
            max_retries,
            base_backoff_ms: DEFAULT_BASE_BACKOFF_MS,
            client,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_base_backoff_ms(mut self, ms: u64) -> Self {
        self.base_backoff_ms = ms;
        self
    }

    fn resolve_bearer_token(&self) -> Result<Option<String>, SinkError> {
        let Some(ref env_name) = self.bearer_token_env else {
            return Ok(None);
        };

        let val = std::env::var(env_name).map_err(|_| {
            SinkError::Config(format!(
                "http sink bearer token env var `{env_name}` is not set"
            ))
        })?;
        let trimmed = val.trim().to_string();
        if trimmed.is_empty() {
            return Err(SinkError::Config(format!(
                "http sink bearer token env var `{env_name}` is empty"
            )));
        }
        Ok(Some(trimmed))
    }

    fn encode_payload(&self, record: &OutboundRecord) -> Result<(Vec<u8>, &'static str), SinkError> {
        match self.encoding {
            PayloadEncoding::Json => {
                let json = record.json.as_ref().ok_or_else(|| {
                    SinkError::Permanent(format!(
                        "http json sink requires OutboundRecord.json for record `{}`",
                        record.idempotency_key
                    ))
                })?;
                let bytes = serde_json::to_vec(json).map_err(|e| {
                    SinkError::Permanent(format!("failed to serialize record JSON: {e}"))
                })?;
                Ok((bytes, "application/json"))
            }
            PayloadEncoding::ProtoBinary => {
                let bytes = record.proto_bytes.as_ref().ok_or_else(|| {
                    SinkError::Permanent(format!(
                        "http proto_binary sink requires OutboundRecord.proto_bytes for record `{}`",
                        record.idempotency_key
                    ))
                })?;
                Ok((bytes.clone(), "application/x-protobuf"))
            }
        }
    }

    fn backoff_duration(&self, attempt: u32) -> Duration {
        let shift = attempt.min(10);
        let millis = self
            .base_backoff_ms
            .saturating_mul(1u64 << shift)
            .min(MAX_BACKOFF_MS);
        Duration::from_millis(millis)
    }

    fn prepare_request<'a>(
        &self,
        record: &'a OutboundRecord,
    ) -> Result<PreparedRequest<'a>, SinkError> {
        let (body, content_type) = self.encode_payload(record)?;
        let bearer_token = self.resolve_bearer_token()?;
        let idempotency_header = HeaderValue::from_str(&record.idempotency_key).map_err(|e| {
            SinkError::Permanent(format!(
                "invalid X-Idempotency-Key header value `{}`: {e}",
                record.idempotency_key
            ))
        })?;
        Ok(PreparedRequest {
            idempotency_key: &record.idempotency_key,
            idempotency_header,
            content_type,
            body,
            bearer_token,
        })
    }

    fn build_request(&self, prepared: &PreparedRequest<'_>) -> reqwest::RequestBuilder {
        let mut req = self
            .client
            .request(self.method.clone(), &self.url)
            .headers(self.extra_headers.clone())
            .header(CONTENT_TYPE, prepared.content_type)
            .header(IDEMPOTENCY_HEADER, prepared.idempotency_header.clone())
            .body(prepared.body.clone());
        if let Some(ref token) = prepared.bearer_token {
            req = req.bearer_auth(token);
        }
        req
    }

    async fn handle_response(
        &self,
        resp: reqwest::Response,
        idempotency_key: &str,
    ) -> Result<PublishReceipt, RetryDecision> {
        let status = resp.status();
        let remote_id = extract_remote_id(resp.headers());
        if status.is_success() {
            return Ok(PublishReceipt {
                kind: self.kind(),
                idempotency_key: idempotency_key.to_string(),
                remote_id,
            });
        }

        let resp_body = resp.text().await.unwrap_or_default();
        if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
            let error = SinkError::Transient(format!(
                "http sink received retryable status {status} from {}: {resp_body}",
                self.url
            ));
            return Err(RetryDecision::Retry {
                error,
                status: Some(status),
                transport_error: None,
            });
        }
        if status.is_client_error() {
            return Err(RetryDecision::Fatal(SinkError::Permanent(format!(
                "http sink permanent failure {status} from {}: {resp_body}",
                self.url
            ))));
        }
        Err(RetryDecision::Fatal(SinkError::Http(format!(
            "http sink unexpected status {status} from {}: {resp_body}",
            self.url
        ))))
    }

    async fn send_attempt(
        &self,
        prepared: &PreparedRequest<'_>,
    ) -> Result<PublishReceipt, RetryDecision> {
        let resp = self.build_request(prepared).send().await.map_err(|err| {
            let error = SinkError::Transient(format!(
                "http sink transport error to {}: {err}",
                self.url
            ));
            RetryDecision::Retry {
                error,
                status: None,
                transport_error: Some(err.to_string()),
            }
        })?;
        self.handle_response(resp, prepared.idempotency_key).await
    }

    async fn wait_before_retry(
        &self,
        attempt: u32,
        status: Option<StatusCode>,
        transport_error: Option<&str>,
    ) {
        let delay = self.backoff_duration(attempt);
        if let Some(status) = status {
            warn!(
                attempt = attempt + 1,
                max_retries = self.max_retries,
                status = %status,
                delay_ms = delay.as_millis() as u64,
                "retrying http sink publish"
            );
        } else if let Some(err) = transport_error {
            warn!(
                attempt = attempt + 1,
                max_retries = self.max_retries,
                delay_ms = delay.as_millis() as u64,
                error = %err,
                "retrying http sink publish after transport error"
            );
        }
        tokio::time::sleep(delay).await;
    }

    async fn execute_attempt(
        &self,
        prepared: &PreparedRequest<'_>,
        attempt: u32,
    ) -> Result<Option<PublishReceipt>, SinkError> {
        match self.send_attempt(prepared).await {
            Ok(receipt) => Ok(Some(receipt)),
            Err(RetryDecision::Fatal(err)) => Err(err),
            Err(RetryDecision::Retry {
                error,
                status,
                transport_error,
            }) => {
                if attempt >= self.max_retries {
                    return Err(error);
                }
                self.wait_before_retry(attempt, status, transport_error.as_deref())
                    .await;
                Ok(None)
            }
        }
    }
}

#[async_trait]
impl RecordSink for HttpSink {
    fn kind(&self) -> &'static str {
        "http"
    }

    async fn check_ready(&self) -> Result<SinkHealth, SinkError> {
        match self.resolve_bearer_token() {
            Ok(_) => Ok(SinkHealth {
                ready: true,
                kind: self.kind(),
                detail: format!("{} {} configured", self.method, self.url),
            }),
            Err(err) => Ok(SinkHealth {
                ready: false,
                kind: self.kind(),
                detail: err.to_string(),
            }),
        }
    }

    async fn publish(&self, record: &OutboundRecord) -> Result<PublishReceipt, SinkError> {
        let prepared = self.prepare_request(record)?;
        for attempt in 0..=self.max_retries {
            if let Some(receipt) = self.execute_attempt(&prepared, attempt).await? {
                return Ok(receipt);
            }
        }
        Err(SinkError::Transient(format!(
            "http sink exhausted retries for {}",
            self.url
        )))
    }
}
