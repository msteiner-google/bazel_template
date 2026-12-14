use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::post;
use subtle::ConstantTimeEq;

use crate::{EnvelopeHandler, IngestError, PayloadFormat, RawEnvelope, sha256_hex};

const SOURCE_KIND: &str = "http_ingest";
const IDEMPOTENCY_KEY_HEADER: &str = "x-idempotency-key";

#[derive(Clone)]
struct HttpIngestState {
    expected_bearer_token: Option<String>,
    max_bytes: usize,
    handler: Arc<dyn EnvelopeHandler>,
}

/// Builds an Axum router accepting raw JSON or Protobuf POST payloads at `path`.
///
/// If `bearer_token_env` is provided and the referenced environment variable is set and
/// non-empty, every request must include a matching `Authorization: Bearer <token>` header
/// verified in constant time via `subtle::ConstantTimeEq`.
pub fn http_ingest_router(
    path: &str,
    bearer_token_env: Option<String>,
    max_bytes: usize,
    handler: Arc<dyn EnvelopeHandler>,
) -> Router {
    let expected_bearer_token = bearer_token_env
        .as_deref()
        .and_then(|var| std::env::var(var).ok())
        .filter(|val| !val.is_empty());

    let state = HttpIngestState {
        expected_bearer_token,
        max_bytes,
        handler,
    };

    Router::new()
        .route(path, post(handle_http_ingest))
        .layer(DefaultBodyLimit::disable())
        .with_state(state)
}

fn verify_bearer_auth(headers: &HeaderMap, expected: &str) -> bool {
    let Some(provided) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
    else {
        return false;
    };

    bool::from(provided.as_bytes().ct_eq(expected.as_bytes()))
}

fn detect_http_format(headers: &HeaderMap) -> PayloadFormat {
    let Some(raw) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return PayloadFormat::Auto;
    };

    let media_type = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    match media_type.as_str() {
        "application/x-protobuf" | "application/protobuf" => PayloadFormat::ProtoBinary,
        "application/json" => PayloadFormat::Json,
        _ => PayloadFormat::Auto,
    }
}

fn extract_safe_headers(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (name, value) in headers {
        if *name == header::AUTHORIZATION {
            continue;
        }
        if let Ok(val_str) = value.to_str() {
            out.insert(name.as_str().to_ascii_lowercase(), val_str.to_string());
        }
    }
    out
}

fn check_bearer_auth(state: &HttpIngestState, headers: &HeaderMap) -> Result<(), StatusCode> {
    let unauthorized = state
        .expected_bearer_token
        .as_deref()
        .is_some_and(|expected| !verify_bearer_auth(headers, expected));

    if unauthorized {
        tracing::warn!(
            source_kind = SOURCE_KIND,
            "rejecting unauthenticated http_ingest request"
        );
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

fn check_http_content_length(headers: &HeaderMap, max_bytes: usize) -> Result<(), StatusCode> {
    let oversized = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&len| len > max_bytes);

    if let Some(content_length) = oversized {
        tracing::warn!(
            source_kind = SOURCE_KIND,
            content_length,
            max_bytes,
            "rejecting oversized http_ingest request via Content-Length"
        );
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok(())
}

fn classify_body_read_error(err: &impl std::fmt::Display, max_bytes: usize) -> StatusCode {
    let msg = err.to_string();
    tracing::warn!(
        source_kind = SOURCE_KIND,
        error = %msg,
        max_bytes,
        "failed to read http_ingest body"
    );
    if msg.to_ascii_lowercase().contains("limit") {
        StatusCode::PAYLOAD_TOO_LARGE
    } else {
        StatusCode::BAD_REQUEST
    }
}

async fn read_http_body(body: Body, max_bytes: usize) -> Result<Vec<u8>, StatusCode> {
    let bytes = to_bytes(body, max_bytes)
        .await
        .map_err(|err| classify_body_read_error(&err, max_bytes))?;

    if bytes.len() > max_bytes {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok(bytes.to_vec())
}

fn build_http_envelope(headers: &HeaderMap, bytes: Vec<u8>) -> RawEnvelope {
    let content_type = detect_http_format(headers);
    let message_id = headers
        .get(IDEMPOTENCY_KEY_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| sha256_hex(&bytes));

    RawEnvelope {
        message_id,
        source_kind: SOURCE_KIND,
        content_type,
        bytes,
        headers: extract_safe_headers(headers),
    }
}

fn map_http_handler_error(message_id: &str, err: IngestError) -> StatusCode {
    if matches!(err, IngestError::PayloadTooLarge) {
        return StatusCode::PAYLOAD_TOO_LARGE;
    }
    if let IngestError::TransientFailure(ref inner) = err {
        tracing::warn!(
            source_kind = SOURCE_KIND,
            message_id = %message_id,
            error = %inner,
            "transient ingest error on http_ingest"
        );
        return StatusCode::SERVICE_UNAVAILABLE;
    }

    tracing::warn!(
        source_kind = SOURCE_KIND,
        message_id = %message_id,
        error = %err,
        "permanent ingest error on http_ingest"
    );
    StatusCode::BAD_REQUEST
}

async fn process_http_ingest(
    state: &HttpIngestState,
    headers: &HeaderMap,
    body: Body,
) -> Result<StatusCode, StatusCode> {
    check_bearer_auth(state, headers)?;
    check_http_content_length(headers, state.max_bytes)?;
    let bytes = read_http_body(body, state.max_bytes).await?;
    let envelope = build_http_envelope(headers, bytes);
    let message_id = envelope.message_id.clone();

    state
        .handler
        .handle(envelope)
        .await
        .map(|()| StatusCode::NO_CONTENT)
        .map_err(|err| map_http_handler_error(&message_id, err))
}

async fn handle_http_ingest(
    State(state): State<HttpIngestState>,
    headers: HeaderMap,
    body: Body,
) -> StatusCode {
    process_http_ingest(&state, &headers, body)
        .await
        .unwrap_or_else(std::convert::identity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use axum::http::Request;
    use tokio::sync::Mutex;
    use tower::ServiceExt;

    struct EnvGuard {
        key: &'static str,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: &str) -> Self {
            // SAFETY: each unit test uses a distinct environment variable key.
            unsafe {
                std::env::set_var(key, value);
            }
            Self { key }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            // SAFETY: each unit test uses a distinct environment variable key.
            unsafe {
                std::env::remove_var(self.key);
            }
        }
    }

    #[derive(Default)]
    struct MockHandler {
        received: Mutex<Vec<RawEnvelope>>,
        outcome: Mutex<Option<fn() -> Result<(), IngestError>>>,
    }

    impl MockHandler {
        fn returning(f: fn() -> Result<(), IngestError>) -> Arc<Self> {
            Arc::new(Self {
                received: Mutex::new(Vec::new()),
                outcome: Mutex::new(Some(f)),
            })
        }
    }

    #[async_trait]
    impl EnvelopeHandler for MockHandler {
        async fn handle(&self, envelope: RawEnvelope) -> Result<(), IngestError> {
            self.received.lock().await.push(envelope);
            if let Some(f) = *self.outcome.lock().await {
                return f();
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn valid_json_and_protobuf_with_bearer_auth_return_204() {
        let env_key = "PLATFORM_INGEST_TEST_TOKEN_VALID";
        let _guard = EnvGuard::set(env_key, "s3cr3t-token");

        let handler = Arc::new(MockHandler::default());
        let router = http_ingest_router(
            "/v1/ingest",
            Some(env_key.to_string()),
            4096,
            handler.clone(),
        );

        let json_req = Request::builder()
            .method("POST")
            .uri("/v1/ingest")
            .header(header::AUTHORIZATION, "Bearer s3cr3t-token")
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .header("x-idempotency-key", "idem-1")
            .body(Body::from(r#"{"event":"a"}"#))
            .unwrap();
        let json_resp = router.clone().oneshot(json_req).await.unwrap();
        assert_eq!(json_resp.status(), StatusCode::NO_CONTENT);

        let proto_bytes = vec![0x08u8, 0x96, 0x01];
        let proto_req = Request::builder()
            .method("POST")
            .uri("/v1/ingest")
            .header(header::AUTHORIZATION, "Bearer s3cr3t-token")
            .header(header::CONTENT_TYPE, "application/x-protobuf")
            .body(Body::from(proto_bytes.clone()))
            .unwrap();
        let proto_resp = router.oneshot(proto_req).await.unwrap();
        assert_eq!(proto_resp.status(), StatusCode::NO_CONTENT);

        let received = handler.received.lock().await;
        assert_eq!(received.len(), 2);
        assert_eq!(received[0].message_id, "idem-1");
        assert_eq!(received[0].content_type, PayloadFormat::Json);
        assert!(!received[0].headers.contains_key("authorization"));

        assert_eq!(received[1].message_id, sha256_hex(&proto_bytes));
        assert_eq!(received[1].content_type, PayloadFormat::ProtoBinary);
        assert_eq!(received[1].bytes, proto_bytes);
    }

    #[tokio::test]
    async fn missing_or_wrong_bearer_token_returns_401() {
        let env_key = "PLATFORM_INGEST_TEST_TOKEN_AUTH_FAIL";
        let _guard = EnvGuard::set(env_key, "expected-token");

        let handler = Arc::new(MockHandler::default());
        let router = http_ingest_router(
            "/v1/ingest",
            Some(env_key.to_string()),
            4096,
            handler.clone(),
        );

        let missing_req = Request::builder()
            .method("POST")
            .uri("/v1/ingest")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let missing_resp = router.clone().oneshot(missing_req).await.unwrap();
        assert_eq!(missing_resp.status(), StatusCode::UNAUTHORIZED);

        let wrong_req = Request::builder()
            .method("POST")
            .uri("/v1/ingest")
            .header(header::AUTHORIZATION, "Bearer wrong-token")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let wrong_resp = router.oneshot(wrong_req).await.unwrap();
        assert_eq!(wrong_resp.status(), StatusCode::UNAUTHORIZED);

        assert!(handler.received.lock().await.is_empty());
    }

    #[tokio::test]
    async fn oversized_payload_returns_413() {
        let handler = Arc::new(MockHandler::default());
        let router = http_ingest_router("/v1/ingest", None, 16, handler.clone());

        let req = Request::builder()
            .method("POST")
            .uri("/v1/ingest")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(vec![b'a'; 64]))
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(handler.received.lock().await.is_empty());
    }

    #[tokio::test]
    async fn validation_error_returns_400() {
        let handler =
            MockHandler::returning(|| Err(IngestError::ValidationFailed("missing field".into())));
        let router = http_ingest_router("/v1/ingest", None, 4096, handler);

        let req = Request::builder()
            .method("POST")
            .uri("/v1/ingest")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn transient_error_returns_503() {
        let handler =
            MockHandler::returning(|| Err(IngestError::TransientFailure("backend timeout".into())));
        let router = http_ingest_router("/v1/ingest", None, 4096, handler);

        let req = Request::builder()
            .method("POST")
            .uri("/v1/ingest")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
