use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;

use crate::{EnvelopeHandler, IngestError, PayloadFormat, RawEnvelope, sha256_hex};

const SOURCE_KIND: &str = "pubsub_push";

#[derive(Clone)]
struct PubsubPushState {
    max_bytes: usize,
    handler: Arc<dyn EnvelopeHandler>,
}

#[derive(Debug, Deserialize)]
struct PubsubPushEnvelope {
    message: PubsubPushMessage,
    #[serde(default)]
    subscription: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PubsubPushMessage {
    data: String,
    #[serde(rename = "messageId", alias = "message_id", default)]
    message_id: Option<String>,
    #[serde(default)]
    attributes: Option<BTreeMap<String, String>>,
}

/// Builds an Axum router accepting GCP Pub/Sub push JSON envelopes at `path`.
///
/// Permanent errors (oversized payload, invalid JSON/base64, validation failure) map to
/// HTTP 400 so Pub/Sub routes the message to its dead-letter topic instead of retrying
/// forever. Transient failures map to HTTP 503 so Pub/Sub retries with backoff.
pub fn pubsub_push_router(
    path: &str,
    max_bytes: usize,
    handler: Arc<dyn EnvelopeHandler>,
) -> Router {
    let state = PubsubPushState { max_bytes, handler };
    Router::new()
        .route(path, post(handle_pubsub_push))
        .layer(DefaultBodyLimit::disable())
        .with_state(state)
}

fn detect_pubsub_format(attributes: &BTreeMap<String, String>) -> PayloadFormat {
    for (key, value) in attributes {
        let key_lower = key.to_ascii_lowercase();
        let val_lower = value.trim().to_ascii_lowercase();
        if key_lower == "googclient_schemaencoding" && val_lower == "binary" {
            return PayloadFormat::ProtoBinary;
        }
        if (key_lower == "content_type" || key_lower == "content-type")
            && (val_lower.contains("protobuf") || val_lower == "binary")
        {
            return PayloadFormat::ProtoBinary;
        }
    }
    PayloadFormat::Auto
}

async fn handle_pubsub_push(
    State(state): State<PubsubPushState>,
    headers: HeaderMap,
    body: Body,
) -> StatusCode {
    if let Some(content_length) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if content_length > state.max_bytes {
            tracing::warn!(
                source_kind = SOURCE_KIND,
                content_length,
                max_bytes = state.max_bytes,
                "rejecting oversized pubsub push request via Content-Length"
            );
            return StatusCode::BAD_REQUEST;
        }
    }

    let raw_bytes = match to_bytes(body, state.max_bytes).await {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::warn!(
                source_kind = SOURCE_KIND,
                error = %err,
                max_bytes = state.max_bytes,
                "failed to read pubsub push body within max_bytes"
            );
            return StatusCode::BAD_REQUEST;
        }
    };

    if raw_bytes.len() > state.max_bytes {
        tracing::warn!(
            source_kind = SOURCE_KIND,
            size = raw_bytes.len(),
            max_bytes = state.max_bytes,
            "rejecting oversized pubsub push raw body"
        );
        return StatusCode::BAD_REQUEST;
    }

    let push_envelope: PubsubPushEnvelope = match serde_json::from_slice(&raw_bytes) {
        Ok(parsed) => parsed,
        Err(err) => {
            tracing::warn!(
                source_kind = SOURCE_KIND,
                error = %err,
                "invalid pubsub push JSON envelope"
            );
            return StatusCode::BAD_REQUEST;
        }
    };

    let decoded = match STANDARD.decode(push_envelope.message.data.trim()) {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::warn!(
                source_kind = SOURCE_KIND,
                error = %err,
                "invalid base64 in pubsub push message.data"
            );
            return StatusCode::BAD_REQUEST;
        }
    };

    if decoded.len() > state.max_bytes {
        tracing::warn!(
            source_kind = SOURCE_KIND,
            size = decoded.len(),
            max_bytes = state.max_bytes,
            "rejecting oversized decoded pubsub push payload"
        );
        return StatusCode::BAD_REQUEST;
    }

    let mut attributes = push_envelope.message.attributes.unwrap_or_default();
    let content_type = detect_pubsub_format(&attributes);

    if let Some(subscription) = push_envelope.subscription.filter(|s| !s.is_empty()) {
        attributes
            .entry("subscription".to_string())
            .or_insert(subscription);
    }

    let message_id = push_envelope
        .message
        .message_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| sha256_hex(&decoded));

    let envelope = RawEnvelope {
        message_id: message_id.clone(),
        source_kind: SOURCE_KIND,
        content_type,
        bytes: decoded,
        headers: attributes,
    };

    match state.handler.handle(envelope).await {
        Ok(()) => StatusCode::NO_CONTENT,
        Err(
            err @ (IngestError::PayloadTooLarge
            | IngestError::InvalidEncoding(_)
            | IngestError::ValidationFailed(_)),
        ) => {
            tracing::warn!(
                source_kind = SOURCE_KIND,
                message_id = %message_id,
                error = %err,
                "permanent ingest error on pubsub push"
            );
            StatusCode::BAD_REQUEST
        }
        Err(IngestError::TransientFailure(err)) => {
            tracing::warn!(
                source_kind = SOURCE_KIND,
                message_id = %message_id,
                error = %err,
                "transient ingest error on pubsub push"
            );
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use axum::http::Request;
    use tokio::sync::Mutex;
    use tower::ServiceExt;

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

    fn push_request(path: &str, body: String) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap()
    }

    #[tokio::test]
    async fn valid_base64_payload_returns_204_and_preserves_metadata() {
        let handler = Arc::new(MockHandler::default());
        let router = pubsub_push_router("/pubsub/push", 4096, handler.clone());

        let data = STANDARD.encode(br#"{"ok":true}"#);
        let body = serde_json::json!({
            "message": {
                "data": data,
                "messageId": "msg-123",
                "attributes": {
                    "googclient_schemaencoding": "BINARY",
                    "custom": "value"
                }
            },
            "subscription": "projects/p/subscriptions/s"
        })
        .to_string();

        let response = router
            .oneshot(push_request("/pubsub/push", body))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let received = handler.received.lock().await;
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].message_id, "msg-123");
        assert_eq!(received[0].source_kind, "pubsub_push");
        assert_eq!(received[0].content_type, PayloadFormat::ProtoBinary);
        assert_eq!(received[0].bytes, br#"{"ok":true}"#);
        assert_eq!(
            received[0].headers.get("custom").map(String::as_str),
            Some("value")
        );
        assert_eq!(
            received[0].headers.get("subscription").map(String::as_str),
            Some("projects/p/subscriptions/s")
        );
    }

    #[tokio::test]
    async fn invalid_base64_returns_400() {
        let handler = Arc::new(MockHandler::default());
        let router = pubsub_push_router("/pubsub/push", 4096, handler.clone());

        let body = serde_json::json!({
            "message": {
                "data": "!!!not-valid-base64!!!",
                "messageId": "msg-bad"
            }
        })
        .to_string();

        let response = router
            .oneshot(push_request("/pubsub/push", body))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(handler.received.lock().await.is_empty());
    }

    #[tokio::test]
    async fn validation_error_returns_400() {
        let handler =
            MockHandler::returning(|| Err(IngestError::ValidationFailed("bad schema".into())));
        let router = pubsub_push_router("/pubsub/push", 4096, handler);

        let body = serde_json::json!({
            "message": {
                "data": STANDARD.encode(b"{}"),
                "messageId": "msg-invalid"
            }
        })
        .to_string();

        let response = router
            .oneshot(push_request("/pubsub/push", body))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn transient_error_returns_503() {
        let handler =
            MockHandler::returning(|| Err(IngestError::TransientFailure("sink unavailable".into())));
        let router = pubsub_push_router("/pubsub/push", 4096, handler);

        let body = serde_json::json!({
            "message": {
                "data": STANDARD.encode(b"{}"),
                "messageId": "msg-retry"
            }
        })
        .to_string();

        let response = router
            .oneshot(push_request("/pubsub/push", body))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn oversized_payload_returns_400() {
        let handler = Arc::new(MockHandler::default());
        let router = pubsub_push_router("/pubsub/push", 64, handler.clone());

        let body = serde_json::json!({
            "message": {
                "data": STANDARD.encode(vec![b'x'; 256]),
                "messageId": "msg-big"
            }
        })
        .to_string();

        let response = router
            .oneshot(push_request("/pubsub/push", body))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(handler.received.lock().await.is_empty());
    }
}
