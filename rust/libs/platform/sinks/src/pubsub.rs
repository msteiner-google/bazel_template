use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;

use crate::gcp_auth::GcpTokenProvider;
use crate::{OutboundRecord, PayloadEncoding, PublishReceipt, RecordSink, SinkError, SinkHealth};

const DEFAULT_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Serialize)]
struct PublishRequest {
    messages: Vec<PubsubMessage>,
}

#[derive(Debug, Serialize)]
struct PubsubMessage {
    data: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    attributes: BTreeMap<String, String>,
    #[serde(rename = "orderingKey", skip_serializing_if = "Option::is_none")]
    ordering_key: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PublishResponse {
    #[serde(rename = "messageIds", default)]
    message_ids: Vec<String>,
}

/// Publishes records to Google Cloud Pub/Sub via the REST `:publish` endpoint.
pub struct PubsubSink {
    topic: String,
    encoding: PayloadEncoding,
    endpoint: String,
    client: Client,
    auth: GcpTokenProvider,
}

impl PubsubSink {
    pub fn new(
        topic: String,
        encoding: PayloadEncoding,
        endpoint_override: Option<String>,
    ) -> Result<Self, SinkError> {
        let auth = GcpTokenProvider::new()?;
        Self::with_auth(topic, encoding, endpoint_override, auth)
    }

    pub fn with_auth(
        topic: String,
        encoding: PayloadEncoding,
        endpoint_override: Option<String>,
        auth: GcpTokenProvider,
    ) -> Result<Self, SinkError> {
        let trimmed_topic = topic.trim().to_string();
        if trimmed_topic.is_empty() {
            return Err(SinkError::Config("pubsub topic cannot be empty".into()));
        }

        let endpoint = match endpoint_override {
            Some(url) => {
                let trimmed = url.trim().to_string();
                if trimmed.is_empty() {
                    return Err(SinkError::Config(
                        "pubsub endpoint_override cannot be empty when specified".into(),
                    ));
                }
                trimmed
            }
            None => format!("https://pubsub.googleapis.com/v1/{trimmed_topic}:publish"),
        };

        let client = Client::builder()
            .timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS))
            .build()
            .map_err(|e| SinkError::Config(format!("failed to build Pub/Sub HTTP client: {e}")))?;

        Ok(Self {
            topic: trimmed_topic,
            encoding,
            endpoint,
            client,
            auth,
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn encode_message(&self, record: &OutboundRecord) -> Result<PubsubMessage, SinkError> {
        let data = match self.encoding {
            PayloadEncoding::Json => {
                let json = record.json.as_ref().ok_or_else(|| {
                    SinkError::Permanent(format!(
                        "pubsub json sink requires OutboundRecord.json for record `{}`",
                        record.idempotency_key
                    ))
                })?;
                let bytes = serde_json::to_vec(json).map_err(|e| {
                    SinkError::Permanent(format!("failed to serialize record JSON: {e}"))
                })?;
                BASE64_STANDARD.encode(&bytes)
            }
            PayloadEncoding::ProtoBinary => {
                let bytes = record.proto_bytes.as_ref().ok_or_else(|| {
                    SinkError::Permanent(format!(
                        "pubsub proto_binary sink requires OutboundRecord.proto_bytes for record `{}`",
                        record.idempotency_key
                    ))
                })?;
                BASE64_STANDARD.encode(bytes)
            }
        };

        let ordering_key = record
            .partition_key
            .as_ref()
            .map(|k| k.trim())
            .filter(|k| !k.is_empty())
            .map(ToString::to_string);

        Ok(PubsubMessage {
            data,
            attributes: record.attributes.clone(),
            ordering_key,
        })
    }
}

#[async_trait]
impl RecordSink for PubsubSink {
    fn kind(&self) -> &'static str {
        "pubsub"
    }

    async fn check_ready(&self) -> Result<SinkHealth, SinkError> {
        match self.auth.access_token().await {
            Ok(_) => Ok(SinkHealth {
                ready: true,
                kind: self.kind(),
                detail: format!("GCP credentials available for topic `{}`", self.topic),
            }),
            Err(err) => Ok(SinkHealth {
                ready: false,
                kind: self.kind(),
                detail: format!("GCP credentials unavailable: {err}"),
            }),
        }
    }

    async fn publish(&self, record: &OutboundRecord) -> Result<PublishReceipt, SinkError> {
        let mut receipts = self.publish_batch(std::slice::from_ref(record)).await?;
        receipts.pop().ok_or_else(|| {
            SinkError::Transient("pubsub publish_batch returned empty receipts".into())
        })
    }

    async fn publish_batch(
        &self,
        records: &[OutboundRecord],
    ) -> Result<Vec<PublishReceipt>, SinkError> {
        if records.is_empty() {
            return Ok(Vec::new());
        }

        let mut messages = Vec::with_capacity(records.len());
        for record in records {
            messages.push(self.encode_message(record)?);
        }

        let token = self.auth.access_token().await?;
        let resp = self
            .client
            .post(&self.endpoint)
            .bearer_auth(&token)
            .json(&PublishRequest { messages })
            .send()
            .await
            .map_err(|e| SinkError::Transient(format!("pubsub request failed: {e}")))?;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| SinkError::Transient(format!("failed to read pubsub response: {e}")))?;

        if status.is_success() {
            let message_ids = if body.trim().is_empty() {
                Vec::new()
            } else {
                let parsed: PublishResponse = serde_json::from_str(&body).map_err(|e| {
                    SinkError::Transient(format!(
                        "failed to parse pubsub publish response JSON: {e}"
                    ))
                })?;
                parsed.message_ids
            };

            let receipts = records
                .iter()
                .enumerate()
                .map(|(idx, r)| PublishReceipt {
                    kind: self.kind(),
                    idempotency_key: r.idempotency_key.clone(),
                    remote_id: message_ids.get(idx).cloned(),
                })
                .collect();
            return Ok(receipts);
        }

        if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
            return Err(SinkError::Transient(format!(
                "pubsub HTTP {status}: {body}"
            )));
        }

        if status.is_client_error() {
            return Err(SinkError::Permanent(format!(
                "pubsub HTTP {status}: {body}"
            )));
        }

        Err(SinkError::Http(format!("pubsub HTTP {status}: {body}")))
    }
}
