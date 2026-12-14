pub mod extensions;
pub mod file_watch;
pub mod http_ingest;
pub mod pubsub_push;

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

pub use extensions::{
    KafkaWorkerConfig, PubsubPullWorkerConfig, build_kafka_worker, build_pubsub_pull_worker,
};
pub use file_watch::FileWatchWorker;
pub use http_ingest::http_ingest_router;
pub use pubsub_push::pubsub_push_router;

pub const DEFAULT_PUBSUB_PATH: &str = "/pubsub/push";
pub const DEFAULT_HTTP_PATH: &str = "/v1/ingest";
pub const DEFAULT_MAX_BYTES: usize = 65_536;
pub const DEFAULT_POLL_MS: u64 = 1_000;

/// Wire format hint for the raw payload bytes in a [`RawEnvelope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadFormat {
    Json,
    ProtoBinary,
    Auto,
}

/// Transport-agnostic inbound message envelope delivered to an [`EnvelopeHandler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEnvelope {
    pub message_id: String,
    pub source_kind: &'static str,
    pub content_type: PayloadFormat,
    pub bytes: Vec<u8>,
    pub headers: BTreeMap<String, String>,
}

/// Errors returned by an [`EnvelopeHandler`] to drive transport-level ack/retry semantics.
#[derive(Debug, thiserror::Error)]
pub enum IngestError {
    #[error("payload exceeds max size")]
    PayloadTooLarge,
    #[error("invalid encoding: {0}")]
    InvalidEncoding(String),
    #[error("validation failed: {0}")]
    ValidationFailed(String),
    #[error("transient failure: {0}")]
    TransientFailure(String),
}

/// Lifecycle and configuration errors returned by an [`IngestWorker`].
#[derive(Debug, thiserror::Error)]
pub enum WorkerError {
    #[error("worker configuration error: {0}")]
    Config(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsupported ingest feature: enable feature `{0}`")]
    UnsupportedFeature(&'static str),
}

/// Domain-specific consumer invoked by ingest HTTP routers and background pull workers.
#[async_trait]
pub trait EnvelopeHandler: Send + Sync {
    async fn handle(&self, envelope: RawEnvelope) -> Result<(), IngestError>;
}

/// Supervised background pull worker (e.g., file watch, Kafka, Pub/Sub pull).
#[async_trait]
pub trait IngestWorker: Send + Sync {
    fn kind(&self) -> &'static str;
    async fn run(
        self: Box<Self>,
        handler: Arc<dyn EnvelopeHandler>,
        shutdown: CancellationToken,
    ) -> Result<(), WorkerError>;
}

fn default_pubsub_path() -> String {
    DEFAULT_PUBSUB_PATH.to_string()
}

fn default_http_path() -> String {
    DEFAULT_HTTP_PATH.to_string()
}

fn default_max_bytes() -> usize {
    DEFAULT_MAX_BYTES
}

fn default_poll_ms() -> u64 {
    DEFAULT_POLL_MS
}

/// Declarative configuration for inbound ingest transports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IngestSourceConfig {
    PubsubPush {
        #[serde(default = "default_pubsub_path")]
        path: String,
        #[serde(default = "default_max_bytes")]
        max_bytes: usize,
    },
    HttpIngest {
        #[serde(default = "default_http_path")]
        path: String,
        #[serde(default)]
        bearer_token_env: Option<String>,
        #[serde(default = "default_max_bytes")]
        max_bytes: usize,
    },
    FileWatch {
        path: String,
        #[serde(default = "default_poll_ms")]
        poll_interval_ms: u64,
        #[serde(default = "default_max_bytes")]
        max_bytes: usize,
    },
    Kafka {
        brokers: Vec<String>,
        topic: String,
        group_id: String,
        #[serde(default)]
        dlq_topic: Option<String>,
    },
    PubsubPull {
        subscription: String,
        #[serde(default = "default_poll_ms")]
        poll_interval_ms: u64,
    },
}

/// Computes the lowercase hex-encoded SHA-256 digest of `bytes` for fallback `message_id`s.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn ingest_source_config_deserializes_with_defaults() {
        let pubsub: IngestSourceConfig =
            serde_json::from_str(r#"{"type":"pubsub_push"}"#).unwrap();
        assert_eq!(
            pubsub,
            IngestSourceConfig::PubsubPush {
                path: DEFAULT_PUBSUB_PATH.to_string(),
                max_bytes: DEFAULT_MAX_BYTES,
            }
        );

        let http: IngestSourceConfig =
            serde_json::from_str(r#"{"type":"http_ingest"}"#).unwrap();
        assert_eq!(
            http,
            IngestSourceConfig::HttpIngest {
                path: DEFAULT_HTTP_PATH.to_string(),
                bearer_token_env: None,
                max_bytes: DEFAULT_MAX_BYTES,
            }
        );

        let watch: IngestSourceConfig =
            serde_json::from_str(r#"{"type":"file_watch","path":"/tmp/drop.jsonl"}"#).unwrap();
        assert_eq!(
            watch,
            IngestSourceConfig::FileWatch {
                path: "/tmp/drop.jsonl".to_string(),
                poll_interval_ms: DEFAULT_POLL_MS,
                max_bytes: DEFAULT_MAX_BYTES,
            }
        );
    }
}
