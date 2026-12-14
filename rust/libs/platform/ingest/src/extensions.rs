use crate::{IngestWorker, WorkerError};

/// Configuration for the feature-gated Kafka pull worker (`ingest-kafka`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaWorkerConfig {
    pub brokers: Vec<String>,
    pub topic: String,
    pub group_id: String,
    pub dlq_topic: Option<String>,
}

/// Configuration for the feature-gated GCP Pub/Sub pull worker (`ingest-pubsub-pull`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PubsubPullWorkerConfig {
    pub subscription: String,
    pub poll_interval_ms: u64,
}

/// Constructs a Kafka pull [`IngestWorker`] when the `ingest-kafka` feature is enabled.
#[cfg(not(feature = "ingest-kafka"))]
pub fn build_kafka_worker(
    _config: &KafkaWorkerConfig,
) -> Result<Box<dyn IngestWorker>, WorkerError> {
    Err(WorkerError::UnsupportedFeature("ingest-kafka"))
}

/// Constructs a Kafka pull [`IngestWorker`] when the `ingest-kafka` feature is enabled.
#[cfg(feature = "ingest-kafka")]
pub fn build_kafka_worker(
    config: &KafkaWorkerConfig,
) -> Result<Box<dyn IngestWorker>, WorkerError> {
    if config.brokers.is_empty() || config.topic.is_empty() || config.group_id.is_empty() {
        return Err(WorkerError::Config(
            "kafka worker requires non-empty brokers, topic, and group_id".to_string(),
        ));
    }
    Err(WorkerError::UnsupportedFeature("ingest-kafka"))
}

/// Constructs a GCP Pub/Sub pull [`IngestWorker`] when the `ingest-pubsub-pull` feature is enabled.
#[cfg(not(feature = "ingest-pubsub-pull"))]
pub fn build_pubsub_pull_worker(
    _config: &PubsubPullWorkerConfig,
) -> Result<Box<dyn IngestWorker>, WorkerError> {
    Err(WorkerError::UnsupportedFeature("ingest-pubsub-pull"))
}

/// Constructs a GCP Pub/Sub pull [`IngestWorker`] when the `ingest-pubsub-pull` feature is enabled.
#[cfg(feature = "ingest-pubsub-pull")]
pub fn build_pubsub_pull_worker(
    config: &PubsubPullWorkerConfig,
) -> Result<Box<dyn IngestWorker>, WorkerError> {
    if config.subscription.is_empty() {
        return Err(WorkerError::Config(
            "pubsub_pull worker requires a non-empty subscription".to_string(),
        ));
    }
    Err(WorkerError::UnsupportedFeature("ingest-pubsub-pull"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kafka_worker_reports_unsupported_feature_by_default() {
        let cfg = KafkaWorkerConfig {
            brokers: vec!["localhost:9092".to_string()],
            topic: "events".to_string(),
            group_id: "ingestor".to_string(),
            dlq_topic: Some("events-dlq".to_string()),
        };
        let err = build_kafka_worker(&cfg).err().expect("expected error");
        assert!(matches!(
            err,
            WorkerError::UnsupportedFeature("ingest-kafka")
        ));
    }

    #[test]
    fn pubsub_pull_worker_reports_unsupported_feature_by_default() {
        let cfg = PubsubPullWorkerConfig {
            subscription: "projects/p/subscriptions/s".to_string(),
            poll_interval_ms: 1_000,
        };
        let err = build_pubsub_pull_worker(&cfg).err().expect("expected error");
        assert!(matches!(
            err,
            WorkerError::UnsupportedFeature("ingest-pubsub-pull")
        ));
    }
}
