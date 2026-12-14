pub mod bigquery;
pub mod extensions;
pub mod file;
pub mod gcp_auth;
pub mod http;
pub mod pubsub;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use tracing::warn;

pub use bigquery::BigQuerySink;
pub use file::{FileSink, StdoutSink};
pub use gcp_auth::GcpTokenProvider;
pub use http::HttpSink;
pub use pubsub::PubsubSink;

/// Generic outbound payload handed to any [`RecordSink`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OutboundRecord {
    pub idempotency_key: String,
    pub partition_key: Option<String>,
    pub json: Option<serde_json::Value>,
    pub proto_bytes: Option<Vec<u8>>,
    pub attributes: BTreeMap<String, String>,
}

/// Readiness probe result reported by [`RecordSink::check_ready`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SinkHealth {
    pub ready: bool,
    pub kind: &'static str,
    pub detail: String,
}

/// Receipt returned after a record is durably accepted by a sink.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PublishReceipt {
    pub kind: &'static str,
    pub idempotency_key: String,
    pub remote_id: Option<String>,
}

/// Errors returned while configuring, probing, or publishing to a sink.
#[derive(Debug, thiserror::Error)]
pub enum SinkError {
    #[error("sink configuration error: {0}")]
    Config(String),
    #[error("permanent sink error: {0}")]
    Permanent(String),
    #[error("transient sink error: {0}")]
    Transient(String),
    #[error("sink I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("sink HTTP error: {0}")]
    Http(String),
    #[error("unsupported sink feature `{0}` (not enabled in this build)")]
    UnsupportedSinkFeature(&'static str),
}

/// Reusable async interface for outbound record destinations.
#[async_trait]
pub trait RecordSink: Send + Sync {
    fn kind(&self) -> &'static str;

    async fn check_ready(&self) -> Result<SinkHealth, SinkError>;

    async fn publish(&self, record: &OutboundRecord) -> Result<PublishReceipt, SinkError>;

    async fn publish_batch(
        &self,
        records: &[OutboundRecord],
    ) -> Result<Vec<PublishReceipt>, SinkError> {
        let mut receipts = Vec::with_capacity(records.len());
        for record in records {
            receipts.push(self.publish(record).await?);
        }
        Ok(receipts)
    }
}

/// Wire encoding selected for transports that support both JSON and raw Protobuf bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadEncoding {
    #[default]
    Json,
    ProtoBinary,
}

/// Fan-out failure semantics for [`MultiSink`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MultiSinkMode {
    #[default]
    FailFast,
    BestEffort,
}

/// Supported database drivers for feature-gated `SinkConfig::Db`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbDriver {
    Postgres,
    Sqlite,
}

fn default_post() -> String {
    "POST".to_string()
}

fn default_timeout_secs() -> u64 {
    15
}

fn default_max_retries() -> u32 {
    3
}

/// Declarative, serializable sink specification. Secrets are always referenced via `*_env`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SinkConfig {
    Bigquery {
        project_id: String,
        dataset: String,
        table: String,
        #[serde(default)]
        endpoint_override: Option<String>,
    },
    Pubsub {
        topic: String,
        #[serde(default)]
        encoding: PayloadEncoding,
        #[serde(default)]
        endpoint_override: Option<String>,
    },
    Http {
        url: String,
        #[serde(default = "default_post")]
        method: String,
        #[serde(default)]
        encoding: PayloadEncoding,
        #[serde(default)]
        bearer_token_env: Option<String>,
        #[serde(default)]
        extra_headers: BTreeMap<String, String>,
        #[serde(default = "default_timeout_secs")]
        timeout_seconds: u64,
        #[serde(default = "default_max_retries")]
        max_retries: u32,
    },
    File {
        path: String,
    },
    Stdout,
    Multi {
        #[serde(default)]
        mode: MultiSinkMode,
        sinks: Vec<SinkConfig>,
    },
    Db {
        driver: DbDriver,
        dsn_env: String,
        table: String,
    },
    Kafka {
        brokers: Vec<String>,
        topic: String,
        #[serde(default)]
        encoding: PayloadEncoding,
        #[serde(default)]
        sasl_username_env: Option<String>,
        #[serde(default)]
        sasl_password_env: Option<String>,
    },
}

/// Fans out each published record or batch across multiple child [`RecordSink`]s.
pub struct MultiSink {
    mode: MultiSinkMode,
    sinks: Vec<Arc<dyn RecordSink>>,
}

impl MultiSink {
    pub fn new(mode: MultiSinkMode, sinks: Vec<Arc<dyn RecordSink>>) -> Result<Self, SinkError> {
        if sinks.is_empty() {
            return Err(SinkError::Config(
                "multi sink requires at least one child sink".into(),
            ));
        }
        Ok(Self { mode, sinks })
    }

    pub fn mode(&self) -> MultiSinkMode {
        self.mode
    }
}

pub(crate) fn classify_http_error(
    prefix: &str,
    status: reqwest::StatusCode,
    body: &str,
) -> SinkError {
    let msg = format!("{prefix} HTTP {status}: {body}");
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
        return SinkError::Transient(msg);
    }
    if status.is_client_error() {
        return SinkError::Permanent(msg);
    }
    SinkError::Http(msg)
}

pub(crate) fn resolve_endpoint_override(
    kind: &str,
    endpoint_override: Option<String>,
    default: impl FnOnce() -> String,
) -> Result<String, SinkError> {
    let Some(url) = endpoint_override else {
        return Ok(default());
    };
    let trimmed = url.trim().to_string();
    if trimmed.is_empty() {
        return Err(SinkError::Config(format!(
            "{kind} endpoint_override cannot be empty when specified"
        )));
    }
    Ok(trimmed)
}

fn pick_preferred_error(mut errors: Vec<SinkError>) -> SinkError {
    if let Some(pos) = errors
        .iter()
        .position(|e| matches!(e, SinkError::Transient(_) | SinkError::Http(_) | SinkError::Io(_)))
    {
        return errors.swap_remove(pos);
    }
    errors
        .into_iter()
        .next()
        .unwrap_or_else(|| SinkError::Permanent("all child sinks failed".into()))
}

fn format_remote_ids(ids: &[String]) -> Option<String> {
    (!ids.is_empty()).then(|| ids.join(","))
}

fn build_multi_receipt(
    kind: &'static str,
    idempotency_key: &str,
    ids: &[String],
) -> PublishReceipt {
    PublishReceipt {
        kind,
        idempotency_key: idempotency_key.to_string(),
        remote_id: format_remote_ids(ids),
    }
}

fn push_remote_id(remote_ids: &mut Vec<String>, receipt: PublishReceipt) {
    if let Some(id) = receipt.remote_id {
        remote_ids.push(format!("{}:{id}", receipt.kind));
    }
}

fn collect_batch_remote_ids(per_record_ids: &mut [Vec<String>], receipts: Vec<PublishReceipt>) {
    for (slot, receipt) in per_record_ids.iter_mut().zip(receipts) {
        push_remote_id(slot, receipt);
    }
}

fn build_batch_receipts(
    kind: &'static str,
    records: &[OutboundRecord],
    per_record_ids: &[Vec<String>],
) -> Vec<PublishReceipt> {
    records
        .iter()
        .zip(per_record_ids)
        .map(|(record, ids)| build_multi_receipt(kind, &record.idempotency_key, ids))
        .collect()
}

async fn probe_child_health(sink: &dyn RecordSink) -> (bool, String) {
    sink.check_ready().await.map_or_else(
        |err| (false, format!("{}:error({err})", sink.kind())),
        |h| (h.ready, format!("{}:{}({})", h.kind, h.ready, h.detail)),
    )
}

impl MultiSink {
    async fn publish_fail_fast(&self, record: &OutboundRecord) -> Result<PublishReceipt, SinkError> {
        let mut remote_ids = Vec::new();
        for sink in &self.sinks {
            let receipt = sink.publish(record).await?;
            push_remote_id(&mut remote_ids, receipt);
        }
        Ok(build_multi_receipt(
            self.kind(),
            &record.idempotency_key,
            &remote_ids,
        ))
    }

    async fn publish_best_effort(
        &self,
        record: &OutboundRecord,
    ) -> Result<PublishReceipt, SinkError> {
        let mut successes = 0usize;
        let mut remote_ids = Vec::new();
        let mut errors = Vec::new();

        for sink in &self.sinks {
            let Ok(receipt) = sink.publish(record).await.map_err(|err| {
                warn!(
                    sink_kind = sink.kind(),
                    idempotency_key = %record.idempotency_key,
                    error = %err,
                    "best_effort child sink publish failed"
                );
                errors.push(err);
            }) else {
                continue;
            };
            successes += 1;
            push_remote_id(&mut remote_ids, receipt);
        }

        if successes > 0 {
            return Ok(build_multi_receipt(
                self.kind(),
                &record.idempotency_key,
                &remote_ids,
            ));
        }
        Err(pick_preferred_error(errors))
    }

    async fn publish_batch_fail_fast(
        &self,
        records: &[OutboundRecord],
    ) -> Result<Vec<PublishReceipt>, SinkError> {
        let mut per_record_ids: Vec<Vec<String>> = vec![Vec::new(); records.len()];
        for sink in &self.sinks {
            let receipts = sink.publish_batch(records).await?;
            collect_batch_remote_ids(&mut per_record_ids, receipts);
        }
        Ok(build_batch_receipts(self.kind(), records, &per_record_ids))
    }

    async fn publish_batch_best_effort(
        &self,
        records: &[OutboundRecord],
    ) -> Result<Vec<PublishReceipt>, SinkError> {
        let mut successes = 0usize;
        let mut per_record_ids: Vec<Vec<String>> = vec![Vec::new(); records.len()];
        let mut errors = Vec::new();

        for sink in &self.sinks {
            let Ok(receipts) = sink.publish_batch(records).await.map_err(|err| {
                warn!(
                    sink_kind = sink.kind(),
                    batch_size = records.len(),
                    error = %err,
                    "best_effort child sink publish_batch failed"
                );
                errors.push(err);
            }) else {
                continue;
            };
            successes += 1;
            collect_batch_remote_ids(&mut per_record_ids, receipts);
        }

        if successes > 0 {
            return Ok(build_batch_receipts(self.kind(), records, &per_record_ids));
        }
        Err(pick_preferred_error(errors))
    }
}

#[async_trait]
impl RecordSink for MultiSink {
    fn kind(&self) -> &'static str {
        "multi"
    }

    async fn check_ready(&self) -> Result<SinkHealth, SinkError> {
        let mut ready_count = 0usize;
        let mut details = Vec::with_capacity(self.sinks.len());

        for sink in &self.sinks {
            let (is_ready, detail) = probe_child_health(sink.as_ref()).await;
            ready_count += usize::from(is_ready);
            details.push(detail);
        }

        let ready = match self.mode {
            MultiSinkMode::FailFast => ready_count == self.sinks.len(),
            MultiSinkMode::BestEffort => ready_count > 0,
        };

        Ok(SinkHealth {
            ready,
            kind: self.kind(),
            detail: details.join("; "),
        })
    }

    async fn publish(&self, record: &OutboundRecord) -> Result<PublishReceipt, SinkError> {
        match self.mode {
            MultiSinkMode::FailFast => self.publish_fail_fast(record).await,
            MultiSinkMode::BestEffort => self.publish_best_effort(record).await,
        }
    }

    async fn publish_batch(
        &self,
        records: &[OutboundRecord],
    ) -> Result<Vec<PublishReceipt>, SinkError> {
        if records.is_empty() {
            return Ok(Vec::new());
        }

        match self.mode {
            MultiSinkMode::FailFast => self.publish_batch_fail_fast(records).await,
            MultiSinkMode::BestEffort => self.publish_batch_best_effort(records).await,
        }
    }
}

fn build_network_sink(config: &SinkConfig) -> Result<Arc<dyn RecordSink>, SinkError> {
    match config {
        SinkConfig::Bigquery {
            project_id,
            dataset,
            table,
            endpoint_override,
        } => Ok(Arc::new(BigQuerySink::new(
            project_id.clone(),
            dataset.clone(),
            table.clone(),
            endpoint_override.clone(),
        )?)),
        SinkConfig::Pubsub {
            topic,
            encoding,
            endpoint_override,
        } => Ok(Arc::new(PubsubSink::new(
            topic.clone(),
            *encoding,
            endpoint_override.clone(),
        )?)),
        SinkConfig::Http {
            url,
            method,
            encoding,
            bearer_token_env,
            extra_headers,
            timeout_seconds,
            max_retries,
        } => Ok(Arc::new(HttpSink::new(
            url.clone(),
            method.clone(),
            *encoding,
            bearer_token_env.clone(),
            extra_headers.clone(),
            *timeout_seconds,
            *max_retries,
        )?)),
        _ => Err(SinkError::Config("unexpected non-network sink config".into())),
    }
}

fn build_local_sink(config: &SinkConfig) -> Result<Arc<dyn RecordSink>, SinkError> {
    match config {
        SinkConfig::File { path } => Ok(Arc::new(FileSink::new(path)?)),
        SinkConfig::Stdout => Ok(Arc::new(StdoutSink::new())),
        _ => Err(SinkError::Config("unexpected non-local sink config".into())),
    }
}

fn build_multi_sink(
    mode: MultiSinkMode,
    sinks: &[SinkConfig],
) -> Result<Arc<dyn RecordSink>, SinkError> {
    let children = sinks.iter().map(build_sink).collect::<Result<Vec<_>, _>>()?;
    Ok(Arc::new(MultiSink::new(mode, children)?))
}

fn build_extension_sink(config: &SinkConfig) -> Result<Arc<dyn RecordSink>, SinkError> {
    match config {
        SinkConfig::Db {
            driver,
            dsn_env,
            table,
        } => extensions::build_db_sink(*driver, dsn_env, table),
        SinkConfig::Kafka {
            brokers,
            topic,
            encoding,
            sasl_username_env,
            sasl_password_env,
        } => extensions::build_kafka_sink(
            brokers,
            topic,
            *encoding,
            sasl_username_env.as_deref(),
            sasl_password_env.as_deref(),
        ),
        _ => Err(SinkError::Config("unexpected non-extension sink config".into())),
    }
}

/// Constructs a boxed [`RecordSink`] from a declarative [`SinkConfig`].
pub fn build_sink(config: &SinkConfig) -> Result<Arc<dyn RecordSink>, SinkError> {
    match config {
        SinkConfig::Bigquery { .. } | SinkConfig::Pubsub { .. } | SinkConfig::Http { .. } => {
            build_network_sink(config)
        }
        SinkConfig::File { .. } | SinkConfig::Stdout => build_local_sink(config),
        SinkConfig::Multi { mode, sinks } => build_multi_sink(*mode, sinks),
        SinkConfig::Db { .. } | SinkConfig::Kafka { .. } => build_extension_sink(config),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::{TcpListener, TcpStream};

    struct EnvVarGuard {
        key: &'static str,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: &str) -> Self {
            // SAFETY: Tests use unique per-test environment variable names so
            // concurrent test threads do not race on this key.
            unsafe {
                std::env::set_var(key, value);
            }
            Self { key }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            // SAFETY: Paired cleanup for the test-scoped unique key set above.
            unsafe {
                std::env::remove_var(self.key);
            }
        }
    }

    #[derive(Debug)]
    struct CapturedRequest {
        request_line: String,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    }

    async fn read_http_request(stream: &TcpStream) -> CapturedRequest {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];

        let header_end = loop {
            stream.readable().await.expect("tcp readable");
            match stream.try_read(&mut tmp) {
                Ok(0) => panic!("EOF before HTTP headers completed"),
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => panic!("tcp read error: {e}"),
            }
        };

        let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut lines = header_str.split("\r\n");
        let request_line = lines.next().unwrap_or_default().to_string();
        let mut headers = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let content_length: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);

        while buf.len() < header_end + content_length {
            stream.readable().await.expect("tcp readable body");
            match stream.try_read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => panic!("tcp body read error: {e}"),
            }
        }

        let end = buf.len().min(header_end + content_length);
        let body = buf[header_end..end].to_vec();
        CapturedRequest {
            request_line,
            headers,
            body,
        }
    }

    async fn write_all_tcp(stream: &TcpStream, mut data: &[u8]) {
        while !data.is_empty() {
            stream.writable().await.expect("tcp writable");
            match stream.try_write(data) {
                Ok(n) => data = &data[n..],
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => panic!("tcp write error: {e}"),
            }
        }
    }

    async fn spawn_mock_server(
        responses: Vec<(&'static str, &'static str)>,
    ) -> (String, tokio::task::JoinHandle<Vec<CapturedRequest>>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local mock server");
        let addr = listener.local_addr().expect("local addr");
        let url = format!("http://{addr}/ingest");

        let handle = tokio::spawn(async move {
            let mut captured = Vec::with_capacity(responses.len());
            for (status_line, resp_body) in responses {
                let (stream, _) = listener.accept().await.expect("accept connection");
                let req = read_http_request(&stream).await;
                captured.push(req);

                let raw_response = if status_line.starts_with("204") {
                    format!("HTTP/1.1 {status_line}\r\nConnection: close\r\n\r\n")
                } else {
                    format!(
                        "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    )
                };
                write_all_tcp(&stream, raw_response.as_bytes()).await;
            }
            captured
        });

        (url, handle)
    }

    struct CountingSink {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl RecordSink for CountingSink {
        fn kind(&self) -> &'static str {
            "counting"
        }

        async fn check_ready(&self) -> Result<SinkHealth, SinkError> {
            Ok(SinkHealth {
                ready: true,
                kind: self.kind(),
                detail: "ok".into(),
            })
        }

        async fn publish(&self, record: &OutboundRecord) -> Result<PublishReceipt, SinkError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(PublishReceipt {
                kind: self.kind(),
                idempotency_key: record.idempotency_key.clone(),
                remote_id: Some(format!("seq-{n}")),
            })
        }
    }

    struct FailingSink {
        transient: bool,
    }

    #[async_trait]
    impl RecordSink for FailingSink {
        fn kind(&self) -> &'static str {
            "failing"
        }

        async fn check_ready(&self) -> Result<SinkHealth, SinkError> {
            Ok(SinkHealth {
                ready: false,
                kind: self.kind(),
                detail: "down".into(),
            })
        }

        async fn publish(&self, _record: &OutboundRecord) -> Result<PublishReceipt, SinkError> {
            if self.transient {
                Err(SinkError::Transient("simulated transient failure".into()))
            } else {
                Err(SinkError::Permanent("simulated permanent failure".into()))
            }
        }
    }

    fn sample_record(key: &str, value: serde_json::Value) -> OutboundRecord {
        OutboundRecord {
            idempotency_key: key.to_string(),
            partition_key: Some("proj:slot".to_string()),
            json: Some(value),
            proto_bytes: Some(vec![0x0a, 0x03, b'f', b'o', b'o']),
            attributes: BTreeMap::from([("env".to_string(), "test".to_string())]),
        }
    }

    #[tokio::test]
    async fn file_sink_append_multi_record_jsonl_roundtrip_and_check_ready() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("nested").join("dir").join("records.jsonl");

        let sink = FileSink::new(&path).expect("create FileSink");
        let health = sink.check_ready().await.expect("check_ready");
        assert!(health.ready);
        assert_eq!(health.kind, "file");

        let r1 = sample_record("k1", json!({"seq": 1, "name": "alpha"}));
        let r2 = sample_record("k2", json!({"seq": 2, "name": "beta"}));
        let r3 = sample_record("k3", json!({"seq": 3, "name": "gamma"}));

        let receipt = sink.publish(&r1).await.expect("publish r1");
        assert_eq!(receipt.kind, "file");
        assert_eq!(receipt.idempotency_key, "k1");

        let batch_receipts = sink.publish_batch(&[r2.clone(), r3.clone()]).await.expect("publish_batch");
        assert_eq!(batch_receipts.len(), 2);
        assert_eq!(batch_receipts[0].idempotency_key, "k2");
        assert_eq!(batch_receipts[1].idempotency_key, "k3");

        let raw = std::fs::read_to_string(&path).expect("read jsonl file");
        let lines: Vec<serde_json::Value> = raw
            .lines()
            .map(|line| serde_json::from_str(line).expect("parse json line"))
            .collect();
        assert_eq!(
            lines,
            vec![
                json!({"seq": 1, "name": "alpha"}),
                json!({"seq": 2, "name": "beta"}),
                json!({"seq": 3, "name": "gamma"}),
            ]
        );
    }

    #[tokio::test]
    async fn multi_sink_fail_fast_vs_best_effort() {
        let record = sample_record("m-1", json!({"ok": true}));

        // Empty MultiSink rejected
        let empty = MultiSink::new(MultiSinkMode::FailFast, vec![]);
        assert!(matches!(empty, Err(SinkError::Config(_))));

        // FailFast stops at first failure; second sink is never called
        let calls_ff = Arc::new(AtomicUsize::new(0));
        let fail_fast = MultiSink::new(
            MultiSinkMode::FailFast,
            vec![
                Arc::new(FailingSink { transient: true }),
                Arc::new(CountingSink {
                    calls: Arc::clone(&calls_ff),
                }),
            ],
        )
        .expect("build fail_fast MultiSink");

        let health_ff = fail_fast.check_ready().await.expect("check_ready ff");
        assert!(!health_ff.ready);

        let err = fail_fast.publish(&record).await.expect_err("must fail fast");
        assert!(matches!(err, SinkError::Transient(_)));
        assert_eq!(calls_ff.load(Ordering::SeqCst), 0);

        // BestEffort continues past failure and succeeds if at least one child succeeds
        let calls_be = Arc::new(AtomicUsize::new(0));
        let best_effort = MultiSink::new(
            MultiSinkMode::BestEffort,
            vec![
                Arc::new(FailingSink { transient: false }),
                Arc::new(CountingSink {
                    calls: Arc::clone(&calls_be),
                }),
            ],
        )
        .expect("build best_effort MultiSink");

        let health_be = best_effort.check_ready().await.expect("check_ready be");
        assert!(health_be.ready);

        let receipt = best_effort
            .publish(&record)
            .await
            .expect("best_effort succeeds when one child succeeds");
        assert_eq!(receipt.kind, "multi");
        assert_eq!(receipt.remote_id.as_deref(), Some("counting:seq-1"));
        assert_eq!(calls_be.load(Ordering::SeqCst), 1);

        // BestEffort fails when all children fail
        let all_fail = MultiSink::new(
            MultiSinkMode::BestEffort,
            vec![
                Arc::new(FailingSink { transient: false }),
                Arc::new(FailingSink { transient: true }),
            ],
        )
        .expect("build all_fail MultiSink");
        let err = all_fail
            .publish(&record)
            .await
            .expect_err("must fail when all children fail");
        assert!(matches!(err, SinkError::Transient(_)));
    }

    #[test]
    fn sink_config_yaml_and_json_roundtrip_all_variants() {
        let variants = vec![
            SinkConfig::Bigquery {
                project_id: "my-proj".into(),
                dataset: "telemetry".into(),
                table: "records".into(),
                endpoint_override: Some("http://127.0.0.1:9000/bq".into()),
            },
            SinkConfig::Pubsub {
                topic: "projects/my-proj/topics/events".into(),
                encoding: PayloadEncoding::ProtoBinary,
                endpoint_override: None,
            },
            SinkConfig::Http {
                url: "https://example.com/ingest".into(),
                method: "PUT".into(),
                encoding: PayloadEncoding::Json,
                bearer_token_env: Some("INGEST_TOKEN".into()),
                extra_headers: BTreeMap::from([("X-Env".into(), "prod".into())]),
                timeout_seconds: 20,
                max_retries: 5,
            },
            SinkConfig::File {
                path: "/tmp/out.jsonl".into(),
            },
            SinkConfig::Stdout,
            SinkConfig::Multi {
                mode: MultiSinkMode::BestEffort,
                sinks: vec![
                    SinkConfig::Stdout,
                    SinkConfig::File {
                        path: "local.jsonl".into(),
                    },
                ],
            },
            SinkConfig::Db {
                driver: DbDriver::Postgres,
                dsn_env: "POSTGRES_DSN".into(),
                table: "public.events".into(),
            },
            SinkConfig::Db {
                driver: DbDriver::Sqlite,
                dsn_env: "SQLITE_PATH".into(),
                table: "events".into(),
            },
            SinkConfig::Kafka {
                brokers: vec!["broker-1:9092".into(), "broker-2:9092".into()],
                topic: "events.v1".into(),
                encoding: PayloadEncoding::ProtoBinary,
                sasl_username_env: Some("KAFKA_USER".into()),
                sasl_password_env: Some("KAFKA_PASS".into()),
            },
        ];

        for cfg in &variants {
            let json_str = serde_json::to_string(cfg).expect("serialize json");
            let from_json: SinkConfig =
                serde_json::from_str(&json_str).expect("deserialize json");
            assert_eq!(&from_json, cfg, "JSON roundtrip mismatch for {cfg:?}");

            let yaml_str = serde_yaml::to_string(cfg).expect("serialize yaml");
            let from_yaml: SinkConfig =
                serde_yaml::from_str(&yaml_str).expect("deserialize yaml");
            assert_eq!(&from_yaml, cfg, "YAML roundtrip mismatch for {cfg:?}");
        }

        // Verify defaults when optional fields are omitted in YAML
        let minimal_http_yaml = "type: http\nurl: https://example.com/hook\n";
        let parsed_http: SinkConfig =
            serde_yaml::from_str(minimal_http_yaml).expect("parse minimal http yaml");
        assert_eq!(
            parsed_http,
            SinkConfig::Http {
                url: "https://example.com/hook".into(),
                method: "POST".into(),
                encoding: PayloadEncoding::Json,
                bearer_token_env: None,
                extra_headers: BTreeMap::new(),
                timeout_seconds: 15,
                max_retries: 3,
            }
        );

        let stdout_yaml = "type: stdout\n";
        let parsed_stdout: SinkConfig =
            serde_yaml::from_str(stdout_yaml).expect("parse stdout yaml");
        assert_eq!(parsed_stdout, SinkConfig::Stdout);
    }

    #[test]
    fn db_and_kafka_return_unsupported_feature_by_default() {
        let pg_err = build_sink(&SinkConfig::Db {
            driver: DbDriver::Postgres,
            dsn_env: "PG_DSN".into(),
            table: "records".into(),
        })
        .err()
        .expect("postgres should be unsupported by default");
        assert!(matches!(
            pg_err,
            SinkError::UnsupportedSinkFeature("sink-postgres")
        ));

        let sqlite_err = build_sink(&SinkConfig::Db {
            driver: DbDriver::Sqlite,
            dsn_env: "SQLITE_DSN".into(),
            table: "records".into(),
        })
        .err()
        .expect("sqlite should be unsupported by default");
        assert!(matches!(
            sqlite_err,
            SinkError::UnsupportedSinkFeature("sink-sqlite")
        ));

        let kafka_err = build_sink(&SinkConfig::Kafka {
            brokers: vec!["localhost:9092".into()],
            topic: "events".into(),
            encoding: PayloadEncoding::Json,
            sasl_username_env: None,
            sasl_password_env: None,
        })
        .err()
        .expect("kafka should be unsupported by default");
        assert!(matches!(
            kafka_err,
            SinkError::UnsupportedSinkFeature("sink-kafka")
        ));
    }

    #[tokio::test]
    async fn http_sink_headers_retry_503_to_204_and_permanent_400() {
        let _token_guard = EnvVarGuard::set("PLATFORM_SINKS_TEST_HTTP_BEARER", "secret-tok-123");

        // 1) Retry on 503 -> 204 and verify headers
        let (url, server) =
            spawn_mock_server(vec![("503 Service Unavailable", "overloaded"), ("204 No Content", "")])
                .await;

        let sink = HttpSink::new(
            url,
            "POST".into(),
            PayloadEncoding::Json,
            Some("PLATFORM_SINKS_TEST_HTTP_BEARER".into()),
            BTreeMap::from([("X-Custom-Source".into(), "unit-test".into())]),
            5,
            2,
        )
        .expect("build HttpSink")
        .with_base_backoff_ms(5);

        let health = sink.check_ready().await.expect("check_ready");
        assert!(health.ready);

        let record = sample_record("idem-503-204", json!({"metric": 42}));
        let receipt = sink.publish(&record).await.expect("should succeed after retry");
        assert_eq!(receipt.kind, "http");
        assert_eq!(receipt.idempotency_key, "idem-503-204");

        let captured = server.await.expect("server join");
        assert_eq!(captured.len(), 2);
        for req in &captured {
            assert!(req.request_line.starts_with("POST /ingest HTTP/"));
            assert_eq!(
                req.headers.get("x-idempotency-key").map(String::as_str),
                Some("idem-503-204")
            );
            assert_eq!(
                req.headers.get("authorization").map(String::as_str),
                Some("Bearer secret-tok-123")
            );
            assert_eq!(
                req.headers.get("content-type").map(String::as_str),
                Some("application/json")
            );
            assert_eq!(
                req.headers.get("x-custom-source").map(String::as_str),
                Some("unit-test")
            );
            let parsed_body: serde_json::Value =
                serde_json::from_slice(&req.body).expect("parse request json");
            assert_eq!(parsed_body, json!({"metric": 42}));
        }

        // 2) Permanent failure on 400 (no retry)
        let (url_400, server_400) =
            spawn_mock_server(vec![("400 Bad Request", r#"{"error":"bad payload"}"#)]).await;

        let sink_400 = HttpSink::new(
            url_400,
            "POST".into(),
            PayloadEncoding::Json,
            Some("PLATFORM_SINKS_TEST_HTTP_BEARER".into()),
            BTreeMap::new(),
            5,
            3,
        )
        .expect("build HttpSink 400")
        .with_base_backoff_ms(5);

        let err = sink_400
            .publish(&record)
            .await
            .expect_err("400 must fail permanently");
        assert!(matches!(err, SinkError::Permanent(_)));

        let captured_400 = server_400.await.expect("server 400 join");
        assert_eq!(captured_400.len(), 1);
    }

    #[tokio::test]
    async fn bigquery_and_pubsub_sinks_wire_format_and_error_classification() {
        // BigQuery: non-empty insertErrors -> Transient
        let (bq_url, bq_server) = spawn_mock_server(vec![(
            "200 OK",
            r#"{"insertErrors":[{"index":0,"errors":[{"reason":"invalid"}]}]}"#,
        )])
        .await;
        let bq = BigQuerySink::with_auth(
            "proj".into(),
            "ds".into(),
            "tbl".into(),
            Some(bq_url),
            GcpTokenProvider::with_static_token("bq-tok"),
        )
        .expect("build BigQuerySink");

        let rec = sample_record("bq-1", json!({"score": 99}));
        let err = bq
            .publish(&rec)
            .await
            .expect_err("insertErrors must return Transient");
        assert!(matches!(err, SinkError::Transient(_)));

        let bq_reqs = bq_server.await.expect("bq server join");
        assert_eq!(bq_reqs.len(), 1);
        assert_eq!(
            bq_reqs[0].headers.get("authorization").map(String::as_str),
            Some("Bearer bq-tok")
        );
        let bq_body: serde_json::Value =
            serde_json::from_slice(&bq_reqs[0].body).expect("bq json");
        assert_eq!(
            bq_body,
            json!({"rows": [{"insertId": "bq-1", "json": {"score": 99}}]})
        );

        // Pub/Sub: proto_binary base64 + orderingKey + messageIds
        let (ps_url, ps_server) =
            spawn_mock_server(vec![("200 OK", r#"{"messageIds":["msg-9001"]}"#)]).await;
        let ps = PubsubSink::with_auth(
            "projects/p/topics/t".into(),
            PayloadEncoding::ProtoBinary,
            Some(ps_url),
            GcpTokenProvider::with_static_token("ps-tok"),
        )
        .expect("build PubsubSink");

        let receipt = ps.publish(&rec).await.expect("pubsub publish");
        assert_eq!(receipt.kind, "pubsub");
        assert_eq!(receipt.remote_id.as_deref(), Some("msg-9001"));

        let ps_reqs = ps_server.await.expect("ps server join");
        assert_eq!(ps_reqs.len(), 1);
        assert_eq!(
            ps_reqs[0].headers.get("authorization").map(String::as_str),
            Some("Bearer ps-tok")
        );
        let ps_body: serde_json::Value =
            serde_json::from_slice(&ps_reqs[0].body).expect("ps json");
        let expected_b64 = BASE64_STANDARD.encode([0x0a, 0x03, b'f', b'o', b'o']);
        assert_eq!(
            ps_body,
            json!({
                "messages": [{
                    "data": expected_b64,
                    "attributes": {"env": "test"},
                    "orderingKey": "proj:slot"
                }]
            })
        );
    }
}
