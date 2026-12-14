use async_trait::async_trait;
use codehealth_schema::{
    CodeHealthMetrics, SchemaError, from_proto_bytes, from_strict_json, to_bigquery_row_now,
    to_outbound_record,
};
use platform_ingest::{EnvelopeHandler, IngestError, PayloadFormat, RawEnvelope};
use platform_sinks::{OutboundRecord, RecordSink, SinkError};
use std::sync::Arc;
use std::time::Instant;

pub struct CodeHealthEnvelopeHandler {
    sink: Arc<dyn RecordSink>,
    max_payload_bytes: usize,
}

struct EnvelopeMeta<'a> {
    message_id: &'a str,
    source_kind: &'static str,
    sink_kind: &'static str,
    start: Instant,
}

impl CodeHealthEnvelopeHandler {
    pub fn new(sink: Arc<dyn RecordSink>, max_payload_bytes: usize) -> Self {
        Self {
            sink,
            max_payload_bytes,
        }
    }
}

#[async_trait]
impl EnvelopeHandler for CodeHealthEnvelopeHandler {
    async fn handle(&self, envelope: RawEnvelope) -> Result<(), IngestError> {
        let meta = EnvelopeMeta {
            message_id: &envelope.message_id,
            source_kind: envelope.source_kind,
            sink_kind: self.sink.kind(),
            start: Instant::now(),
        };

        if envelope.bytes.len() > self.max_payload_bytes {
            log_oversized(&meta);
            return Err(IngestError::PayloadTooLarge);
        }

        let metrics = decode_envelope(&envelope.bytes, envelope.content_type)
            .map_err(|e| log_decode_error(&meta, e))?;
        let record = build_record(&metrics, meta.message_id, meta.sink_kind)?;

        self.sink
            .publish(&record)
            .await
            .map_err(|err| log_sink_failure(&meta, &metrics.project_id, &metrics.repo_slot, err))?;

        tracing::info!(
            message_id = %meta.message_id,
            source_kind = meta.source_kind,
            sink_kind = meta.sink_kind,
            project_id = %metrics.project_id,
            repo_slot = %metrics.repo_slot,
            status = "ok",
            latency_ms = meta.start.elapsed().as_millis() as u64,
            "ingested CodeHealthMetrics snapshot"
        );
        Ok(())
    }
}

fn decode_auto(bytes: &[u8]) -> Result<CodeHealthMetrics, SchemaError> {
    let first = bytes.iter().copied().find(|b| !b.is_ascii_whitespace());
    if first == Some(b'{') {
        from_strict_json(bytes)
    } else {
        from_proto_bytes(bytes)
    }
}

fn decode_envelope(
    bytes: &[u8],
    content_type: PayloadFormat,
) -> Result<CodeHealthMetrics, SchemaError> {
    match content_type {
        PayloadFormat::Json => from_strict_json(bytes),
        PayloadFormat::ProtoBinary => from_proto_bytes(bytes),
        PayloadFormat::Auto => decode_auto(bytes),
    }
}

fn build_record(
    metrics: &CodeHealthMetrics,
    message_id: &str,
    sink_kind: &str,
) -> Result<OutboundRecord, IngestError> {
    let mut record = to_outbound_record(metrics, message_id).map_err(map_schema_err)?;
    if sink_kind == "bigquery" {
        record.json = Some(to_bigquery_row_now(metrics).map_err(map_schema_err)?);
    }
    Ok(record)
}

fn log_oversized(meta: &EnvelopeMeta<'_>) {
    let latency_ms = meta.start.elapsed().as_millis() as u64;
    tracing::warn!(
        message_id = %meta.message_id, source_kind = meta.source_kind, sink_kind = meta.sink_kind,
        status = "payload_too_large", latency_ms, "rejected oversized ingest envelope"
    );
}

fn log_decode_error(meta: &EnvelopeMeta<'_>, e: SchemaError) -> IngestError {
    let err = map_schema_err(e);
    let latency_ms = meta.start.elapsed().as_millis() as u64;
    tracing::warn!(
        message_id = %meta.message_id, source_kind = meta.source_kind, sink_kind = meta.sink_kind,
        status = "rejected", latency_ms, error = %err, "failed to decode/validate CodeHealthMetrics"
    );
    err
}

fn log_sink_failure(
    meta: &EnvelopeMeta<'_>,
    project_id: &str,
    repo_slot: &str,
    err: SinkError,
) -> IngestError {
    let (status, msg, label) = match err {
        SinkError::Transient(m) | SinkError::Http(m) => {
            ("transient_error", m, "transient sink failure")
        }
        other => ("sink_error", other.to_string(), "sink failure"),
    };
    let latency_ms = meta.start.elapsed().as_millis() as u64;
    tracing::error!(
        message_id = %meta.message_id, source_kind = meta.source_kind, sink_kind = meta.sink_kind,
        project_id = %project_id, repo_slot = %repo_slot,
        status = status, latency_ms, error = %msg, "{label}"
    );
    IngestError::TransientFailure(msg)
}

fn map_schema_err(e: SchemaError) -> IngestError {
    match e {
        SchemaError::Json(j) => IngestError::InvalidEncoding(j.to_string()),
        SchemaError::Proto(p) => IngestError::InvalidEncoding(p.to_string()),
        SchemaError::Validation(v) => IngestError::ValidationFailed(v),
    }
}
