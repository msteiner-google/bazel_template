use async_trait::async_trait;
use codehealth_schema::{
    SchemaError, from_proto_bytes, from_strict_json, to_bigquery_row_now, to_outbound_record,
};
use platform_ingest::{EnvelopeHandler, IngestError, PayloadFormat, RawEnvelope};
use platform_sinks::{RecordSink, SinkError};
use std::sync::Arc;
use std::time::Instant;

pub struct CodeHealthEnvelopeHandler {
    sink: Arc<dyn RecordSink>,
    max_payload_bytes: usize,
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
        let start = Instant::now();
        let message_id = envelope.message_id.clone();
        let source_kind = envelope.source_kind;
        let sink_kind = self.sink.kind();

        if envelope.bytes.len() > self.max_payload_bytes {
            tracing::warn!(
                message_id = %message_id,
                source_kind = source_kind,
                sink_kind = sink_kind,
                status = "payload_too_large",
                latency_ms = start.elapsed().as_millis() as u64,
                "rejected oversized ingest envelope"
            );
            return Err(IngestError::PayloadTooLarge);
        }

        let decode_result = match envelope.content_type {
            PayloadFormat::Json => from_strict_json(&envelope.bytes),
            PayloadFormat::ProtoBinary => from_proto_bytes(&envelope.bytes),
            PayloadFormat::Auto => {
                let first = envelope
                    .bytes
                    .iter()
                    .copied()
                    .find(|b| !b.is_ascii_whitespace());
                if first == Some(b'{') {
                    from_strict_json(&envelope.bytes)
                } else {
                    from_proto_bytes(&envelope.bytes)
                }
            }
        };

        let metrics = match decode_result {
            Ok(m) => m,
            Err(e) => {
                let err = map_schema_err(e);
                tracing::warn!(
                    message_id = %message_id,
                    source_kind = source_kind,
                    sink_kind = sink_kind,
                    status = "rejected",
                    latency_ms = start.elapsed().as_millis() as u64,
                    error = %err,
                    "failed to decode/validate CodeHealthMetrics"
                );
                return Err(err);
            }
        };

        let project_id = metrics.project_id.clone();
        let repo_slot = metrics.repo_slot.clone();

        let mut record = to_outbound_record(&metrics, &message_id).map_err(map_schema_err)?;
        if sink_kind == "bigquery" {
            let bq_row = to_bigquery_row_now(&metrics).map_err(map_schema_err)?;
            record.json = Some(bq_row);
        }

        match self.sink.publish(&record).await {
            Ok(_) => {
                tracing::info!(
                    message_id = %message_id,
                    source_kind = source_kind,
                    sink_kind = sink_kind,
                    project_id = %project_id,
                    repo_slot = %repo_slot,
                    status = "ok",
                    latency_ms = start.elapsed().as_millis() as u64,
                    "ingested CodeHealthMetrics snapshot"
                );
                Ok(())
            }
            Err(SinkError::Transient(msg)) | Err(SinkError::Http(msg)) => {
                tracing::error!(
                    message_id = %message_id,
                    source_kind = source_kind,
                    sink_kind = sink_kind,
                    project_id = %project_id,
                    repo_slot = %repo_slot,
                    status = "transient_error",
                    latency_ms = start.elapsed().as_millis() as u64,
                    error = %msg,
                    "transient sink failure"
                );
                Err(IngestError::TransientFailure(msg))
            }
            Err(other) => {
                tracing::error!(
                    message_id = %message_id,
                    source_kind = source_kind,
                    sink_kind = sink_kind,
                    project_id = %project_id,
                    repo_slot = %repo_slot,
                    status = "sink_error",
                    latency_ms = start.elapsed().as_millis() as u64,
                    error = %other,
                    "sink failure"
                );
                Err(IngestError::TransientFailure(other.to_string()))
            }
        }
    }
}

fn map_schema_err(e: SchemaError) -> IngestError {
    match e {
        SchemaError::Json(j) => IngestError::InvalidEncoding(j.to_string()),
        SchemaError::Proto(p) => IngestError::InvalidEncoding(p.to_string()),
        SchemaError::Validation(v) => IngestError::ValidationFailed(v),
    }
}
