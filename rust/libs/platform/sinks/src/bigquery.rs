use async_trait::async_trait;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::time::Duration;

use crate::gcp_auth::GcpTokenProvider;
use crate::{OutboundRecord, PublishReceipt, RecordSink, SinkError, SinkHealth};

const DEFAULT_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Serialize)]
struct InsertAllRequest<'a> {
    rows: Vec<InsertAllRow<'a>>,
}

#[derive(Debug, Serialize)]
struct InsertAllRow<'a> {
    #[serde(rename = "insertId")]
    insert_id: &'a str,
    json: &'a serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct InsertAllResponse {
    #[serde(rename = "insertErrors", default)]
    insert_errors: Vec<serde_json::Value>,
}

/// Publishes records to BigQuery via the `tabledata.insertAll` streaming REST API.
pub struct BigQuerySink {
    project_id: String,
    dataset: String,
    table: String,
    endpoint: String,
    client: Client,
    auth: GcpTokenProvider,
}

impl BigQuerySink {
    pub fn new(
        project_id: String,
        dataset: String,
        table: String,
        endpoint_override: Option<String>,
    ) -> Result<Self, SinkError> {
        let auth = GcpTokenProvider::new()?;
        Self::with_auth(project_id, dataset, table, endpoint_override, auth)
    }

    pub fn with_auth(
        project_id: String,
        dataset: String,
        table: String,
        endpoint_override: Option<String>,
        auth: GcpTokenProvider,
    ) -> Result<Self, SinkError> {
        if project_id.trim().is_empty() {
            return Err(SinkError::Config("bigquery project_id cannot be empty".into()));
        }
        if dataset.trim().is_empty() {
            return Err(SinkError::Config("bigquery dataset cannot be empty".into()));
        }
        if table.trim().is_empty() {
            return Err(SinkError::Config("bigquery table cannot be empty".into()));
        }

        let endpoint = crate::resolve_endpoint_override("bigquery", endpoint_override, || {
            format!(
                "https://bigquery.googleapis.com/bigquery/v2/projects/{project_id}/datasets/{dataset}/tables/{table}/insertAll"
            )
        })?;

        let client = Client::builder()
            .timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS))
            .build()
            .map_err(|e| SinkError::Config(format!("failed to build BigQuery HTTP client: {e}")))?;

        Ok(Self {
            project_id,
            dataset,
            table,
            endpoint,
            client,
            auth,
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

fn build_insert_rows<'a>(records: &'a [OutboundRecord]) -> Result<Vec<InsertAllRow<'a>>, SinkError> {
    records
        .iter()
        .map(|record| {
            let json = record.json.as_ref().ok_or_else(|| {
                SinkError::Permanent(format!(
                    "bigquery sink requires OutboundRecord.json for record `{}`",
                    record.idempotency_key
                ))
            })?;
            Ok(InsertAllRow {
                insert_id: &record.idempotency_key,
                json,
            })
        })
        .collect()
}

fn check_insert_errors(body: &str) -> Result<(), SinkError> {
    if body.trim().is_empty() {
        return Ok(());
    }
    let parsed: InsertAllResponse = serde_json::from_str(body).map_err(|e| {
        SinkError::Transient(format!(
            "failed to parse bigquery insertAll response JSON: {e}"
        ))
    })?;
    if !parsed.insert_errors.is_empty() {
        let details = serde_json::to_string(&parsed.insert_errors)
            .unwrap_or_else(|_| "unknown insertErrors".to_string());
        return Err(SinkError::Transient(format!(
            "bigquery insertErrors: {details}"
        )));
    }
    Ok(())
}

#[async_trait]
impl RecordSink for BigQuerySink {
    fn kind(&self) -> &'static str {
        "bigquery"
    }

    async fn check_ready(&self) -> Result<SinkHealth, SinkError> {
        match self.auth.access_token().await {
            Ok(_) => Ok(SinkHealth {
                ready: true,
                kind: self.kind(),
                detail: format!(
                    "GCP credentials available for {}.{}.{}",
                    self.project_id, self.dataset, self.table
                ),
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
            SinkError::Transient("bigquery publish_batch returned empty receipts".into())
        })
    }

    async fn publish_batch(
        &self,
        records: &[OutboundRecord],
    ) -> Result<Vec<PublishReceipt>, SinkError> {
        if records.is_empty() {
            return Ok(Vec::new());
        }

        let rows = build_insert_rows(records)?;
        let token = self.auth.access_token().await?;
        let resp = self
            .client
            .post(&self.endpoint)
            .bearer_auth(&token)
            .json(&InsertAllRequest { rows })
            .send()
            .await
            .map_err(|e| SinkError::Transient(format!("bigquery request failed: {e}")))?;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| SinkError::Transient(format!("failed to read bigquery response: {e}")))?;

        if !status.is_success() {
            return Err(crate::classify_http_error("bigquery", status, &body));
        }

        check_insert_errors(&body)?;
        Ok(records
            .iter()
            .map(|r| PublishReceipt {
                kind: self.kind(),
                idempotency_key: r.idempotency_key.clone(),
                remote_id: Some(r.idempotency_key.clone()),
            })
            .collect())
    }
}
