//! Parameterized BigQuery Jobs Query REST API v2 client.

use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};

use crate::{QueryError, QueryParam, QueryParamValue};

const DEFAULT_BIGQUERY_ENDPOINT: &str = "https://bigquery.googleapis.com";
const DEFAULT_METADATA_TOKEN_URL: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const METADATA_TIMEOUT: Duration = Duration::from_secs(2);

/// Schema returned by the BigQuery Jobs Query REST API.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BigQueryTableSchema {
    #[serde(default)]
    pub fields: Vec<BigQueryTableFieldSchema>,
}

/// Single column descriptor in a [`BigQueryTableSchema`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BigQueryTableFieldSchema {
    pub name: String,
    #[serde(rename = "type")]
    pub field_type: String,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub fields: Vec<BigQueryTableFieldSchema>,
}

/// Single row in BigQuery's `f`/`v` wire format.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BigQueryTableRow {
    #[serde(default)]
    pub f: Vec<BigQueryTableCell>,
}

/// Single cell in BigQuery's `f`/`v` wire format.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BigQueryTableCell {
    #[serde(default)]
    pub v: Value,
}

/// Job reference returned by the BigQuery Jobs Query REST API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BigQueryJobReference {
    #[serde(default, rename = "projectId")]
    pub project_id: Option<String>,
    #[serde(default, rename = "jobId")]
    pub job_id: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
}

/// Response envelope from `POST .../queries` and `GET .../queries/{jobId}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BigQueryQueryResponse {
    #[serde(default, rename = "jobComplete")]
    pub job_complete: Option<bool>,
    #[serde(default, rename = "jobReference")]
    pub job_reference: Option<BigQueryJobReference>,
    #[serde(default, rename = "pageToken")]
    pub page_token: Option<String>,
    #[serde(default)]
    pub schema: Option<BigQueryTableSchema>,
    #[serde(default)]
    pub rows: Vec<BigQueryTableRow>,
    #[serde(default)]
    pub errors: Vec<Value>,
    #[serde(default)]
    pub error: Option<Value>,
}

#[derive(Debug, Serialize)]
struct QueryRequest<'a> {
    query: &'a str,
    #[serde(rename = "useLegacySql")]
    use_legacy_sql: bool,
    #[serde(rename = "parameterMode")]
    parameter_mode: &'static str,
    #[serde(rename = "queryParameters")]
    query_parameters: Vec<BqQueryParameter>,
    #[serde(rename = "timeoutMs")]
    timeout_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    location: Option<&'a str>,
}

#[derive(Debug, Serialize)]
struct BqQueryParameter {
    name: String,
    #[serde(rename = "parameterType")]
    parameter_type: BqQueryParameterType,
    #[serde(rename = "parameterValue")]
    parameter_value: BqQueryParameterValue,
}

#[derive(Debug, Serialize)]
struct BqQueryParameterType {
    #[serde(rename = "type")]
    param_type: &'static str,
}

#[derive(Debug, Serialize)]
struct BqQueryParameterValue {
    value: String,
}

#[derive(Debug, Deserialize)]
struct MetadataTokenResponse {
    access_token: String,
}

/// Parameterized BigQuery Jobs Query REST API client.
#[derive(Debug, Clone)]
pub struct BigQueryQueryClient {
    project_id: String,
    location: Option<String>,
    timeout: Duration,
    endpoint_override: Option<String>,
    metadata_token_url: String,
    access_token_override: Option<String>,
    client: reqwest::Client,
}

impl BigQueryQueryClient {
    /// Creates a new BigQuery REST client targeting `project_id`.
    pub fn new(project_id: impl Into<String>) -> Result<Self, QueryError> {
        let project_id = project_id.into();
        if project_id.trim().is_empty() {
            return Err(QueryError::Config(
                "BigQuery project_id must not be empty".to_string(),
            ));
        }

        let client = build_http_client(DEFAULT_TIMEOUT)?;

        Ok(Self {
            project_id,
            location: None,
            timeout: DEFAULT_TIMEOUT,
            endpoint_override: None,
            metadata_token_url: DEFAULT_METADATA_TOKEN_URL.to_string(),
            access_token_override: None,
            client,
        })
    }

    /// Overrides the BigQuery API base URL (e.g., `http://127.0.0.1:8080` for tests).
    pub fn with_endpoint_override(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint_override = Some(endpoint.into());
        self
    }

    /// Sets the BigQuery location (e.g., `"US"` or `"EU"`).
    pub fn with_location(mut self, location: impl Into<String>) -> Self {
        self.location = Some(location.into());
        self
    }

    /// Sets the query timeout (`timeoutMs`) and underlying HTTP client timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Result<Self, QueryError> {
        self.timeout = timeout;
        self.client = build_http_client(timeout)?;
        Ok(self)
    }

    /// Overrides the GCP Metadata Server token URL (primarily for tests).
    pub fn with_metadata_token_url(mut self, url: impl Into<String>) -> Self {
        self.metadata_token_url = url.into();
        self
    }

    /// Sets a static bearer token override, bypassing ambient ADC resolution.
    pub fn with_access_token(mut self, token: impl Into<String>) -> Self {
        self.access_token_override = Some(token.into());
        self
    }

    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    fn base_url(&self) -> &str {
        self.endpoint_override
            .as_deref()
            .unwrap_or(DEFAULT_BIGQUERY_ENDPOINT)
            .trim_end_matches('/')
    }

    fn queries_url(&self) -> String {
        format!(
            "{}/bigquery/v2/projects/{}/queries",
            self.base_url(),
            self.project_id
        )
    }

    fn query_results_url(&self, job_id: &str) -> String {
        format!(
            "{}/bigquery/v2/projects/{}/queries/{job_id}",
            self.base_url(),
            self.project_id
        )
    }

    /// Executes a parameterized SQL query and returns rows decoded as JSON objects.
    pub async fn query_values(
        &self,
        sql: &str,
        params: &[QueryParam],
    ) -> Result<Vec<Value>, QueryError> {
        let token = self.resolve_access_token().await?;
        let first_page = self.execute_initial_query(&token, sql, params).await?;
        let schema = first_page.schema.clone().unwrap_or_default();
        let mut results = parse_query_rows(&schema, &first_page.rows)?;

        let job_id = first_page
            .job_reference
            .as_ref()
            .and_then(|jr| jr.job_id.clone());
        let job_location = first_page
            .job_reference
            .as_ref()
            .and_then(|jr| jr.location.clone())
            .or_else(|| self.location.clone());
        let mut next_page_token = first_page.page_token;

        while let Some(page_token) = next_page_token {
            let jid = job_id.as_deref().ok_or_else(|| {
                QueryError::Upstream(
                    "BigQuery response returned pageToken without jobReference.jobId".to_string(),
                )
            })?;
            let page = self
                .fetch_query_page(&token, jid, &page_token, job_location.as_deref())
                .await?;
            let page_schema = page.schema.as_ref().unwrap_or(&schema);
            let mut page_rows = parse_query_rows(page_schema, &page.rows)?;
            results.append(&mut page_rows);
            next_page_token = page.page_token;
        }

        Ok(results)
    }

    async fn execute_initial_query(
        &self,
        token: &str,
        sql: &str,
        params: &[QueryParam],
    ) -> Result<BigQueryQueryResponse, QueryError> {
        let query_parameters = params
            .iter()
            .map(to_bq_param)
            .collect::<Result<Vec<_>, _>>()?;
        let timeout_ms = u64::try_from(self.timeout.as_millis()).unwrap_or(u64::MAX);
        let request_body = QueryRequest {
            query: sql,
            use_legacy_sql: false,
            parameter_mode: "NAMED",
            query_parameters,
            timeout_ms,
            location: self.location.as_deref(),
        };

        let response = self
            .client
            .post(self.queries_url())
            .bearer_auth(token)
            .json(&request_body)
            .send()
            .await
            .map_err(|e| QueryError::Http(format!("BigQuery query request failed: {e}")))?;

        let first_page = decode_bq_response(response).await?;
        check_bq_response_errors(&first_page)?;
        if first_page.job_complete == Some(false) {
            return Err(QueryError::Upstream(format!(
                "BigQuery query did not complete within {timeout_ms}ms"
            )));
        }
        Ok(first_page)
    }

    async fn fetch_query_page(
        &self,
        token: &str,
        job_id: &str,
        page_token: &str,
        job_location: Option<&str>,
    ) -> Result<BigQueryQueryResponse, QueryError> {
        let url = self.query_results_url(job_id);
        let mut query_params: Vec<(&str, &str)> = vec![("pageToken", page_token)];
        if let Some(loc) = job_location {
            query_params.push(("location", loc));
        }
        let page_resp = self
            .client
            .get(url)
            .query(&query_params)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| QueryError::Http(format!("BigQuery pagination request failed: {e}")))?;

        let page = decode_bq_response(page_resp).await?;
        check_bq_response_errors(&page)?;
        Ok(page)
    }

    /// Executes a parameterized SQL query and deserializes each row into `T`.
    pub async fn query_as<T: DeserializeOwned>(
        &self,
        sql: &str,
        params: &[QueryParam],
    ) -> Result<Vec<T>, QueryError> {
        let values = self.query_values(sql, params).await?;
        values
            .into_iter()
            .enumerate()
            .map(|(idx, value)| {
                serde_json::from_value::<T>(value)
                    .map_err(|e| QueryError::Decode(format!("row {idx}: {e}")))
            })
            .collect()
    }

    /// Resolves a GCP OAuth2 access token via:
    /// 1. Explicit override (if set)
    /// 2. `CLOUDSDK_AUTH_ACCESS_TOKEN` environment variable
    /// 3. GCP Metadata Server
    /// 4. `gcloud auth print-access-token` CLI fallback
    pub async fn resolve_access_token(&self) -> Result<String, QueryError> {
        let static_token = self
            .access_token_override
            .as_deref()
            .and_then(non_empty_trimmed)
            .or_else(|| {
                std::env::var("CLOUDSDK_AUTH_ACCESS_TOKEN")
                    .ok()
                    .and_then(|raw| non_empty_trimmed(&raw))
            });
        if let Some(token) = static_token {
            return Ok(token);
        }

        let mut errors = Vec::new();
        if let Some(token) = record_token_error(
            self.fetch_metadata_token().await,
            "metadata server",
            "GCP metadata server token lookup failed",
            &mut errors,
        ) {
            return Ok(token);
        }
        if let Some(token) = record_token_error(
            fetch_gcloud_token().await,
            "gcloud CLI",
            "gcloud access token lookup failed",
            &mut errors,
        ) {
            return Ok(token);
        }

        Err(QueryError::Auth(format!(
            "unable to obtain GCP access token (checked CLOUDSDK_AUTH_ACCESS_TOKEN, {}); set CLOUDSDK_AUTH_ACCESS_TOKEN or authenticate with gcloud",
            errors.join("; ")
        )))
    }

    async fn fetch_metadata_token(&self) -> Result<String, String> {
        let metadata_client = reqwest::Client::builder()
            .timeout(METADATA_TIMEOUT)
            .build()
            .map_err(|e| format!("failed to build metadata HTTP client: {e}"))?;

        let response = metadata_client
            .get(&self.metadata_token_url)
            .header("Metadata-Flavor", "Google")
            .send()
            .await
            .map_err(|e| e.to_string())?;

        let status = response.status();
        if !status.is_success() {
            return Err(format!("HTTP {status}"));
        }

        let parsed: MetadataTokenResponse = response
            .json()
            .await
            .map_err(|e| format!("invalid token JSON: {e}"))?;
        let token = parsed.access_token.trim().to_string();
        if token.is_empty() {
            return Err("empty access_token in metadata response".to_string());
        }
        Ok(token)
    }
}

fn non_empty_trimmed(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn record_token_error(
    outcome: Result<String, String>,
    source: &str,
    log_msg: &str,
    errors: &mut Vec<String>,
) -> Option<String> {
    match outcome {
        Ok(token) => Some(token),
        Err(err) => {
            tracing::debug!(error = %err, "{}", log_msg);
            errors.push(format!("{source}: {err}"));
            None
        }
    }
}

async fn fetch_gcloud_token() -> Result<String, String> {
    let output = tokio::task::spawn_blocking(|| {
        std::process::Command::new("gcloud")
            .args(["auth", "print-access-token"])
            .output()
    })
    .await
    .map_err(|e| format!("join error: {e}"))?
    .map_err(|e| format!("failed to spawn gcloud: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "exited with {}: {}",
            output.status,
            stderr.trim()
        ));
    }

    let token = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if token.is_empty() {
        return Err("empty token output".to_string());
    }
    Ok(token)
}

fn build_http_client(timeout: Duration) -> Result<reqwest::Client, QueryError> {
    // Give HTTP transport slightly more headroom than BigQuery's server-side timeoutMs.
    let http_timeout = timeout.saturating_add(Duration::from_secs(5));
    reqwest::Client::builder()
        .timeout(http_timeout)
        .build()
        .map_err(|e| QueryError::Config(format!("failed to build reqwest client: {e}")))
}

fn to_bq_param(param: &QueryParam) -> Result<BqQueryParameter, QueryError> {
    let (param_type, value) = match &param.value {
        QueryParamValue::String(s) => ("STRING", s.clone()),
        QueryParamValue::Int64(n) => ("INT64", n.to_string()),
        QueryParamValue::Float64(f) => format_finite_float(&param.name, *f)?,
        QueryParamValue::Bool(b) => ("BOOL", b.to_string()),
        QueryParamValue::Date(d) => ("DATE", d.clone()),
    };

    Ok(BqQueryParameter {
        name: param.name.clone(),
        parameter_type: BqQueryParameterType { param_type },
        parameter_value: BqQueryParameterValue { value },
    })
}

fn format_finite_float(name: &str, value: f64) -> Result<(&'static str, String), QueryError> {
    if !value.is_finite() {
        return Err(QueryError::Config(format!(
            "BigQuery FLOAT64 parameter `{name}` must be finite"
        )));
    }
    Ok(("FLOAT64", value.to_string()))
}

async fn decode_bq_response(
    response: reqwest::Response,
) -> Result<BigQueryQueryResponse, QueryError> {
    let status = response.status();
    let body = response
        .text()
        .await
        .map_err(|e| QueryError::Http(format!("failed reading BigQuery response body: {e}")))?;

    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err(QueryError::Auth(format!(
            "BigQuery returned HTTP {status}: {body}"
        )));
    }
    if !status.is_success() {
        return Err(QueryError::Upstream(format!(
            "BigQuery returned HTTP {status}: {body}"
        )));
    }

    serde_json::from_str(&body)
        .map_err(|e| QueryError::Decode(format!("invalid BigQuery JSON response: {e}")))
}

fn check_bq_response_errors(resp: &BigQueryQueryResponse) -> Result<(), QueryError> {
    if let Some(ref error) = resp.error {
        return Err(QueryError::Upstream(format!(
            "BigQuery API error: {error}"
        )));
    }
    if !resp.errors.is_empty() {
        return Err(QueryError::Upstream(format!(
            "BigQuery query errors: {}",
            Value::Array(resp.errors.clone())
        )));
    }
    Ok(())
}

/// Converts BigQuery `schema.fields` and `rows` (`f`/`v` format) into standard JSON objects.
pub fn parse_query_rows(
    schema: &BigQueryTableSchema,
    rows: &[BigQueryTableRow],
) -> Result<Vec<Value>, QueryError> {
    let mut parsed_rows = Vec::with_capacity(rows.len());
    for (row_idx, row) in rows.iter().enumerate() {
        if row.f.len() != schema.fields.len() {
            return Err(QueryError::Decode(format!(
                "row {row_idx}: cell count ({}) does not match schema field count ({})",
                row.f.len(),
                schema.fields.len()
            )));
        }

        let mut obj = Map::with_capacity(schema.fields.len());
        for (field, cell) in schema.fields.iter().zip(row.f.iter()) {
            let value = parse_field_value(field, &cell.v)
                .map_err(|e| QueryError::Decode(format!("row {row_idx}.{}: {e}", field.name)))?;
            obj.insert(field.name.clone(), value);
        }
        parsed_rows.push(Value::Object(obj));
    }
    Ok(parsed_rows)
}

fn is_repeated(field: &BigQueryTableFieldSchema) -> bool {
    field
        .mode
        .as_deref()
        .is_some_and(|m| m.eq_ignore_ascii_case("REPEATED"))
}

type BqValueParser = fn(&BigQueryTableFieldSchema, &str, &Value) -> Result<Value, String>;

const BQ_VALUE_PARSERS: &[(&str, BqValueParser)] = &[
    ("RECORD", parse_record_value),
    ("STRUCT", parse_record_value),
    ("INT64", parse_int64_value),
    ("INTEGER", parse_int64_value),
    ("FLOAT64", parse_float64_value),
    ("FLOAT", parse_float64_value),
    ("BOOL", parse_bool_value),
    ("BOOLEAN", parse_bool_value),
    ("JSON", parse_json_value),
    ("STRING", parse_string_like_value),
    ("TIMESTAMP", parse_string_like_value),
    ("DATE", parse_string_like_value),
    ("DATETIME", parse_string_like_value),
    ("TIME", parse_string_like_value),
    ("NUMERIC", parse_string_like_value),
    ("BIGNUMERIC", parse_string_like_value),
    ("BYTES", parse_string_like_value),
    ("GEOGRAPHY", parse_string_like_value),
];

fn parse_field_value(field: &BigQueryTableFieldSchema, raw: &Value) -> Result<Value, String> {
    if !is_repeated(field) {
        return parse_single_value(field, raw);
    }
    if raw.is_null() {
        return Ok(Value::Array(Vec::new()));
    }
    let items = raw
        .as_array()
        .ok_or_else(|| format!("expected array for REPEATED field `{}`", field.name))?;
    let parsed = items
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            let inner = item.as_object().and_then(|m| m.get("v")).unwrap_or(item);
            parse_single_value(field, inner).map_err(|e| format!("[{idx}]: {e}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Value::Array(parsed))
}

fn parse_single_value(field: &BigQueryTableFieldSchema, raw: &Value) -> Result<Value, String> {
    if raw.is_null() {
        return Ok(Value::Null);
    }

    let bq_type = field.field_type.to_ascii_uppercase();
    if let Some((_, parser)) = BQ_VALUE_PARSERS.iter().find(|(ty, _)| *ty == bq_type) {
        return parser(field, &bq_type, raw);
    }

    Ok(raw.clone())
}

fn parse_record_value(
    field: &BigQueryTableFieldSchema,
    _bq_type: &str,
    raw: &Value,
) -> Result<Value, String> {
    let cells = raw
        .get("f")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("expected RECORD object with `f` array for `{}`", field.name))?;
    if cells.len() != field.fields.len() {
        return Err(format!(
            "RECORD `{}` cell count ({}) does not match subfield count ({})",
            field.name,
            cells.len(),
            field.fields.len()
        ));
    }
    let mut map = Map::with_capacity(field.fields.len());
    for (sub_field, cell) in field.fields.iter().zip(cells.iter()) {
        let inner = cell.get("v").unwrap_or(&Value::Null);
        let val = parse_field_value(sub_field, inner)
            .map_err(|e| format!("{}: {e}", sub_field.name))?;
        map.insert(sub_field.name.clone(), val);
    }
    Ok(Value::Object(map))
}

fn parse_int64_value(
    _field: &BigQueryTableFieldSchema,
    _bq_type: &str,
    raw: &Value,
) -> Result<Value, String> {
    match raw {
        Value::String(s) => {
            let n = s
                .parse::<i64>()
                .map_err(|e| format!("invalid INT64 `{s}`: {e}"))?;
            Ok(Value::Number(Number::from(n)))
        }
        Value::Number(n) if n.is_i64() => Ok(Value::Number(n.clone())),
        other => Err(format!("expected INT64 string or integer, got {other}")),
    }
}

fn parse_float64_value(
    _field: &BigQueryTableFieldSchema,
    _bq_type: &str,
    raw: &Value,
) -> Result<Value, String> {
    match raw {
        Value::String(s) => {
            let f = s
                .parse::<f64>()
                .map_err(|e| format!("invalid FLOAT64 `{s}`: {e}"))?;
            let num = Number::from_f64(f).ok_or_else(|| {
                format!("non-finite FLOAT64 `{s}` cannot be represented in JSON")
            })?;
            Ok(Value::Number(num))
        }
        Value::Number(n) => Ok(Value::Number(n.clone())),
        other => Err(format!("expected FLOAT64 string or number, got {other}")),
    }
}

fn parse_bool_value(
    _field: &BigQueryTableFieldSchema,
    _bq_type: &str,
    raw: &Value,
) -> Result<Value, String> {
    if let Some(b) = raw.as_bool() {
        return Ok(Value::Bool(b));
    }
    let Some(s) = raw.as_str() else {
        return Err(format!("expected BOOL string or boolean, got {raw}"));
    };
    if s.eq_ignore_ascii_case("true") {
        return Ok(Value::Bool(true));
    }
    if s.eq_ignore_ascii_case("false") {
        return Ok(Value::Bool(false));
    }
    Err(format!("invalid BOOL `{s}`"))
}

fn parse_json_value(
    _field: &BigQueryTableFieldSchema,
    _bq_type: &str,
    raw: &Value,
) -> Result<Value, String> {
    match raw {
        Value::String(s) => serde_json::from_str::<Value>(s)
            .map_err(|e| format!("invalid JSON column value: {e}")),
        other => Ok(other.clone()),
    }
}

fn parse_string_like_value(
    _field: &BigQueryTableFieldSchema,
    bq_type: &str,
    raw: &Value,
) -> Result<Value, String> {
    match raw {
        Value::String(s) => Ok(Value::String(s.clone())),
        Value::Number(n) => Ok(Value::String(n.to_string())),
        Value::Bool(b) => Ok(Value::String(b.to_string())),
        other => Err(format!(
            "expected string-like value for {bq_type}, got {other}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use serde_json::json;

    use super::*;
    use crate::test_support::{MockHttpServer, MockResponse};

    static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<String>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let previous = std::env::var(key).ok();
            // SAFETY: serialized via ENV_LOCK in test scope.
            unsafe {
                std::env::set_var(key, value);
            }
            Self { key, previous }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            // SAFETY: serialized via ENV_LOCK in test scope.
            unsafe {
                match &self.previous {
                    Some(prev) => std::env::set_var(self.key, prev),
                    None => std::env::remove_var(self.key),
                }
            }
        }
    }

    #[derive(Debug, Deserialize, PartialEq)]
    struct MetricItem {
        name: String,
        count: i64,
        note: Option<String>,
    }

    #[derive(Debug, Deserialize, PartialEq)]
    struct SnapshotRow {
        repo: String,
        lines: i64,
        score: f64,
        ready: bool,
        snapshot_date: String,
        recorded_at: String,
        optional_tag: Option<String>,
        owner: OwnerStruct,
        tags: Vec<String>,
        metrics: Vec<MetricItem>,
    }

    #[derive(Debug, Deserialize, PartialEq)]
    struct OwnerStruct {
        team: String,
        tier: Option<i64>,
    }

    #[test]
    fn parse_schema_and_rows_handles_scalars_nulls_records_and_repeated_structs() {
        let raw_response = json!({
            "jobComplete": true,
            "schema": {
                "fields": [
                    { "name": "repo", "type": "STRING", "mode": "REQUIRED" },
                    { "name": "lines", "type": "INT64", "mode": "REQUIRED" },
                    { "name": "score", "type": "FLOAT64", "mode": "REQUIRED" },
                    { "name": "ready", "type": "BOOL", "mode": "REQUIRED" },
                    { "name": "snapshot_date", "type": "DATE", "mode": "REQUIRED" },
                    { "name": "recorded_at", "type": "TIMESTAMP", "mode": "REQUIRED" },
                    { "name": "optional_tag", "type": "STRING", "mode": "NULLABLE" },
                    {
                        "name": "owner",
                        "type": "RECORD",
                        "mode": "REQUIRED",
                        "fields": [
                            { "name": "team", "type": "STRING", "mode": "REQUIRED" },
                            { "name": "tier", "type": "INT64", "mode": "NULLABLE" }
                        ]
                    },
                    { "name": "tags", "type": "STRING", "mode": "REPEATED" },
                    {
                        "name": "metrics",
                        "type": "RECORD",
                        "mode": "REPEATED",
                        "fields": [
                            { "name": "name", "type": "STRING", "mode": "REQUIRED" },
                            { "name": "count", "type": "INT64", "mode": "REQUIRED" },
                            { "name": "note", "type": "STRING", "mode": "NULLABLE" }
                        ]
                    }
                ]
            },
            "rows": [
                {
                    "f": [
                        { "v": "org/repo-a" },
                        { "v": "123456789012" },
                        { "v": "98.5" },
                        { "v": "true" },
                        { "v": "2026-12-13" },
                        { "v": "1797177600.0" },
                        { "v": null },
                        { "v": { "f": [ { "v": "platform" }, { "v": "1" } ] } },
                        { "v": [ { "v": "rust" }, { "v": "bazel" } ] },
                        {
                            "v": [
                                { "v": { "f": [ { "v": "todos" }, { "v": "7" }, { "v": "low" } ] } },
                                { "v": { "f": [ { "v": "panics" }, { "v": "0" }, { "v": null } ] } }
                            ]
                        }
                    ]
                },
                {
                    "f": [
                        { "v": "org/repo-b" },
                        { "v": "-42" },
                        { "v": "0.0" },
                        { "v": "false" },
                        { "v": "2026-12-12" },
                        { "v": "1797091200.5" },
                        { "v": "nightly" },
                        { "v": { "f": [ { "v": "core" }, { "v": null } ] } },
                        { "v": null },
                        { "v": [] }
                    ]
                }
            ]
        });

        let parsed_resp: BigQueryQueryResponse =
            serde_json::from_value(raw_response).expect("deserialize BQ response");
        let schema = parsed_resp.schema.expect("schema present");
        let values = parse_query_rows(&schema, &parsed_resp.rows).expect("parse rows");

        assert_eq!(values.len(), 2);
        // Verify INT64 strings became JSON numbers, not strings.
        assert_eq!(values[0]["lines"], json!(123456789012_i64));
        assert_eq!(values[0]["score"], json!(98.5));
        assert_eq!(values[0]["ready"], json!(true));
        assert_eq!(values[0]["optional_tag"], Value::Null);
        assert_eq!(values[1]["tags"], json!([]));

        let typed: Vec<SnapshotRow> = values
            .into_iter()
            .map(|v| serde_json::from_value(v).expect("deserialize SnapshotRow"))
            .collect();

        assert_eq!(
            typed[0],
            SnapshotRow {
                repo: "org/repo-a".to_string(),
                lines: 123456789012,
                score: 98.5,
                ready: true,
                snapshot_date: "2026-12-13".to_string(),
                recorded_at: "1797177600.0".to_string(),
                optional_tag: None,
                owner: OwnerStruct {
                    team: "platform".to_string(),
                    tier: Some(1),
                },
                tags: vec!["rust".to_string(), "bazel".to_string()],
                metrics: vec![
                    MetricItem {
                        name: "todos".to_string(),
                        count: 7,
                        note: Some("low".to_string()),
                    },
                    MetricItem {
                        name: "panics".to_string(),
                        count: 0,
                        note: None,
                    },
                ],
            }
        );

        assert_eq!(
            typed[1],
            SnapshotRow {
                repo: "org/repo-b".to_string(),
                lines: -42,
                score: 0.0,
                ready: false,
                snapshot_date: "2026-12-12".to_string(),
                recorded_at: "1797091200.5".to_string(),
                optional_tag: Some("nightly".to_string()),
                owner: OwnerStruct {
                    team: "core".to_string(),
                    tier: None,
                },
                tags: vec![],
                metrics: vec![],
            }
        );
    }

    #[tokio::test]
    async fn query_as_sends_parameterized_request_and_decodes_rows() {
        #[derive(Debug, Deserialize, PartialEq)]
        struct SimpleRow {
            id: i64,
            label: String,
        }

        let server = MockHttpServer::start(1, |_idx, _req| {
            MockResponse::json(
                200,
                json!({
                    "jobComplete": true,
                    "schema": {
                        "fields": [
                            { "name": "id", "type": "INT64", "mode": "REQUIRED" },
                            { "name": "label", "type": "STRING", "mode": "REQUIRED" }
                        ]
                    },
                    "rows": [
                        { "f": [ { "v": "101" }, { "v": "alpha" } ] },
                        { "f": [ { "v": "202" }, { "v": "beta" } ] }
                    ]
                })
                .to_string(),
            )
        });

        let rows: Vec<SimpleRow> = {
            let _lock = ENV_LOCK.lock().await;
            let _guard = EnvVarGuard::set("CLOUDSDK_AUTH_ACCESS_TOKEN", "test-bq-token-123");

            let client = BigQueryQueryClient::new("demo-project")
                .expect("build client")
                .with_endpoint_override(server.base_url())
                .with_location("US")
                .with_timeout(Duration::from_secs(15))
                .expect("set timeout");

            let params = vec![
                QueryParam::string("repo", "my-repo"),
                QueryParam::int64("limit", 10),
                QueryParam::float64("min_score", 0.75),
                QueryParam::bool("only_ready", true),
                QueryParam::date("since", "2026-01-01"),
            ];

            client
                .query_as(
                    "SELECT id, label FROM dataset.table WHERE repo = @repo LIMIT @limit",
                    &params,
                )
                .await
                .expect("query_as should succeed")
        };

        assert_eq!(
            rows,
            vec![
                SimpleRow {
                    id: 101,
                    label: "alpha".to_string(),
                },
                SimpleRow {
                    id: 202,
                    label: "beta".to_string(),
                },
            ]
        );

        let captured = server.finish();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].method, "POST");
        assert_eq!(
            captured[0].path,
            "/bigquery/v2/projects/demo-project/queries"
        );
        assert_eq!(
            captured[0].headers.get("authorization").map(String::as_str),
            Some("Bearer test-bq-token-123")
        );

        let req_json: Value =
            serde_json::from_str(&captured[0].body).expect("parse request JSON");
        assert_eq!(req_json["useLegacySql"], json!(false));
        assert_eq!(req_json["parameterMode"], json!("NAMED"));
        assert_eq!(req_json["timeoutMs"], json!(15000));
        assert_eq!(req_json["location"], json!("US"));
        assert_eq!(
            req_json["queryParameters"],
            json!([
                {
                    "name": "repo",
                    "parameterType": { "type": "STRING" },
                    "parameterValue": { "value": "my-repo" }
                },
                {
                    "name": "limit",
                    "parameterType": { "type": "INT64" },
                    "parameterValue": { "value": "10" }
                },
                {
                    "name": "min_score",
                    "parameterType": { "type": "FLOAT64" },
                    "parameterValue": { "value": "0.75" }
                },
                {
                    "name": "only_ready",
                    "parameterType": { "type": "BOOL" },
                    "parameterValue": { "value": "true" }
                },
                {
                    "name": "since",
                    "parameterType": { "type": "DATE" },
                    "parameterValue": { "value": "2026-01-01" }
                }
            ])
        );
    }
}
