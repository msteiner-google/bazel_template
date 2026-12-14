use anyhow::{Context, Result, bail};
use platform_ingest::IngestSourceConfig;
use platform_sinks::{PayloadEncoding, SinkConfig};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Deserialize)]
pub struct IngestorConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_max_payload_bytes")]
    pub max_payload_bytes: usize,
    #[serde(default)]
    pub sources: Vec<IngestSourceConfig>,
    pub sink: SinkConfig,
}

fn default_host() -> String {
    "0.0.0.0".to_string()
}

fn default_port() -> u16 {
    8080
}

fn default_max_payload_bytes() -> usize {
    65_536
}

impl IngestorConfig {
    pub fn from_env_or_file() -> Result<Self> {
        if let Ok(path) = std::env::var("INGESTOR_CONFIG_PATH") {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                let raw = std::fs::read_to_string(trimmed)
                    .with_context(|| format!("failed to read INGESTOR_CONFIG_PATH '{trimmed}'"))?;
                let cfg: Self = serde_yaml::from_str(&raw)
                    .with_context(|| format!("invalid YAML in '{trimmed}'"))?;
                return Ok(cfg);
            }
        }

        let host = std::env::var("HOST").unwrap_or_else(|_| default_host());
        let port = std::env::var("PORT")
            .ok()
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or_else(default_port);
        let max_payload_bytes = std::env::var("MAX_PAYLOAD_BYTES")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or_else(default_max_payload_bytes);

        let sink_type = std::env::var("INGEST_SINK_TYPE").unwrap_or_else(|_| "stdout".to_string());
        let sink = match sink_type.as_str() {
            "file" => SinkConfig::File {
                path: std::env::var("JSONL_SINK_PATH")
                    .unwrap_or_else(|_| "/tmp/codehealth-snapshots.jsonl".to_string()),
            },
            "stdout" => SinkConfig::Stdout,
            "bigquery" => SinkConfig::Bigquery {
                project_id: std::env::var("BQ_PROJECT_ID")
                    .context("BQ_PROJECT_ID required for bigquery sink")?,
                dataset: std::env::var("BQ_DATASET")
                    .context("BQ_DATASET required for bigquery sink")?,
                table: std::env::var("BQ_TABLE")
                    .unwrap_or_else(|_| "repo_snapshots".to_string()),
                endpoint_override: std::env::var("BQ_ENDPOINT_OVERRIDE").ok(),
            },
            "pubsub" => SinkConfig::Pubsub {
                topic: std::env::var("PUBSUB_TOPIC")
                    .context("PUBSUB_TOPIC required for pubsub sink")?,
                encoding: PayloadEncoding::Json,
                endpoint_override: std::env::var("PUBSUB_ENDPOINT_OVERRIDE").ok(),
            },
            "http" => SinkConfig::Http {
                url: std::env::var("HTTP_SINK_URL")
                    .context("HTTP_SINK_URL required for http sink")?,
                method: "POST".to_string(),
                encoding: PayloadEncoding::Json,
                bearer_token_env: std::env::var("HTTP_SINK_TOKEN_ENV").ok(),
                extra_headers: BTreeMap::new(),
                timeout_seconds: 15,
                max_retries: 3,
            },
            other => bail!("unsupported INGEST_SINK_TYPE '{other}'"),
        };

        let mut sources = vec![
            IngestSourceConfig::PubsubPush {
                path: "/pubsub/push".to_string(),
                max_bytes: max_payload_bytes,
            },
            IngestSourceConfig::HttpIngest {
                path: "/v1/ingest".to_string(),
                bearer_token_env: if std::env::var("INGEST_API_TOKEN")
                    .ok()
                    .is_some_and(|v| !v.is_empty())
                {
                    Some("INGEST_API_TOKEN".to_string())
                } else {
                    None
                },
                max_bytes: max_payload_bytes,
            },
        ];

        if let Ok(watch_path) = std::env::var("FILE_WATCH_PATH") {
            if !watch_path.trim().is_empty() {
                sources.push(IngestSourceConfig::FileWatch {
                    path: watch_path,
                    poll_interval_ms: 1000,
                    max_bytes: max_payload_bytes,
                });
            }
        }

        Ok(Self {
            host,
            port,
            max_payload_bytes,
            sources,
            sink,
        })
    }
}
