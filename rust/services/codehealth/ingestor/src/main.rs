mod config;
mod handler;

use anyhow::Result;
use axum::routing::get;
use axum::{Json, Router};
use config::IngestorConfig;
use handler::CodeHealthEnvelopeHandler;
use platform_ingest::{
    EnvelopeHandler, FileWatchWorker, IngestSourceConfig, IngestWorker, http_ingest_router,
    pubsub_push_router,
};
use platform_sinks::{RecordSink, build_sink};
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

fn healthz_router(sink_kind: &'static str) -> Router {
    Router::new().route(
        "/healthz",
        get(move || async move {
            Json(json!({
                "status": "ok",
                "service": "codehealth_ingestor",
                "sink": sink_kind
            }))
        }),
    )
}

fn source_http_router(
    source: &IngestSourceConfig,
    handler: &Arc<dyn EnvelopeHandler>,
) -> Option<Router> {
    match source {
        IngestSourceConfig::PubsubPush { path, max_bytes } => {
            Some(pubsub_push_router(path, *max_bytes, handler.clone()))
        }
        IngestSourceConfig::HttpIngest {
            path,
            bearer_token_env,
            max_bytes,
        } => Some(http_ingest_router(
            path,
            bearer_token_env.clone(),
            *max_bytes,
            handler.clone(),
        )),
        _ => None,
    }
}

fn source_worker(source: &IngestSourceConfig) -> Result<Option<Box<dyn IngestWorker>>> {
    match source {
        IngestSourceConfig::FileWatch {
            path,
            poll_interval_ms,
            max_bytes,
        } => Ok(Some(Box::new(FileWatchWorker::new(
            PathBuf::from(path),
            *poll_interval_ms,
            *max_bytes,
        )))),
        IngestSourceConfig::Kafka {
            brokers,
            topic,
            group_id,
            dlq_topic,
        } => {
            let cfg = platform_ingest::extensions::KafkaWorkerConfig {
                brokers: brokers.clone(),
                topic: topic.clone(),
                group_id: group_id.clone(),
                dlq_topic: dlq_topic.clone(),
            };
            Ok(Some(platform_ingest::extensions::build_kafka_worker(&cfg)?))
        }
        IngestSourceConfig::PubsubPull {
            subscription,
            poll_interval_ms,
        } => {
            let cfg = platform_ingest::extensions::PubsubPullWorkerConfig {
                subscription: subscription.clone(),
                poll_interval_ms: *poll_interval_ms,
            };
            Ok(Some(platform_ingest::extensions::build_pubsub_pull_worker(
                &cfg,
            )?))
        }
        IngestSourceConfig::PubsubPush { .. } | IngestSourceConfig::HttpIngest { .. } => Ok(None),
    }
}

fn build_app_and_workers(
    cfg: &IngestorConfig,
    sink: Arc<dyn RecordSink>,
) -> Result<(Router, Vec<Box<dyn IngestWorker>>)> {
    let handler: Arc<dyn EnvelopeHandler> = Arc::new(CodeHealthEnvelopeHandler::new(
        sink.clone(),
        cfg.max_payload_bytes,
    ));
    let mut router = healthz_router(sink.kind());
    let mut workers: Vec<Box<dyn IngestWorker>> = Vec::new();

    for source in &cfg.sources {
        if let Some(sub_router) = source_http_router(source, &handler) {
            router = router.merge(sub_router);
        }
        if let Some(worker) = source_worker(source)? {
            workers.push(worker);
        }
    }

    Ok((router, workers))
}

async fn shutdown_signal(cancel: CancellationToken) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("received shutdown signal, draining ingestor");
    cancel.cancel();
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cfg = IngestorConfig::from_env_or_file()?;
    let sink = build_sink(&cfg.sink)?;
    let (app, workers) = build_app_and_workers(&cfg, sink.clone())?;

    let shutdown = CancellationToken::new();
    let handler: Arc<dyn EnvelopeHandler> = Arc::new(CodeHealthEnvelopeHandler::new(
        sink,
        cfg.max_payload_bytes,
    ));

    let mut worker_handles = Vec::new();
    for worker in workers {
        let kind = worker.kind();
        let h = handler.clone();
        let token = shutdown.clone();
        worker_handles.push(tokio::spawn(async move {
            if let Err(e) = worker.run(h, token).await {
                tracing::error!(worker = kind, error = %e, "ingest worker exited with error");
            }
        }));
    }

    let addr: SocketAddr = format!("{}:{}", cfg.host, cfg.port).parse()?;
    tracing::info!(%addr, "starting codehealth_ingestor");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal(shutdown.clone()))
        .await?;

    shutdown.cancel();
    for handle in worker_handles {
        let _ = handle.await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use base64::Engine;
    use codehealth_schema::{sample_valid_metrics, to_wire_json};
    use platform_sinks::SinkConfig;
    use tower::ServiceExt;

    #[tokio::test]
    async fn healthz_http_ingest_and_pubsub_push_write_valid_jsonl() {
        let dir = tempfile::tempdir().unwrap();
        let out_file = dir.path().join("ingested.jsonl");

        let cfg = IngestorConfig {
            host: "127.0.0.1".into(),
            port: 0,
            max_payload_bytes: 65_536,
            sources: vec![
                IngestSourceConfig::PubsubPush {
                    path: "/pubsub/push".into(),
                    max_bytes: 65_536,
                },
                IngestSourceConfig::HttpIngest {
                    path: "/v1/ingest".into(),
                    bearer_token_env: None,
                    max_bytes: 65_536,
                },
            ],
            sink: SinkConfig::File {
                path: out_file.to_string_lossy().into_owned(),
            },
        };
        let sink = build_sink(&cfg.sink).unwrap();
        let (app, _) = build_app_and_workers(&cfg, sink).unwrap();

        // 1. GET /healthz
        let res = app
            .clone()
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // 2. POST /v1/ingest with valid JSON
        let payload = serde_json::to_vec(&to_wire_json(&sample_valid_metrics())).unwrap();
        let res2 = app
            .clone()
            .oneshot(
                Request::post("/v1/ingest")
                    .header("content-type", "application/json")
                    .header("x-idempotency-key", "msg-http-1")
                    .body(Body::from(payload.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res2.status(), StatusCode::NO_CONTENT);

        // 3. POST /pubsub/push with base64 JSON
        let b64 = base64::engine::general_purpose::STANDARD.encode(&payload);
        let pubsub_body = serde_json::to_vec(&json!({
            "message": {
                "data": b64,
                "messageId": "msg-pubsub-1"
            }
        }))
        .unwrap();
        let res3 = app
            .clone()
            .oneshot(
                Request::post("/pubsub/push")
                    .header("content-type", "application/json")
                    .body(Body::from(pubsub_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res3.status(), StatusCode::NO_CONTENT);

        // 4. Reject unknown JSON field with 400
        let bad_res = app
            .oneshot(
                Request::post("/v1/ingest")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"unknown_field": 1}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_res.status(), StatusCode::BAD_REQUEST);

        let lines: Vec<_> = std::fs::read_to_string(&out_file)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(lines.len(), 2);
    }
}
