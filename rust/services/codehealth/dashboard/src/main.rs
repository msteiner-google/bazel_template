mod config;

use anyhow::Result;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use codehealth_sources::{DashboardDataSource, SourceError, build_dashboard_source};
use config::DashboardConfig;
use platform_auth::{AuthError, Authenticator, build_authenticator};
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tower_http::compression::CompressionLayer;
use tower_http::cors::CorsLayer;
use tower_http::services::{ServeDir, ServeFile};

#[derive(Clone)]
struct AppState {
    source: Arc<dyn DashboardDataSource>,
    auth: Arc<dyn Authenticator>,
}

#[derive(Debug, Deserialize)]
struct RefreshQuery {
    #[serde(default)]
    refresh: bool,
}

#[derive(Debug, Deserialize)]
struct DailyQuery {
    project_id: String,
    repo_slot: String,
    #[serde(default)]
    refresh: bool,
}

fn map_auth_err(e: AuthError) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "unauthorized", "detail": e.to_string() })),
    )
        .into_response()
}

fn map_source_err(e: SourceError) -> Response {
    tracing::error!(error = %e, "dashboard data source query failed");
    (
        StatusCode::BAD_GATEWAY,
        Json(json!({ "error": "upstream_source_error", "detail": e.to_string() })),
    )
        .into_response()
}

async fn healthz(State(state): State<AppState>) -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "service": "codehealth_dashboard",
        "source": state.source.kind(),
        "auth": state.auth.provider(),
    }))
}

async fn api_me(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match state.auth.authenticate(&headers).await {
        Ok(Some(user)) => Json(json!({
            "authenticated": true,
            "user": user,
        }))
        .into_response(),
        Ok(None) => Json(json!({
            "authenticated": false,
            "user": serde_json::Value::Null,
        }))
        .into_response(),
        Err(e) => map_auth_err(e),
    }
}

async fn api_portfolio(
    State(state): State<AppState>,
    Query(q): Query<RefreshQuery>,
) -> Response {
    match state.source.get_portfolio(q.refresh).await {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => map_source_err(e),
    }
}

async fn api_daily(State(state): State<AppState>, Query(q): Query<DailyQuery>) -> Response {
    match state
        .source
        .get_daily_snapshots(&q.project_id, &q.repo_slot, q.refresh)
        .await
    {
        Ok(snapshots) => Json(json!({
            "project_id": q.project_id,
            "repo_slot": q.repo_slot,
            "snapshots": snapshots,
        }))
        .into_response(),
        Err(e) => map_source_err(e),
    }
}

async fn api_my_repos(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<RefreshQuery>,
) -> Response {
    let user = match state.auth.authenticate(&headers).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "authentication_required" })),
            )
                .into_response();
        }
        Err(e) => return map_auth_err(e),
    };

    match state.source.get_my_repos(&user.user_id, q.refresh).await {
        Ok(repos) => Json(json!({
            "user_id": user.user_id,
            "repos": repos,
        }))
        .into_response(),
        Err(e) => map_source_err(e),
    }
}

async fn api_not_found() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "not_found" })),
    )
}

fn build_router(state: AppState, static_dir: &str) -> Router {
    let api_router = Router::new()
        .route("/me", get(api_me))
        .route("/portfolio", get(api_portfolio))
        .route("/daily", get(api_daily))
        .route("/my-repos", get(api_my_repos))
        .fallback(api_not_found);

    let index_html = PathBuf::from(static_dir).join("index.html");
    let spa_service = ServeDir::new(static_dir).fallback(ServeFile::new(index_html));

    Router::new()
        .route("/healthz", get(healthz))
        .nest("/api", api_router)
        .fallback_service(spa_service)
        .layer(CompressionLayer::new())
        .layer(CorsLayer::permissive())
        .with_state(state)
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

    let cfg = DashboardConfig::from_env_or_file()?;
    let source = build_dashboard_source(&cfg.source, cfg.cache_ttl_seconds)?;
    let auth = build_authenticator(&cfg.auth)?;
    let state = AppState { source, auth };
    let app = build_router(state, &cfg.static_dir);

    let addr: SocketAddr = format!("{}:{}", cfg.host, cfg.port).parse()?;
    tracing::info!(%addr, static_dir = %cfg.static_dir, "starting codehealth_dashboard");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use codehealth_schema::{OrgContributor, sample_valid_metrics, to_wire_json};
    use codehealth_sources::CodeHealthSourceConfig;
    use platform_auth::AuthConfig;
    use tower::ServiceExt;

    #[tokio::test]
    async fn serves_api_routes_auth_401_unknown_api_404_and_spa_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let jsonl = dir.path().join("snapshots.jsonl");
        let static_dir = dir.path().join("static");
        std::fs::create_dir_all(&static_dir).unwrap();
        std::fs::write(static_dir.join("index.html"), "<html><body>SPA</body></html>").unwrap();

        let mut m = sample_valid_metrics();
        m.contributors = vec![OrgContributor {
            user_id: "alice".into(),
            active_weeks: vec!["2026-12-07".into()],
        }];
        std::fs::write(
            &jsonl,
            format!("{}\n", serde_json::to_string(&to_wire_json(&m)).unwrap()),
        )
        .unwrap();

        let source = build_dashboard_source(
            &CodeHealthSourceConfig::Jsonl {
                path: jsonl.to_string_lossy().into_owned(),
            },
            0,
        )
        .unwrap();

        // Authenticated as alice
        let auth_alice = build_authenticator(&AuthConfig::None {
            dev_user_id: Some("alice".into()),
        })
        .unwrap();
        let app = build_router(
            AppState {
                source: source.clone(),
                auth: auth_alice,
            },
            &static_dir.to_string_lossy(),
        );

        let r_health = app
            .clone()
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_health.status(), StatusCode::OK);

        let r_portfolio = app
            .clone()
            .oneshot(Request::get("/api/portfolio").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_portfolio.status(), StatusCode::OK);
        let body_bytes = axum::body::to_bytes(r_portfolio.into_body(), 1_000_000)
            .await
            .unwrap();
        let body_str = String::from_utf8(body_bytes.to_vec()).unwrap();
        assert!(body_str.contains("acme_platform"));
        assert!(!body_str.contains("contributors"));

        let r_my = app
            .clone()
            .oneshot(Request::get("/api/my-repos").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_my.status(), StatusCode::OK);

        let r_404 = app
            .clone()
            .oneshot(Request::get("/api/does-not-exist").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_404.status(), StatusCode::NOT_FOUND);

        let r_spa = app
            .oneshot(Request::get("/portfolio").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_spa.status(), StatusCode::OK);

        // Unauthenticated must return 401 on /api/my-repos
        let auth_none = build_authenticator(&AuthConfig::None { dev_user_id: None }).unwrap();
        let unauth_app = build_router(
            AppState {
                source,
                auth: auth_none,
            },
            &static_dir.to_string_lossy(),
        );
        let r_401 = unauth_app
            .oneshot(Request::get("/api/my-repos").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_401.status(), StatusCode::UNAUTHORIZED);
    }
}
