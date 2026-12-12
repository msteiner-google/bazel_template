use std::net::SocketAddr;

use axum::{
    extract::Query,
    routing::get,
    Json, Router,
};
use greeter::{build_greeting, Greeting};
use serde::{Deserialize, Serialize};
use tower_http::cors::CorsLayer;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct HealthResponse {
    status: String,
    backend: String,
    language: String,
}

#[derive(Debug, Deserialize)]
struct GreetQuery {
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GreetRequest {
    name: String,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_string(),
        backend: "axum".to_string(),
        language: "rust".to_string(),
    })
}

async fn greet_get(Query(params): Query<GreetQuery>) -> Json<Greeting> {
    let name = params.name.unwrap_or_default();
    Json(build_greeting(&name, "axum"))
}

async fn greet_post(Json(payload): Json<GreetRequest>) -> Json<Greeting> {
    Json(build_greeting(&payload.name, "axum"))
}

pub fn app() -> Router {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/greet", get(greet_get).post(greet_post))
        .layer(CorsLayer::permissive())
}

#[tokio::main]
async fn main() {
    let host = std::env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3001);

    let addr: SocketAddr = format!("{host}:{port}")
        .parse()
        .expect("invalid HOST/PORT bind address");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind TCP listener");

    println!("Axum server listening on http://{addr}");
    axum::serve(listener, app())
        .await
        .expect("axum server error");
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    #[tokio::test]
    async fn health_endpoint_returns_ok() {
        let response = app()
            .oneshot(
                Request::builder()
                    .uri("/api/health")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let health: HealthResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(health.status, "ok");
        assert_eq!(health.backend, "axum");
        assert_eq!(health.language, "rust");
    }

    #[tokio::test]
    async fn greet_get_calls_custom_crate() {
        let response = app()
            .oneshot(
                Request::builder()
                    .uri("/api/greet?name=Rustacean")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let greeting: Greeting = serde_json::from_slice(&body).unwrap();
        assert_eq!(greeting.backend, "axum");
        assert_eq!(greeting.source, "libs/rust/greeter");
        assert_eq!(greeting.name_length, 9);
        assert!(greeting.message.contains("Hello, Rustacean!"));
    }

    #[tokio::test]
    async fn greet_post_calls_custom_crate() {
        let response = app()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/greet")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(r#"{"name":"Angular"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let greeting: Greeting = serde_json::from_slice(&body).unwrap();
        assert_eq!(greeting.name_length, 7);
        assert!(greeting.message.contains("Hello, Angular!"));
    }
}
