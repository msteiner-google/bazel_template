//! Reusable read-side query clients and caching primitives for monorepo services.

pub mod bigquery;
pub mod cache;
pub mod extensions;
pub mod http;
pub mod jsonl;

use serde::{Deserialize, Serialize};

pub use bigquery::BigQueryQueryClient;
pub use cache::TtlCache;
pub use extensions::*;
pub use http::HttpJsonClient;
pub use jsonl::JsonlReader;

/// Unified error type returned by all query clients and readers in `platform_query`.
#[derive(Debug, thiserror::Error)]
pub enum QueryError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("authentication error: {0}")]
    Auth(String),
    #[error("decode error: {0}")]
    Decode(String),
    #[error("upstream error: {0}")]
    Upstream(String),
    #[error("source feature `{0}` is not enabled in this build")]
    UnsupportedSourceFeature(&'static str),
}

/// Named query parameter passed to parameterized backends such as BigQuery.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueryParam {
    pub name: String,
    pub value: QueryParamValue,
}

/// Typed value for a [`QueryParam`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum QueryParamValue {
    String(String),
    Int64(i64),
    Float64(f64),
    Bool(bool),
    Date(String),
}

impl QueryParam {
    pub fn string(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: QueryParamValue::String(value.into()),
        }
    }

    pub fn int64(name: impl Into<String>, value: i64) -> Self {
        Self {
            name: name.into(),
            value: QueryParamValue::Int64(value),
        }
    }

    pub fn float64(name: impl Into<String>, value: f64) -> Self {
        Self {
            name: name.into(),
            value: QueryParamValue::Float64(value),
        }
    }

    pub fn bool(name: impl Into<String>, value: bool) -> Self {
        Self {
            name: name.into(),
            value: QueryParamValue::Bool(value),
        }
    }

    pub fn date(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: QueryParamValue::Date(value.into()),
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::Duration;

    #[derive(Debug, Clone)]
    pub struct CapturedRequest {
        pub method: String,
        pub path: String,
        pub headers: HashMap<String, String>,
        pub body: String,
    }

    #[derive(Debug, Clone)]
    pub struct MockResponse {
        pub status: u16,
        pub headers: Vec<(String, String)>,
        pub body: String,
    }

    impl MockResponse {
        pub fn json(status: u16, body: impl Into<String>) -> Self {
            Self {
                status,
                headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                body: body.into(),
            }
        }
    }

    pub struct MockHttpServer {
        addr: SocketAddr,
        requests: Arc<Mutex<Vec<CapturedRequest>>>,
        handle: Option<JoinHandle<()>>,
    }

    impl MockHttpServer {
        pub fn start<F>(expected_requests: usize, handler: F) -> Self
        where
            F: Fn(usize, &CapturedRequest) -> MockResponse + Send + 'static,
        {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock HTTP server");
            let addr = listener.local_addr().expect("mock server local_addr");
            let requests = Arc::new(Mutex::new(Vec::new()));
            let requests_clone = Arc::clone(&requests);

            let handle = std::thread::spawn(move || {
                for idx in 0..expected_requests {
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    let req = read_http_request(&mut stream);
                    let resp = handler(idx, &req);
                    requests_clone
                        .lock()
                        .expect("lock captured requests")
                        .push(req);
                    write_http_response(&mut stream, &resp);
                }
            });

            Self {
                addr,
                requests,
                handle: Some(handle),
            }
        }

        pub fn base_url(&self) -> String {
            format!("http://{}", self.addr)
        }

        pub fn captured_requests(&self) -> Vec<CapturedRequest> {
            self.requests
                .lock()
                .expect("lock captured requests")
                .clone()
        }

        pub fn finish(mut self) -> Vec<CapturedRequest> {
            if let Some(handle) = self.handle.take() {
                handle.join().expect("mock HTTP server thread panicked");
            }
            self.captured_requests()
        }
    }

    fn read_http_request(stream: &mut TcpStream) -> CapturedRequest {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];

        let header_end = loop {
            if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
                break pos + 4;
            }
            let n = stream.read(&mut chunk).expect("read request headers");
            assert!(n > 0, "unexpected EOF while reading HTTP headers");
            buf.extend_from_slice(&chunk[..n]);
        };

        let header_str = String::from_utf8_lossy(&buf[..header_end - 4]);
        let mut lines = header_str.split("\r\n");
        let request_line = lines.next().expect("missing HTTP request line");
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or_default().to_string();
        let path = parts.next().unwrap_or_default().to_string();

        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let content_length: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);

        let mut body_bytes = buf[header_end..].to_vec();
        while body_bytes.len() < content_length {
            let n = stream.read(&mut chunk).expect("read request body");
            if n == 0 {
                break;
            }
            body_bytes.extend_from_slice(&chunk[..n]);
        }
        body_bytes.truncate(content_length);

        CapturedRequest {
            method,
            path,
            headers,
            body: String::from_utf8_lossy(&body_bytes).to_string(),
        }
    }

    fn write_http_response(stream: &mut TcpStream, resp: &MockResponse) {
        let reason = match resp.status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            429 => "Too Many Requests",
            500 => "Internal Server Error",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            _ => "Status",
        };
        let mut raw = format!(
            "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            resp.status,
            reason,
            resp.body.len()
        );
        for (k, v) in &resp.headers {
            raw.push_str(&format!("{k}: {v}\r\n"));
        }
        raw.push_str("\r\n");
        raw.push_str(&resp.body);
        stream
            .write_all(raw.as_bytes())
            .expect("write HTTP response");
        let _ = stream.flush();
    }

    fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack
            .windows(needle.len())
            .position(|window| window == needle)
    }
}
