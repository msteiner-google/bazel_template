# CodeHealth: Prescriptive Design & Implementation Guide (Bazel 9 Polyglot Monorepo)

**Origin:** Adapted from FDE CodeHealth (`design-doc.md`) into an **open-source-ready, organization-agnostic** platform built on reusable monorepo crates  
**Target repository template:** Bazel 9 (Bzlmod) language-first polyglot monorepo (`proto/`, `rust/`, `python/`, `ts/`, `bazel/`)  
**Status:** Prescriptive Implementation Spec  
**Authors:** Marcello Steiner (`msteiner@google.com`)  
**Last revision:** 2026-12-12

---

## 1. Objective & Layered Architecture

Build **CodeHealth**, an open-source, IP-conscious code quality and technical debt telemetry platform for AI-heavy engineering teams, cleanly separated into **two architectural layers** with nested namespace directories (`platform/` vs `codehealth/`) to prevent flat directory clutter:

### Layer A: Reusable Monorepo Platform Crates (`rust/libs/platform/`, ZERO project dependency)
Domain-agnostic building blocks designed to be reused by any future CLI, ingestor, or web service in this monorepo:
1. **`rust/libs/platform/sinks` (crate `platform_sinks`):** Generic outbound record writers (`RecordSink`, `OutboundRecord`) supporting `bigquery`, `pubsub`, `http`, `file`/`stdout`, `MultiSink` fan-out, plus feature-gated `db` and `kafka`.
2. **`rust/libs/platform/ingest` (crate `platform_ingest`):** Generic inbound transport adapters (`EnvelopeHandler`, `IngestWorker`, `RawEnvelope`) providing Axum routers (`POST /pubsub/push`, `POST /v1/ingest`) and supervised background pull workers (`file_watch`, plus feature-gated `kafka` and `pubsub_pull`).
3. **`rust/libs/platform/query` (crate `platform_query`):** Generic read-side storage clients & caching (`BigQueryQueryClient` parameterized REST API, `JsonlReader`, `HttpJsonClient`, `TtlCache` via `moka`, plus feature-gated `SqlQueryClient`).
4. **`rust/libs/platform/auth` (crate `platform_auth`):** Generic Axum request authentication (`Authenticator`: `oidc` RS256/ES256 JWKS, GCP `iap` ES256 JWKS, opt-in `proxy_header`, and `none`/dev mode) returning `AuthenticatedUser { user_id, email, provider }`.

### Layer B: CodeHealth Domain Layer (`proto/codehealth/`, `rust/*/codehealth/`, `ts/*/codehealth/`)
Thin domain crates and services composed on top of Layer A:
- **Compiled Protobuf Contract (`proto/codehealth/v1/report.proto`):** Top-level Proto3 single source of truth compiled hermetically by Bazel into **Rust** (`rust_prost_library`), **Python** (`py_proto_library`, ready for downstream analytics/ML), and **TypeScript** (`js_library` via `//bazel/proto:gen_es_toolchain` + `ts_proto_bundle`).
- **`rust/libs/codehealth/schema` (crate `codehealth_schema`):** Wraps `//proto/codehealth/v1:report_rust_proto` with strict JSON/Protobuf decoding, IP/PII domain validation, `to_outbound_record()`, `to_bigquery_row()`, and mechanical BigQuery DDL contract tests.
- **`rust/libs/codehealth/analyzer` (crate `codehealth_analyzer`) & `rust/tools/codehealth` (binary `codehealth`):** Native Rust (`edition = "2024"`) polyglot CLI (`tree-sitter` 9 `.scm` packs + `rayon` + Git mining + configurable `IdentityConfig`) publishing through `platform_sinks::RecordSink`.
- **`rust/services/codehealth/ingestor` (`@distroless_cc`):** Thin Axum + Tokio service implementing `platform_ingest::EnvelopeHandler` (size cap -> `codehealth_schema` decode/validate -> `platform_sinks::RecordSink`).
- **`rust/libs/codehealth/sources` (crate `codehealth_sources`) & `rust/services/codehealth/dashboard` (`@distroless_cc`):** Thin domain read adapter (`rollup.rs` + `RepoSnapshotView`) built on `platform_query`, wired with `platform_auth::Authenticator` and the compiled Angular 22 / ECharts 6 SPA (`//ts/apps/codehealth/dashboard:static_layer`).
- **`ts/libs/codehealth/api-client` & `ts/apps/codehealth/dashboard`:** Consumes `//proto/codehealth/v1:report_js_proto` via `ts_proto_bundle`, Angular 22 + ECharts 6 SPA with safe non-`innerHTML` Markdown rendering.

### Non-Negotiable Invariants (Enforce Mechanically in Tests)

1. **Strict platform/domain boundary:** `//rust/libs/platform/...` MUST NEVER depend on any `codehealth` target or `//proto/codehealth/...`. Enforce mechanically via `bazel query 'deps(//rust/libs/platform/...)' | grep codehealth` returning 0 matches.
2. **Proto-to-storage lockstep:** `proto/codehealth/v1/report.proto` is the single source of truth for Rust, Python, TypeScript, and Pub/Sub/Kafka schemas. Verify field lockstep with `infra/terraform/sql/repo_snapshots.sql` and `infra/terraform/bigquery.tf` in `//rust/libs/codehealth/schema:cross_layer_contract_test`.
3. **IP & PII boundary:** Outbound and ingested payloads MUST reject unknown JSON fields (`#[serde(deny_unknown_fields)]`) and permit ONLY: 6 metadata fields, 36 repo-level numeric metrics, org-scoped `contributors` (bare `user_id` slug matching configured `org_domains` + ISO Monday `active_weeks`, or `[]` when `identity.mode = disabled`), optional bounded prescriptive summaries (`short_summary` <= 280 chars, `findings_summary` <= 8,192 chars, which may cite file paths, function/symbol names, and package names), and optional manual handoff override (`handoff_override` + `handoff_override_rationale` <= 1,024 chars). Never export raw source code blocks, secrets/tokens, commit hashes, raw email addresses, external/customer identities, per-author commit counts, or per-file metric arrays.
4. **Contributor isolation across ALL read sources:** `codehealth_sources` MUST strip `contributors` from `get_portfolio()` and `get_daily_snapshots()` at the Rust type level (`RepoSnapshotView`), and MUST filter `get_my_repos(caller_user_id, ...)` strictly to `caller_user_id`. In BigQuery deployments, team groups MUST NEVER receive direct read access on `<prefix>_raw`.
5. **Bazel hermeticity & zero Dockerfiles:** Both server containers (`//rust/services/codehealth/ingestor:image` and `//rust/services/codehealth/dashboard:image`) MUST be built via `oci_service_image` (`//bazel/oci:container.bzl`) on **`@distroless_cc`** (`gcr.io/distroless/cc-debian13`, nonroot, pure-Rust `rustls-tls`, zero `libssl`). Secrets/DSNs/tokens MUST always be referenced by environment variable name (`*_env`).

---

## 2. Target Repository Layout (Exact Paths)

Keep existing starter targets (`proto/greeter/v1`, `rust/libs/greeter`, `rust/services/axum_server`, `python/libs/greeter`, `python/services/fastapi_server`, `ts/libs/api-client`, `ts/apps/angular_client`) intact unless explicitly told to remove them.

```text
MODULE.bazel                                 # Add new TS package.json entries to npm_translate_lock
.bazelrc                                     # Already has --@protobuf//bazel/toolchains:prefer_prebuilt_protoc & bootstrap_impl=script
.bazelignore                                 # Add node_modules & dist ignores for new TS packages
bazel/
  oci/                                       # Existing oci_service_image + registry presets (reuse as-is)
  proto/                                     # Existing gen_es_toolchain + ts_proto_bundle macro (reuse as-is)
proto/
  codehealth/
    v1/
      BUILD.bazel                            # exports_files(["report.proto"]), proto_library, rust_prost_library, py_proto_library, js_library, py_test
      report.proto                           # Canonical Proto3 wire contract (47 fields + OrgContributor)
      report_py_proto_test.py                # Keeps Python codegen verified for downstream Python consumers
infra/
  terraform/
    codehealth/                              # Optional parameterized GCP reference deployment
      BUILD.bazel                            # filegroup(:contract_files) exporting bigquery.tf + sql/repo_snapshots.sql
      versions.tf
      variables.tf                           # project_id, dataset_prefix, team_group_email, allowed_auth_domains
      main.tf                                # Artifact Registry, Pub/Sub (reads ../../../proto/codehealth/v1/report.proto) + DLQ, ingestor Cloud Run, IAM, alerts
      bigquery.tf                            # <prefix>_raw tables + <prefix> Authorized Views
      dashboard.tf                           # Cloud Run Gen 2 Rust Axum dashboard service
      outputs.tf
      terraform.tfvars.example
      sql/
        projects.sql
        repo_snapshots.sql
        v_project_daily.sql
        v_project_latest.sql
        v_my_repos.sql
        v_weekly_portfolio_trends.sql
rust/
  Cargo.toml                                 # Add 10 new members + workspace dependencies
  Cargo.lock                                 # Regenerated via cargo generate-lockfile --manifest-path rust/Cargo.toml
  libs/
    platform/                                # Reusable monorepo platform crates (ZERO project deps)
      sinks/                                 # crate: platform_sinks
        BUILD.bazel
        Cargo.toml
        src/
          lib.rs                             # OutboundRecord, RecordSink, SinkConfig, MultiSink, PublishReceipt, SinkError, build_sink()
          gcp_auth.rs                        # Shared GCP Metadata Server / gcloud ADC bearer token provider
          bigquery.rs                        # v1: BigQuery tabledata.insertAll REST API sink (insertId dedup)
          pubsub.rs                          # v1: Cloud Pub/Sub REST API sink (JSON or Proto binary)
          http.rs                            # v1: Generic REST POST sink (bearer_token_env, retries, X-Idempotency-Key)
          file.rs                            # v1: Local JSONL file + stdout sinks
          extensions.rs                      # Feature-gated config contracts for db (postgres/sqlite) & kafka
      ingest/                                # crate: platform_ingest
        BUILD.bazel
        Cargo.toml
        src/
          lib.rs                             # RawEnvelope, PayloadFormat, IngestError, EnvelopeHandler, IngestWorker, IngestSourceConfig
          pubsub_push.rs                     # v1: Reusable Axum router for GCP Pub/Sub push envelopes
          http_ingest.rs                     # v1: Reusable Axum router for direct JSON/Protobuf POST + bearer_token_env auth
          file_watch.rs                      # v1: Reusable JSONL drop-file / directory polling worker
          extensions.rs                      # Feature-gated pull workers: kafka (ingest-kafka), pubsub_pull (ingest-pubsub-pull)
      query/                                 # crate: platform_query
        BUILD.bazel
        Cargo.toml
        src/
          lib.rs                             # QueryError, QueryParam, re-exports
          bigquery.rs                        # v1: Generic parameterized BigQuery Jobs Query REST client
          jsonl.rs                           # v1: Generic streaming JSONL file / directory reader
          http.rs                            # v1: Generic HTTP JSON reader (bearer_token_env + retries)
          cache.rs                           # v1: Generic TtlCache<K, V> wrapping moka with ?refresh=true bypass helper
          extensions.rs                      # Feature-gated SqlQueryClient (source-postgres, source-sqlite)
      auth/                                  # crate: platform_auth
        BUILD.bazel
        Cargo.toml
        src/
          lib.rs                             # AuthenticatedUser, Authenticator, AuthConfig, AuthError, build_authenticator()
          oidc.rs                            # v1: Standard RS256/ES256 OIDC JWKS verifier + allowed_domains + claim extraction + optional HMAC hash
          iap.rs                             # v1: GCP Cloud Run IAP ES256 JWKS verifier + allowed_domains
          proxy_header.rs                    # v1: Opt-in trusted reverse-proxy header extractor
          none.rs                            # v1: Local/dev fallback (optional DEV_USER_ID)
    codehealth/                              # CodeHealth domain crates
      schema/                                # crate: codehealth_schema
        BUILD.bazel                          # Depends on //proto/codehealth/v1:report_rust_proto + //rust/libs/platform/sinks
        Cargo.toml
        src/
          lib.rs                             # validate(), from_strict_json(), from_proto_bytes(), to_wire_json(), to_bigquery_row(), to_outbound_record()
        tests/
          cross_layer_contract_test.rs       # Verifies proto/codehealth/v1/report.proto <-> infra/terraform/codehealth/{bigquery.tf,sql/repo_snapshots.sql}
      sources/                               # crate: codehealth_sources
        BUILD.bazel                          # Thin domain adapter depending on //rust/libs/platform/query + //rust/libs/codehealth/schema
        Cargo.toml
        src/
          lib.rs                             # DashboardDataSource trait, CodeHealthSourceConfig, build_dashboard_source()
          rollup.rs                          # Shared same-day / weekly tier deduplication + RepoSnapshotView (omits contributors)
          bigquery_adapter.rs                # CodeHealth SQL queries over platform_query::BigQueryQueryClient
          jsonl_adapter.rs                   # CodeHealth snapshot loader over platform_query::JsonlReader
          http_adapter.rs                    # CodeHealth feed loader over platform_query::HttpJsonClient
          cached_adapter.rs                  # Wraps DashboardDataSource with platform_query::TtlCache
      analyzer/                              # crate: codehealth_analyzer
        BUILD.bazel                          # rust_library (compile_data = glob(["queries/*.scm"])) + unit & golden tests
        Cargo.toml
        src/
          lib.rs, ast_engine.rs, cache.rs, clones.rs, config.rs, discovery.rs, doctor.rs,
          dsm.rs, git_mining.rs, pipeline.rs, report.rs, sast.rs, scoring.rs, summary.rs,
          verification.rs, wizard.rs
          queries/
            cpp.scm, go.scm, hcl.scm, java.scm, javascript.scm, kotlin.scm, python.scm, rust.scm, typescript.scm
        tests/
          golden/                            # Polyglot parity fixtures across all 9 languages
          golden_parity_test.rs
  tools/
    codehealth/                              # binary: codehealth
      BUILD.bazel                            # rust_binary(:codehealth), rust_test(:cli_test), pkg_tar(:release_tar)
      Cargo.toml                             # Includes [package.metadata.binstall] per docs/rust-cli-packaging.md
      src/
        main.rs                              # clap v4 CLI with 8 subcommands wiring codehealth_analyzer -> platform_sinks
  services/
    codehealth/
      ingestor/                              # binary: codehealth_ingestor
        BUILD.bazel                          # Depends on platform/{ingest,sinks} + codehealth/schema; oci_service_image(@distroless_cc)
        Cargo.toml
        src/
          main.rs                            # Mounts enabled platform_ingest routers & workers + GET /healthz
          config.rs                          # IngestorConfig::from_env_or_file()
          handler.rs                         # CodeHealthEnvelopeHandler implementing platform_ingest::EnvelopeHandler
      dashboard/                             # binary: codehealth_dashboard
        BUILD.bazel                          # Depends on platform/auth + codehealth/sources; oci_service_image(@distroless_cc + Angular :static_layer)
        Cargo.toml
        src/
          main.rs                            # Axum routes (/healthz, /api/*, ServeDir SPA fallback)
          config.rs                          # DashboardConfig::from_env_or_file()
ts/
  pnpm-workspace.yaml                        # Add "libs/*/*" and "apps/*/*" alongside "libs/*" and "apps/*"
  libs/
    codehealth/
      api-client/                            # package: @polyglot/codehealth-api-client
        BUILD.bazel                          # npm_link_all_packages, ts_proto_bundle(:report_proto_js), ts_project(:lib), npm_package(:pkg), js_test(:api_client_test)
        package.json
        tsconfig.json                        # ES2022, bundler, rootDirs: ["src", "dist"], types: ["node"]
        src/
          index.ts                           # Generated proto re-exports + BFF DTOs, evaluateHandoffGate(), parseSafeMarkdownBlocks(), HTTP wrappers
          index.test.ts                      # node --test unit tests
  apps/
    codehealth/
      dashboard/                             # Angular 22 + ECharts 6 SPA
        BUILD.bazel                          # npm_link_all_packages, ng_bin.ng(:dist), ng_bin.ng_binary(:serve), pkg_tar(:static_layer)
        angular.json                         # preserveSymlinks: true, analytics: false, cache.enabled: false
        package.json                         # Angular 22.3.3, @angular/router, echarts ^6.1.0, @bufbuild/protobuf 2.17.0, @polyglot/codehealth-api-client: workspace:*
        proxy.conf.json
        tsconfig.json
        tsconfig.app.json
        src/...                              # 4 routed views + MarkdownBlocksComponent (no innerHTML) + HandoffGateComponent + ECharts wrapper
skills/
  codehealth/
    SKILL.md
    references/
      setup-wizard.md
      publish.md
      metrics-guide.md
```

---

## 3. Exact Protobuf, Dependency & Container Blueprints

### 3.1 `proto/codehealth/v1/BUILD.bazel`
```starlark
load("@aspect_rules_js//js:defs.bzl", "js_library")
load("@protobuf//bazel:proto_library.bzl", "proto_library")
load("@protobuf//bazel:py_proto_library.bzl", "py_proto_library")
load("@rules_python//python:defs.bzl", "py_test")
load("@rules_rust_prost//:defs.bzl", "rust_prost_library")

package(default_visibility = ["//visibility:public"])

exports_files(["report.proto"])

proto_library(name = "report_proto", srcs = ["report.proto"])
rust_prost_library(name = "report_rust_proto", proto = ":report_proto")
py_proto_library(name = "report_py_proto", deps = [":report_proto"])
js_library(name = "report_js_proto", deps = [":report_proto"])

py_test(
    name = "report_py_proto_test",
    size = "small",
    srcs = ["report_py_proto_test.py"],
    main = "report_py_proto_test.py",
    deps = [":report_py_proto"],
)
```

- **Rust note:** `rust_prost_library` names the Rust crate after `proto_library` (`use report_proto::codehealth::v1::{CodeHealthMetrics, OrgContributor};`).
- **TypeScript note:** Consume `//proto/codehealth/v1:report_js_proto` inside `ts/libs/codehealth/api-client/BUILD.bazel` using `ts_proto_bundle` from `//bazel/proto:defs.bzl`, and include `:report_proto_js` in `npm_package(name = "pkg", ...)`.

### 3.2 Workspace Dependencies

- **Rust (`rust/Cargo.toml`):** Add the 10 new members:
  ```toml
  members = [
      "libs/greeter",
      "libs/platform/sinks",
      "libs/platform/ingest",
      "libs/platform/query",
      "libs/platform/auth",
      "libs/codehealth/schema",
      "libs/codehealth/sources",
      "libs/codehealth/analyzer",
      "tools/codehealth",
      "services/axum_server",
      "services/codehealth/ingestor",
      "services/codehealth/dashboard",
  ]
  ```
  *(Give each nested crate a globally unique Cargo package name: `platform_sinks`, `platform_ingest`, `platform_query`, `platform_auth`, `codehealth_schema`, `codehealth_sources`, `codehealth_analyzer`, `codehealth`, `codehealth_ingestor`, `codehealth_dashboard`.)*
  Key workspace crates: `serde`, `serde_json`, `serde_yaml`/`serde_yml`, `chrono`, `regex`, `thiserror`, `anyhow`, `base64`, `sha2`, `hmac`, `hex`, `subtle`, `uuid`, `prost`, `clap`, `rayon`, `globset`, `walkdir`, `streaming-iterator`, `tree-sitter` + 9 grammar crates (`python`, `typescript`, `javascript`, `java`, `kotlin-ng`/`kotlin`, `go`, `rust`, `cpp`, `hcl`), `axum` (`0.8`), `tokio`, `tokio-util`, `tower`, `tower-http` (`cors,fs,trace,compression-gzip,limit`), `reqwest` (`default-features = false, features = ["json", "rustls-tls"]`), `jsonwebtoken`, `moka` (`future`), `async-trait`, `tracing`, `tracing-subscriber`. Regenerate via `cargo generate-lockfile --manifest-path rust/Cargo.toml`.
- **TypeScript (`MODULE.bazel`, `.bazelignore`, `ts/pnpm-workspace.yaml`):**
  - Update `ts/pnpm-workspace.yaml` `packages:` to `["libs/*", "libs/*/*", "apps/*", "apps/*/*"]`.
  - Register `"//ts/libs/codehealth/api-client:package.json"` and `"//ts/apps/codehealth/dashboard:package.json"` in `npm.npm_translate_lock` in `MODULE.bazel`.
  - Add `ts/libs/codehealth/api-client/{node_modules,dist}` and `ts/apps/codehealth/dashboard/{node_modules,.angular,dist}` to `.bazelignore`.
  - Pin Angular `22.3.3` / CLI & build `22.3.1` / TS `6.0.3` / ECharts `^6.1.0` / `@bufbuild/protobuf` `2.17.0`, and run `bazel run -- @pnpm --dir ts install --lockfile-only`.

### 3.3 Container Blueprints (Both Services on `@distroless_cc`)

- **`ts/apps/codehealth/dashboard/BUILD.bazel`:** `pkg_tar(name = "static_layer", srcs = [":dist"], package_dir = "/app/static", strip_prefix = "dist/codehealth-dashboard/browser", visibility = ["//visibility:public"])`.
- **`rust/services/codehealth/ingestor/BUILD.bazel`:** `pkg_tar(name = "app_layer", srcs = [":codehealth_ingestor"], package_dir = "/app")` + `oci_service_image` on `@distroless_cc`, `entrypoint = ["/app/codehealth_ingestor"]`, `env = {"HOST": "0.0.0.0", "PORT": "8080"}`, `exposed_ports = ["8080/tcp"]`, `tars = [":app_layer"]`.
- **`rust/services/codehealth/dashboard/BUILD.bazel`:** `pkg_tar(name = "app_layer", srcs = [":codehealth_dashboard"], package_dir = "/app")` + `oci_service_image` on `@distroless_cc`, `entrypoint = ["/app/codehealth_dashboard"]`, `env = {"HOST": "0.0.0.0", "PORT": "8080", "STATIC_DIR": "/app/static"}`, `exposed_ports = ["8080/tcp"]`, `tars = [":app_layer", "//ts/apps/codehealth/dashboard:static_layer"]`.

---

## 4. Reusable Platform Crate Specifications (Layer A)

### 4.1 `rust/libs/platform/sinks` (`platform_sinks`)

```rust
#[derive(Debug, Clone)]
pub struct OutboundRecord {
    pub idempotency_key: String,                  // Used as BigQuery insertId, X-Idempotency-Key, etc.
    pub partition_key: Option<String>,            // Used as Kafka key or Pub/Sub ordering_key
    pub json: Option<serde_json::Value>,          // Standard snake_case JSON payload
    pub proto_bytes: Option<Vec<u8>>,             // Optional raw Protobuf wire bytes
    pub attributes: BTreeMap<String, String>,     // Transport metadata/headers
}

#[async_trait]
pub trait RecordSink: Send + Sync {
    fn kind(&self) -> &'static str;
    async fn check_ready(&self) -> Result<SinkHealth, SinkError>;
    async fn publish(&self, record: &OutboundRecord) -> Result<PublishReceipt, SinkError>;
    async fn publish_batch(&self, records: &[OutboundRecord]) -> Result<Vec<PublishReceipt>, SinkError>;
}
```

- **Declarative `SinkConfig`** (`#[serde(tag = "type", rename_all = "snake_case")]`, secrets always via `*_env`):
  - `bigquery` (`project_id`, `dataset`, `table`): Calls BigQuery `tabledata.insertAll` REST API with `insertId: record.idempotency_key` and `json: record.json`, authenticating via `gcp_auth.rs` (GCP Metadata Server or `CLOUDSDK_AUTH_ACCESS_TOKEN` / `gcloud` ADC). Returns `SinkError::Transient` on `5xx`/`429`/`insertErrors`.
  - `pubsub` (`topic`, `encoding: json | proto_binary`): Calls `POST https://pubsub.googleapis.com/v1/{topic}:publish` with base64-encoded JSON or `proto_bytes`.
  - `http` (`url`, `method`, `encoding: json | proto_binary`, `bearer_token_env`, `extra_headers`, `timeout_seconds`, `max_retries`): Sends `Content-Type: application/json` or `application/x-protobuf` + `X-Idempotency-Key` with exponential backoff on `429`/`5xx`.
  - `file` (`path`) / `stdout`: Mutex-guarded atomic JSONL line append.
  - `multi` (`mode: fail_fast | best_effort`, `sinks: Vec<SinkConfig>`): `MultiSink` fan-out.
  - Feature-gated extensions (`extensions.rs`): `db` (`driver: postgres | sqlite`, `dsn_env`, `table`; features `sink-postgres` / `sink-sqlite`) and `kafka` (`brokers`, `topic`, `encoding`, `sasl_username_env`, `sasl_password_env`; feature `sink-kafka`), returning `SinkError::UnsupportedSinkFeature` when unenabled.

### 4.2 `rust/libs/platform/ingest` (`platform_ingest`)

```rust
#[derive(Debug, Clone)]
pub struct RawEnvelope {
    pub message_id: String,                       // Pub/Sub messageId, X-Idempotency-Key, Kafka offset, or SHA-256
    pub source_kind: &'static str,                // "pubsub_push" | "http_ingest" | "file_watch" | "kafka" | ...
    pub content_type: PayloadFormat,              // Json | ProtoBinary | Auto
    pub bytes: Vec<u8>,
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, thiserror::Error)]
pub enum IngestError {
    #[error("payload exceeds max size")]
    PayloadTooLarge,                              // -> HTTP 413 (or 400 for Pub/Sub DLQ)
    #[error("invalid encoding: {0}")]
    InvalidEncoding(String),                      // -> HTTP 400 / permanent reject (DLQ)
    #[error("validation failed: {0}")]
    ValidationFailed(String),                     // -> HTTP 400 / permanent reject (DLQ)
    #[error("transient sink error: {0}")]
    TransientFailure(String),                     // -> HTTP 503 / retry with backoff (never ack)
}

#[async_trait]
pub trait EnvelopeHandler: Send + Sync {
    async fn handle(&self, envelope: RawEnvelope) -> Result<(), IngestError>;
}

#[async_trait]
pub trait IngestWorker: Send + Sync {
    fn kind(&self) -> &'static str;
    async fn run(
        self: Box<Self>,
        handler: Arc<dyn EnvelopeHandler>,
        shutdown: CancellationToken,
    ) -> Result<(), WorkerError>;
}
```

- **Built-in v1 adapters:**
  - `pubsub_push_router(path, max_bytes, handler)` -> Axum router handling GCP Pub/Sub push envelopes (`message.messageId` + base64 `message.data`), mapping permanent errors to `400`, transient errors to `503`, success to `204`.
  - `http_ingest_router(path, bearer_token_env, max_bytes, handler)` -> Axum router accepting raw `application/json` or `application/x-protobuf` with constant-time bearer auth (`subtle`), `X-Idempotency-Key` extraction, `401`/`413`/`400`/`503`/`204` responses.
  - `FileWatchWorker` (`file_watch`) -> polls a drop file/directory for new JSONL lines, dispatching each through `EnvelopeHandler` until `shutdown` fires.
- **Feature-gated workers (`extensions.rs`):** `kafka` (`ingest-kafka`: commits offsets only on `Ok`, routes permanent errors to optional `dlq_topic`) and `pubsub_pull` (`ingest-pubsub-pull`: REST `:pull` + `:acknowledge`).

### 4.3 `rust/libs/platform/query` (`platform_query`)

- `BigQueryQueryClient`: Parameterized BigQuery Jobs Query REST API (`POST .../queries`, `useLegacySql: false`, typed `QueryParam`) authenticated via GCP Metadata Server / `gcloud` ADC.
- `JsonlReader`: Streams and parses records from a single `.jsonl` file or directory of `*.jsonl` files into any `T: DeserializeOwned`.
- `HttpJsonClient`: Reusable `reqwest` (`rustls-tls`) GET client with optional `bearer_token_env` and retry policy.
- `TtlCache<K, V>`: Generic wrapper over `moka::future::Cache` exposing `get_or_load(key, bypass_cache: bool, loader)` (`ttl_seconds == 0` disables caching).
- Feature-gated `SqlQueryClient` (`source-postgres` / `source-sqlite`) in `extensions.rs`.

### 4.4 `rust/libs/platform/auth` (`platform_auth`)

```rust
#[derive(Debug, Clone, Serialize)]
pub struct AuthenticatedUser {
    pub user_id: String,                          // Normalized bare slug or HMAC hash
    pub email: Option<String>,
    pub provider: &'static str,                   // "oidc" | "iap" | "proxy_header" | "none"
}

#[async_trait]
pub trait Authenticator: Send + Sync {
    fn provider(&self) -> &'static str;
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Option<AuthenticatedUser>, AuthError>;
}
```

- **`oidc` (v1):** Verifies RS256/ES256 `Authorization: Bearer <jwt>` against `OIDC_JWKS_URL` (or discovery via `OIDC_ISSUER_URL`), validating `iss`, `aud` (`OIDC_AUDIENCE`), `exp`, optional `AUTH_ALLOWED_DOMAINS`, and extracting `user_id` from `OIDC_USER_ID_CLAIM` (default email local-part, optionally HMAC-SHA256 hashed when `IDENTITY_MODE=hashed` + `CODEHEALTH_IDENTITY_SALT`).
- **`iap` (v1):** Verifies ES256 `X-Goog-IAP-JWT-Assertion` against Google IAP JWKS (`https://www.gstatic.com/iap/verify/public_key-jwk`, refreshed on unknown `kid`), `iss == "https://cloud.google.com/iap"`, `aud == IAP_AUDIENCE`, `exp`, and configurable `AUTH_ALLOWED_DOMAINS`. Never trusts raw email headers.
- **`proxy_header` (v1):** Opt-in extractor reading `AUTH_PROXY_HEADER` (e.g. `X-Forwarded-User`) strictly behind a trusted reverse proxy.
- **`none` (v1):** Returns optional `DEV_USER_ID` or `None` for local/air-gapped single-user mode.

---

## 5. CodeHealth Domain Specifications (Layer B)

### 5.1 Canonical Proto3 Contract (`proto/codehealth/v1/report.proto`)

```protobuf
syntax = "proto3";

package codehealth.v1;

message OrgContributor {
  // Bare organization user slug matching ^[a-z0-9][a-z0-9._-]{0,127}$ (never a raw email).
  string user_id = 1;
  // Sorted, deduplicated ISO Monday DATE strings (YYYY-MM-DD).
  repeated string active_weeks = 2;
}

message CodeHealthMetrics {
  // Metadata (6)
  string schema_version = 1;                  // "1.0"
  string captured_at = 2;                     // UTC ISO-8601 timestamp
  string project_id = 3;                      // ^[a-z0-9][a-z0-9_-]{0,127}$
  string repo_slot = 4;                       // ^[a-z0-9][a-z0-9_-]{0,127}$
  string scope_mode = 5;                      // "scoped_paths_only" | "full_repo_agg"
  string analyzer_version = 6;                // semver

  // Executive rollups (5)
  int64 total_sloc = 7;
  double echs_score = 8;                      // 1.0..10.0
  double ai_friendliness_score = 9;           // 1.0..10.0
  double sqale_tdr_pct = 10;                  // 0.0..100.0
  int64 remediation_minutes = 11;

  // M1-M14 flat numeric metrics (31)
  double ccog_high_risk_pct = 12;             // M1: 0..100
  double ccog_very_high_pct = 13;             // M1: 0..100
  double unit_size_high_risk_pct = 14;        // M2: 0..100
  double mccabe_high_risk_pct = 15;           // M2: 0..100
  double clone_density_pct = 16;              // M3: 0..100
  double move_to_add_ratio = 17;              // M4: >= 0
  double dead_symbol_pct = 18;                // M4: 0..100
  double short_term_churn_14d_pct = 19;       // M5: 0..100
  int64 red_hotspot_count = 20;               // M6: >= 0
  double red_hotspot_sloc_pct = 21;           // M6: 0..100
  double propagation_cost_pct = 22;           // M7: 0..100
  int64 cyclic_component_count = 23;          // M7: >= 0
  double temporal_coupling_pct = 24;          // M8: 0..100
  double ai_authored_commit_pct = 25;         // 0..100
  optional double branch_coverage_pct = 26;   // M10: 0..100
  double assertion_density_100loc = 27;       // M10: >= 0
  optional double mutation_score_pct = 28;    // M10 (v1.1): 0..100, unset in v1
  optional double sast_high_per_kloc = 29;    // M11: >= 0, unset if no scanner
  int64 secrets_count = 30;                   // M11: >= 0
  double satd_per_kloc = 31;                  // M12: >= 0
  int64 agent_stub_count = 32;                // M12: >= 0
  int64 hallucinated_pkg_count = 33;          // M9: >= 0
  int64 osv_vuln_count = 34;                  // M9: >= 0
  int64 restricted_license_count = 35;        // M9: >= 0
  optional double agent_eval_coverage_pct = 36; // M12: 0..100
  optional double type_suppression_per_kloc = 37; // M13: >= 0, unset if no Py/TS
  int64 silent_failure_count = 38;            // M13: >= 0
  int64 p50_change_size_loc = 39;             // M14: >= 0
  double large_change_pct = 40;               // M14: 0..100
  double test_cochange_pct = 41;              // M14: 0..100
  double top1_author_share_90d_pct = 42;      // M14: 0..100

  // Org-scoped contributors & bounded prescriptive text (5)
  repeated OrgContributor contributors = 43;
  optional string short_summary = 44;         // <= 280 chars
  optional string findings_summary = 45;      // <= 8192 chars
  bool handoff_override = 46;                 // default false
  optional string handoff_override_rationale = 47; // <= 1024 chars, required iff handoff_override
}
```

### 5.2 Domain Validation (`rust/libs/codehealth/schema`) & Reference BigQuery Model (`infra/terraform/codehealth/sql/`)
- Enforces: `schema_version == "1.0"`, `scope_mode in {"scoped_paths_only", "full_repo_agg"}`, valid UTC `captured_at`, `project_id`/`repo_slot` regex `^[a-z0-9][a-z0-9_-]{0,127}$`, semver `analyzer_version`, `[1.0..10.0]` scores, `[0.0..100.0]` percentages, `>= 0` counts/ratios, `user_id` regex `^[a-z0-9][a-z0-9._-]{0,127}$` (no `@`), sorted deduplicated ISO Monday `active_weeks`, whitespace-normalized summaries (`<= 280` / `<= 8192` / `<= 1024`), and `handoff_override == true <=> handoff_override_rationale.is_some()`.
- `to_outbound_record(metrics, idempotency_key)` builds a `platform_sinks::OutboundRecord` with `partition_key = Some(format!("{}:{}", metrics.project_id, metrics.repo_slot))`, `json = Some(to_wire_json(metrics))` (`snake_case` + numeric `int64`s), and `proto_bytes = Some(metrics.encode_to_vec())`.
- `infra/terraform/codehealth/sql/`: `<prefix>_raw.{projects, repo_snapshots}` (`PARTITION BY snapshot_date`, `CLUSTER BY project_id, repo_slot`, `partition_expiration_days = 730`) + `<prefix>.{v_project_daily, v_project_latest, v_weekly_portfolio_trends, v_my_repos}` (Authorized Views omitting `contributors` except `SESSION_USER()`-filtered `v_my_repos`).

### 5.3 Polyglot Analyzer & CLI (`rust/libs/codehealth/analyzer` + `rust/tools/codehealth`)
- **Identity config (`identity:` in `.codehealth/config.yaml`):** `org_domains: ["acme.io"]` (or `CODEHEALTH_ORG_DOMAINS`), `mode: local_part | hashed | disabled` (`hash_salt_env: "CODEHEALTH_IDENTITY_SALT"`), optional `my_commit_emails` + `my_user_id`.
- **9 embedded `.scm` query packs** (`compile_data = glob(["queries/*.scm"])`): `python`, `typescript`, `javascript`, `java`, `kotlin`, `go`, `rust`, `cpp`, plus declarative `hcl` (excluded from M1/M2 imperative function denominators and M13 runtime hygiene).
- **5-stage pipeline & anti-false-positive guards:** (1) `git ls-files` + worktree-safe `.git/info/exclude`; (2) `tree-sitter` `QueryCursor` + `rayon` + `.codehealth/cache/` blob-SHA memoization, innermost nested-function attribution (M1/M2), statement-block clones (M3), DI-aware dead symbols (M4), bitset Warshall DSM + Tarjan SCCs (M7), defensive silent-failure filters (M13); (3) Git 90d behavioral/practices mining (`--first-parent`, `> 800 prod LOC` excluding tests/lockfiles) + full-history `IdentityConfig` contributor extraction; (4) M9 lockfile/`.venv` `*.dist-info`/OSV/SPDX license checks, M10 monorepo branch coverage + runnable-test-only assertions (`mutation_score_pct = None` in v1), M11 parallel file-cached SAST (`None` uncached if no scanner on `PATH`) + secrets, M12 SATD/stubs/`*Agent(...)`-scoped evals, ECHS/AI-Friendliness/SQALE rollups + 6-check Handoff Readiness Gate; (5) `.codehealth/{local-audit.json, CODEHEALTH_LOCAL.md, metrics.json}`, `HEAD`-stamped `.codehealth/ai-summary.json`, latest-only `backfill`.
- **9 `clap` v4 subcommands** (`NO_COLOR` respected): `init-config`, `doctor` (runs `sink.check_ready()`, detects ADK/LangGraph/LangChain flavors, and reports embedded Z3 solver & verification spec readiness), `analyze`, `verify` (standalone agent control-flow Z3 verification + TCB boundary audit + Proto3 receipt per `projects/agent-verification-architecture.md`), `set-summary`, `set-handoff-override`, `summarize`, `publish` (`--yes`, `--dry-run`, `--no-summary`, `--sink-type` overrides), `backfill`. Distribute per `docs/rust-cli-packaging.md`.

### 5.4 Thin Ingestor Service (`rust/services/codehealth/ingestor`)
- Implements `CodeHealthEnvelopeHandler` (`platform_ingest::EnvelopeHandler`): enforces `MAX_PAYLOAD_BYTES` (default `65536`), decodes JSON (`from_strict_json`) or Protobuf binary (`from_proto_bytes`), runs `codehealth_schema::validate()`, converts via `to_outbound_record()` (or `to_bigquery_row()` when targeting BigQuery), dispatches to `Arc<dyn platform_sinks::RecordSink>` (single sink or `MultiSink`), and emits one structured `tracing` JSON log line (`message_id`, `source_kind`, `sink_kind`, `project_id`, `repo_slot`, `status`, `latency_ms`).
- Mounts enabled `platform_ingest` HTTP routers (`pubsub_push`, `http_ingest`) alongside `GET /healthz` and supervises enabled `IngestWorker` background tasks (`file_watch`, feature-gated `kafka`/`pubsub_pull`) with graceful SIGTERM `CancellationToken`.

### 5.5 Thin Dashboard BFF (`rust/libs/codehealth/sources` + `rust/services/codehealth/dashboard`) & Angular 22 SPA (`ts/`)
- **`rust/libs/codehealth/sources`:** Defines `DashboardDataSource` trait + `rollup.rs` (same-day latest dedup, weekly tier dedup, `RepoSnapshotView` omitting `contributors` at the Rust type level) with adapters over `platform_query::{BigQueryQueryClient, JsonlReader, HttpJsonClient, TtlCache}` (plus feature-gated `db`/`composite` configs).
- **`rust/services/codehealth/dashboard`:** Wires `platform_auth::Authenticator` (`oidc|iap|proxy_header|none`) + `codehealth_sources::DashboardDataSource` into Axum routes: `GET /healthz`, `GET /api/me`, `GET /api/portfolio`, `GET /api/daily`, `GET /api/my-repos` (`401` unless authenticated), and `ServeDir(STATIC_DIR)` SPA fallback (`404` JSON on unknown `/api/*`).
- **`ts/libs/codehealth/api-client` & `ts/apps/codehealth/dashboard`:** Bundles `//proto/codehealth/v1:report_js_proto` via `ts_proto_bundle`; Angular 22.3 + ECharts 6 SPA with WCAG 2.1 AA states across 4 views (**Portfolio & Handoff** with Weekly Health Tier Trend Repos/% toggle, **Repo Explorer** with 6-check Handoff Gate + override banner + safe non-`innerHTML` `MarkdownBlocksComponent` + two single-axis ECharts trends + M1-M14 signals, **My Repos** Priority Matrix scatterplot, **Metrics Guide**).

### 5.6 Reference Terraform (`infra/terraform/codehealth/`) & Agent Skill (`skills/codehealth/`)
- **`infra/terraform/codehealth/`:** Parameterized GCP reference IaC (`var.project_id`, `var.dataset_prefix`, `var.team_group_email`, `var.allowed_auth_domains`), Pub/Sub topic attaching `../../../proto/codehealth/v1/report.proto` + DLQ, Cloud Run Gen 2 Rust services, BigQuery `<prefix>_raw` (730d TTL) + `<prefix>` Authorized Views, alerting, and `BUILD.bazel` exporting `filegroup(:contract_files)`.
- **`skills/codehealth/`:** `SKILL.md` + `references/{setup-wizard,publish,metrics-guide}.md`. `setup-wizard.md` works with `codehealth doctor --json` to configure `.codehealth/config.yaml`, verify embedded static Z3 readiness, scaffold out-of-band agent invariant specs (`.codehealth/invariants.yaml` with `boundaries`, `control_flow`, `axioms`, and `assumptions`, or external `--spec` path) for ADK (Python/Go/TS/Java) and LangGraph/LangChain, offer human-confirmed scaffolding of `policy/` or `trusted/` (`guards/`, `mutants/`, optional `CODEOWNERS`), optionally wire runtime trace export (`.codehealth/traces/*.jsonl`), and run an immediate `codehealth verify --repo .` smoke check (never editing `--spec` or `policy/`/`trusted/` silently outside explicit `/codehealth setup`; see `projects/agent-verification-architecture.md`).

---

## 6. Ordered Implementation & Verification Plan (For Implementing Agent)

Execute phases strictly in order. Do NOT advance until each phase's gate passes.

### Phase 0: Canonical `.proto`, Terraform Contracts & Lockfiles
1. Create `proto/codehealth/v1/{report.proto,report_py_proto_test.py,BUILD.bazel}`.
2. Create `infra/terraform/codehealth/{versions.tf,variables.tf,main.tf,bigquery.tf,dashboard.tf,outputs.tf,terraform.tfvars.example,BUILD.bazel}` and `infra/terraform/codehealth/sql/*.sql`.
3. Update `rust/Cargo.toml` and regenerate `rust/Cargo.lock`.
4. **Gate:** `bazel test //proto/codehealth/v1/... && bazel query //infra/terraform/codehealth:contract_files` passes.

### Phase 1: Reusable Monorepo Platform Crates (`rust/libs/platform/`, ZERO CodeHealth Coupling)
1. Implement `rust/libs/platform/sinks` (`OutboundRecord`, `RecordSink`, `bigquery`, `pubsub`, `http`, `file`/`stdout`, `MultiSink`, `extensions`).
2. Implement `rust/libs/platform/ingest` (`RawEnvelope`, `EnvelopeHandler`, `IngestWorker`, `pubsub_push`, `http_ingest`, `file_watch`, `extensions`).
3. Implement `rust/libs/platform/query` (`BigQueryQueryClient`, `JsonlReader`, `HttpJsonClient`, `TtlCache`, `extensions`).
4. Implement `rust/libs/platform/auth` (`AuthenticatedUser`, `Authenticator`, `oidc`, `iap`, `proxy_header`, `none`).
5. **Gate:**
   - `bazel test //rust/libs/platform/...` passes 100%.
   - `bazel query 'deps(//rust/libs/platform/...)' | grep codehealth` returns **0 matches**.

### Phase 2: CodeHealth Schema Validator & Proto-to-Storage Contract Test
1. Implement `rust/libs/codehealth/schema` depending on `//proto/codehealth/v1:report_rust_proto` and `//rust/libs/platform/sinks` (`validate()`, `from_strict_json()`, `from_proto_bytes()`, `to_wire_json()`, `to_bigquery_row()`, `to_outbound_record()`, `cross_layer_contract_test`).
2. **Gate:** `bazel test //rust/libs/codehealth/schema/...` passes 100%.

### Phase 3: Rust Polyglot Analyzer & `codehealth` CLI
1. Implement `rust/libs/codehealth/analyzer` (9 `.scm` packs, `IdentityConfig` modes, Stages 1-5, golden parity & false-positive tests; build secret test strings programmatically).
2. Implement `rust/tools/codehealth` (8 `clap` v4 subcommands wiring `codehealth_analyzer` -> `platform_sinks::RecordSink`).
3. **Gate:**
   - `bazel test //rust/libs/codehealth/analyzer/... //rust/tools/codehealth/...` passes 100%.
   - Offline self-audit: `bazel run //rust/tools/codehealth -- analyze --repo "$PWD" --no-sast`.
   - File-sink dry publish: `bazel run //rust/tools/codehealth -- publish --repo "$PWD" --sink-type file --file-path /tmp/ch_smoke.jsonl --yes && rm -f /tmp/ch_smoke.jsonl`.

### Phase 4: Thin Rust Ingestor (`rust/services/codehealth/ingestor`)
1. Implement `rust/services/codehealth/ingestor` composing `platform_ingest`, `codehealth_schema`, and `platform_sinks` (`oci_service_image` on `@distroless_cc`).
2. **Gate:**
   - `bazel test //rust/services/codehealth/ingestor/...` passes.
   - Verify max GLIBC <= 2.41 (`objdump -T`) and zero `libssl` dependency.
   - Podman smoke test: load `//rust/services/codehealth/ingestor:image.tar`, run with `-e INGEST_SINK_TYPE=file -e JSONL_SINK_PATH=/tmp/out.jsonl -e INGEST_API_TOKEN=secret`, verify `GET /healthz` -> `200`, `POST /v1/ingest` -> `204`, and `POST /pubsub/push` -> `204`.

### Phase 5: TypeScript Client (`ts_proto_bundle`) & Angular 22 / ECharts 6 SPA (`ts/`)
1. Update `ts/pnpm-workspace.yaml` with `"libs/*/*"` and `"apps/*/*"`.
2. Implement `ts/libs/codehealth/api-client` using `ts_proto_bundle(proto = "//proto/codehealth/v1:report_js_proto", ...)`.
3. Implement `ts/apps/codehealth/dashboard` (Angular 22.3 + ECharts 6, 4 views, `:dist`, `:serve`, `:static_layer`).
4. Wire into `MODULE.bazel` + `.bazelignore` and regenerate `ts/pnpm-lock.yaml`.
5. **Gate:** `bazel test //ts/...` and `bazel build //ts/apps/codehealth/dashboard:static_layer` pass cleanly.

### Phase 6: CodeHealth Dashboard Sources, Thin Rust Axum BFF & Full Zero-Cloud E2E Smoke Test
1. Implement `rust/libs/codehealth/sources` (thin domain adapter over `platform_query` + `rollup.rs`).
2. Implement `rust/services/codehealth/dashboard` composing `platform_auth`, `codehealth_sources`, and `//ts/apps/codehealth/dashboard:static_layer` (`oci_service_image` on `@distroless_cc`).
3. **Gate:**
   - `bazel test //rust/libs/codehealth/sources/... //rust/services/codehealth/dashboard/...` passes.
   - Verify max GLIBC <= 2.41 (`objdump -T`) and zero `libssl` dependency.
   - **Full zero-cloud E2E Podman test (CLI -> Ingestor -> Dashboard):**
     1. Run `codehealth-ingestor` container writing to a shared volume `/data/snapshots.jsonl` (`INGEST_SINK_TYPE=file`, `INGEST_API_TOKEN=testtoken`).
     2. Run `codehealth` CLI with `http` sink posting a self-audit snapshot to `http://127.0.0.1:8081/v1/ingest`.
     3. Run `codehealth-dashboard` container reading `/data/snapshots.jsonl` (`AUTH_PROVIDER=none`, `DEV_USER_ID=<user>`, `DASHBOARD_SOURCE_TYPE=jsonl`) and verify `GET /healthz`, `GET /api/me`, `GET /api/portfolio`, `GET /api/my-repos`, and `GET /` (Angular 22 SPA) all return HTTP 200 with the ingested snapshot.

### Phase 7: Skill, Docs & Full Monorepo Verification
1. Author `skills/codehealth/SKILL.md` and `skills/codehealth/references/{setup-wizard,publish,metrics-guide}.md`.
2. Update `AGENTS.md` and `README.md`.
3. **Final Gate:** `bazel test //...`, stamped multi-registry URL checks (`gar_us`, `ghcr`), and `terraform -chdir=infra/terraform/codehealth validate`.

---

## 7. Operations, Privacy & Academic References

- **Privacy & Data Minimization:** Week-coarsened `active_weeks` (ISO Mondays), configurable `identity.mode` (`local_part` / `hashed` / `disabled`), strict external-author stripping, type-level omission of `contributors` from portfolio/daily views (`RepoSnapshotView`), and a 2-year retention TTL (`partition_expiration_days = 730`) align with GDPR data minimization, EMEA Works Council requirements, and enterprise workforce-data policies.
- **Latency & Availability:** Local Rust CLI `--no-sast` target `p50 <= 1.5s` cold / `<= 0.5s` warm on 150k SLOC repos; full SAST run `<= 10s` cold / `<= 3s` warm; Rust Distroless services cold start `< 50ms`; 99.5% monthly ingestion availability with Pub/Sub or Kafka buffering.
- **Deferred to v1.1+ / Parked:** Sampled mutation testing (`mutation_score_pct`), opt-in VCS PR review hygiene (`--with-pr-metrics`), direct SQL DB / Kafka sink, source & ingest-worker feature implementations (behind `sink-*` / `source-*` / `ingest-*` Cargo features), `protovalidate` CEL annotations inside `report.proto`, and optional org CI automation.
- **Academic Grounding (M1-M14):** Campbell (2018); Muñoz Barón et al. (2020); McCabe (1976); Heitlager, Kuipers, & Visser (2007); GitClear (2025); Liu et al. (2026); Nagappan & Ball (2005); Tornhill & Borg (2022); Borg et al. (2024, 2026); MacCormack, Rusnak, & Baldwin (2006); Chidamber & Kemerer (1994); Spracklen et al. (2025); Athanasiou et al. (2014); Just et al. (2014); Petrović & Ivanković (2018); Foster et al. (2025); Pearce et al. (2022); Potdar & Shihab (2014); Letouzey (2012); Sadowski et al. (2018); Kamei et al. (2013); Zaidman et al. (2011); Avelino et al. (2016).
