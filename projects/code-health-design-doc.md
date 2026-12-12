# CodeHealth: Prescriptive Design & Implementation Guide (Bazel 9 Polyglot Monorepo)

**Origin:** Adapted from FDE CodeHealth (`design-doc.md`) into an **open-source-ready, organization-agnostic** platform  
**Target repository template:** Bazel 9 (Bzlmod) language-first polyglot monorepo (`proto/`, `rust/`, `python/`, `ts/`, `bazel/`)  
**Status:** Prescriptive Implementation Spec  
**Authors:** Marcello Steiner (`msteiner@google.com`)  
**Last revision:** 2026-12-12

---

## 1. Objective & Architectural Invariants

Build **CodeHealth**, an open-source, IP-conscious code quality and technical debt telemetry platform for AI-heavy software engineering teams and consulting/FDE engagements, exercising every layer of this Bazel 9 polyglot monorepo:

- **Compiled Protobuf Contract (`proto/codehealth/v1/report.proto`):** Top-level Proto3 single source of truth compiled hermetically by Bazel into **Rust** (`rust_prost_library`), **Python** (`py_proto_library`), and **TypeScript** (`js_library` via `//bazel/proto:gen_es_toolchain` + `ts_proto_bundle`), and reusable directly as a Cloud Pub/Sub or Kafka schema. (See `docs/protobuf-codegen-in-bazel.md` and `proto/greeter/v1/`.)
- **Rust (`rust/`):**
  - **`codehealth` Local Polyglot CLI (`rust/tools/codehealth`):** Native Rust CLI (`edition = "2024"`) using `tree-sitter` C-side queries, `rayon` parallelism, Git mining, configurable organization identity matching (`org_domains`, `local_part | hashed | disabled`), and a **pluggable `TelemetrySink` abstraction (`rust/libs/codehealth_sinks`)** supporting Cloud Pub/Sub, generic HTTP REST endpoints, and local JSONL/stdout sinks in v1, plus feature-gated contracts for direct DB writes (Postgres/SQLite/BigQuery) and Kafka.
  - **`codehealth-dashboard` Backend BFF (`rust/services/codehealth_dashboard`):** Cloud-agnostic **Axum** server with **pluggable authentication (`DashboardAuthenticator`: OIDC/JWT, GCP IAP, trusted proxy header, or local dev mode)** and **pluggable read data sources (`rust/libs/codehealth_sources`: BigQuery, local JSONL files, upstream HTTP REST, plus feature-gated Postgres/SQLite/Composite)**, wrapped in an in-process `moka` LRU TTL cache and serving the compiled Angular 22 / ECharts 6 SPA from `/app/static` inside a single **Distroless (`@distroless_cc`)** OCI image.
- **Python (`python/`):**
  - **`codehealth-ingestor` (`python/services/codehealth_ingestor`):** Stateless **FastAPI** Pub/Sub push subscriber (reference cloud ingestion adapter) decoding and validating wire payloads via `//python/libs/codehealth_schema` (backed by `//proto/codehealth/v1:report_py_proto`) and streaming rows into private BigQuery `codehealth_raw.repo_snapshots` with `insertId = pubsub_message_id` (`@debian_slim` OCI image).
- **TypeScript / Angular (`ts/`):**
  - **`@polyglot/codehealth-api-client` (`ts/libs/codehealth-api-client`):** Consumes `//proto/codehealth/v1:report_js_proto` via `ts_proto_bundle`, adding typed BFF wrappers, Handoff Readiness Gate evaluation, and safe Markdown AST parsing (no `innerHTML`).
  - **`codehealth_dashboard` SPA (`ts/apps/codehealth_dashboard`):** Angular 22 + ECharts 6 frontend packed via `pkg_tar(:static_layer)` directly into the Rust Axum Distroless container image.

### Non-Negotiable Invariants (Enforce Mechanically in Tests)

1. **Proto-to-storage lockstep:** `proto/codehealth/v1/report.proto` is the single source of truth for Rust (`report_rust_proto`), Python (`report_py_proto`), TypeScript (`report_js_proto`), and Pub/Sub schemas. Mechanically verify field lockstep with `infra/terraform/sql/repo_snapshots.sql` and `infra/terraform/bigquery.tf` in BOTH `//rust/libs/codehealth_schema:cross_layer_contract_test` and `//python/libs/codehealth_schema:cross_layer_contract_test`.
2. **IP & PII boundary:** Outbound telemetry payloads MUST reject unknown JSON fields (`ignore_unknown_fields=False` / `#[serde(deny_unknown_fields)]`) and permit ONLY: 6 metadata fields, 36 repo-level numeric metrics, org-scoped `contributors` (bare `user_id` slug matching configured `org_domains` + ISO Monday `active_weeks`, or empty when `identity.mode = disabled`), optional bounded prescriptive summaries (`short_summary` <= 280 chars, `findings_summary` <= 8,192 chars, which may cite file paths, function/symbol names, and package names), and optional manual handoff override (`handoff_override` + `handoff_override_rationale` <= 1,024 chars). Never export raw source code blocks, secrets/tokens, commit hashes, raw email addresses, external/customer contributor identities, per-author commit counts, or per-file metric arrays.
3. **Sink, source, and identity independence:** Never hardcode Google-specific domains (`@google.com`), LDAP assumptions, GCP IAP, Cloud Pub/Sub, or BigQuery into core analyzer, CLI, or dashboard HTTP code. All writes go through `TelemetrySink`, all reads go through `DashboardDataSource`, all caller auth goes through `DashboardAuthenticator`, and all org domains/secrets come from config or `*_env` variables.
4. **Contributor isolation across ALL read sources:** Every `DashboardDataSource` implementation (BigQuery, JSONL, HTTP, Postgres/SQLite) MUST strip `contributors` from `get_portfolio()` and `get_daily_snapshots()` (enforced at the Rust type level via `RepoSnapshotView`), and MUST filter `get_my_repos(caller_user_id, ...)` strictly to `caller_user_id` via parameterized queries or in-memory filtering. In BigQuery deployments, team groups MUST NEVER receive direct read access on `codehealth_raw`.
5. **Bazel hermeticity & zero Dockerfiles:** All container images MUST be built via `oci_service_image` (`//bazel/oci:container.bzl`): `codehealth-dashboard` on `@distroless_cc` (Rust Axum + Angular `:static_layer`) and `codehealth-ingestor` on `@debian_slim` (Python FastAPI + `bootstrap_impl=script`). Never add Dockerfiles or commit `node_modules` / `target/`.

---

## 2. Target Repository Layout (Exact Paths)

Keep existing starter targets (`proto/greeter/v1`, `rust/libs/greeter`, `rust/services/axum_server`, `python/libs/greeter`, `python/services/fastapi_server`, `ts/libs/api-client`, `ts/apps/angular_client`) intact unless explicitly told to remove them.

```text
MODULE.bazel                                 # Already has protobuf 33.4, rules_rust_prost 0.75.0, js_proto_toolchain; add new TS package.json entries
.bazelrc                                     # Already has --@protobuf//bazel/toolchains:prefer_prebuilt_protoc & bootstrap_impl=script
.bazelignore                                 # Add node_modules & dist ignores for new TS packages
bazel/
  oci/                                       # Existing oci_service_image + registry presets (reuse as-is)
  proto/                                     # Existing gen_es_toolchain + ts_proto_bundle macro (reuse as-is)
proto/
  codehealth/
    v1/
      BUILD.bazel                            # exports_files(["report.proto"]), proto_library, rust_prost_library, py_proto_library, js_library
      report.proto                           # Canonical Proto3 wire contract (47 fields + OrgContributor)
infra/
  terraform/                                 # Optional reference GCP deployment (all org/project/domain names parameterized via variables.tf)
    BUILD.bazel                              # filegroup(:contract_files) exporting bigquery.tf + sql/repo_snapshots.sql
    versions.tf
    variables.tf                             # project_id, dataset_prefix, team_group_email, allowed_auth_domains, etc.
    main.tf                                  # Artifact Registry, Pub/Sub (reads ../../proto/codehealth/v1/report.proto) + DLQ, ingestor Cloud Run, IAM, alerts
    bigquery.tf                              # <prefix>_raw tables + <prefix> Authorized Views
    dashboard.tf                             # IAP/OIDC-protected Cloud Run Gen 2 Rust Axum dashboard service
    outputs.tf
    terraform.tfvars.example
    sql/
      projects.sql                           # Dimension table (project_id, org_unit, region, lead_user_id, delivery_stage)
      repo_snapshots.sql
      v_project_daily.sql
      v_project_latest.sql
      v_my_repos.sql
      v_weekly_portfolio_trends.sql
rust/
  Cargo.toml                                 # Add 6 new members + workspace dependencies
  Cargo.lock                                 # Regenerated via cargo generate-lockfile --manifest-path rust/Cargo.toml
  libs/
    codehealth_schema/
      BUILD.bazel                            # rust_library (depends on //proto/codehealth/v1:report_rust_proto), rust_test(:schema_test, :cross_layer_contract_test)
      Cargo.toml
      src/
        lib.rs                               # Re-exports report_proto::codehealth::v1::*, validate(), from_strict_json(), to_wire_json(), to_bigquery_row()
      tests/
        cross_layer_contract_test.rs         # Verifies proto/codehealth/v1/report.proto <-> infra/terraform/{bigquery.tf,sql/repo_snapshots.sql}
    codehealth_sinks/
      BUILD.bazel                            # rust_library + rust_test (mock HTTP/PubSub + file/stdout tests)
      Cargo.toml
      src/
        lib.rs                               # TelemetrySink trait, SinkConfig enum, PublishReceipt, SinkError, build_sink()
        pubsub.rs                            # v1: Cloud Pub/Sub REST API sink (gcloud ADC, JSON or Proto binary encoding)
        http.rs                              # v1: Generic REST POST sink (bearer_token_env / headers / retries / idempotency key)
        file.rs                              # v1: Local JSONL file + stdout sinks
        extensions.rs                        # Feature-gated config contracts for db (postgres/sqlite/bigquery) & kafka
    codehealth_sources/
      BUILD.bazel                            # rust_library + rust_test (BigQuery mock, JSONL, HTTP, dedup/privacy parity tests)
      Cargo.toml
      src/
        lib.rs                               # DashboardDataSource trait, DataSourceConfig enum, SourceError, build_source()
        rollup.rs                            # Shared pure deduplication (same-day latest, weekly tier trends) & contributor-stripping helpers
        bigquery.rs                          # v1: BigQuery Jobs Query REST API source (Authorized Views + parameterized caller_user_id)
        jsonl.rs                             # v1: Local JSONL file / directory source (zero-cloud local mode matching CLI file sink)
        http.rs                              # v1: Upstream REST API read source (bearer_token_env)
        cached.rs                            # Generic CachedDataSource<T> wrapper using moka LRU TTL cache (?refresh=true bypass)
        extensions.rs                        # Feature-gated config contracts for postgres, sqlite, and composite multi-source
    codehealth_analyzer/
      BUILD.bazel                            # rust_library (compile_data = glob(["queries/*.scm"])) + unit & golden tests
      Cargo.toml
      src/
        lib.rs
        ast_engine.rs                        # Stage 2: tree-sitter QueryCursor + rayon, M1/M2/M4/M12/M13
        cache.rs                             # Git blob-SHA memoization in .codehealth/cache/
        clones.rs                            # Stage 2: M3 AST-normalized statement-block clone hashing
        config.rs                            # .codehealth/config.yaml + IdentityConfig + worktree-safe .git/info/exclude
        discovery.rs                         # Stage 1: git ls-files + repo discovery hints
        doctor.rs                            # Preflight checks + JSON discovery output (includes sink.check_ready())
        dsm.rs                               # Stage 2: M7 bitset transitive reachability + Tarjan SCCs
        git_mining.rs                        # Stage 3: M4/M5/M6/M8/M14 + configurable org_domains contributor extraction
        pipeline.rs                          # 5-stage orchestrator + latest-only-summary historical backfill
        report.rs                            # .codehealth/CODEHEALTH_LOCAL.md + local-audit.json writer
        sast.rs                              # Stage 4: M11 parallel file-cached SAST (bandit, gosec, clippy, semgrep) + secrets
        scoring.rs                           # ECHS geometric mean, AI-Friendliness, SQALE TDR, 6-check Handoff Gate
        summary.rs                           # HEAD-stamped .codehealth/ai-summary.json persistence
        verification.rs                      # Stage 4: M9 lockfile/OSV/license + M10 coverage/assertions + M12 ADK/LLM evals
        wizard.rs                            # Interactive init-config wizard
        queries/
          cpp.scm
          go.scm
          hcl.scm
          java.scm
          javascript.scm
          kotlin.scm
          python.scm
          rust.scm
          typescript.scm
      tests/
        golden/                              # Polyglot parity fixtures across all 9 languages
        golden_parity_test.rs
  tools/
    codehealth/
      BUILD.bazel                            # rust_binary(:codehealth), rust_test(:cli_test), pkg_tar(:release_tar)
      Cargo.toml                             # Includes [package.metadata.binstall] per docs/rust-cli-packaging.md
      src/
        main.rs                              # clap v4 CLI with 8 subcommands
  services/
    codehealth_dashboard/
      BUILD.bazel                            # rust_binary (depends on //rust/libs/codehealth_sources), rust_test, pkg_tar(:app_layer), oci_service_image(:image on @distroless_cc)
      Cargo.toml
      src/
        main.rs                              # Axum composition root, routes, static SPA ServeDir + fallback
        auth.rs                              # Pluggable DashboardAuthenticator trait (OIDC/JWKS, GCP IAP, trusted proxy header, dev/none)
        config.rs                            # DashboardConfig::from_env() (selects AuthConfig + DataSourceConfig via env or YAML)
python/
  requirements.in                            # Add google-cloud-bigquery, loguru, pydantic, etc. for ingestor
  requirements_lock.txt                      # Recompiled via uv pip compile --python-version 3.14 --universal
  libs/
    codehealth_schema/
      BUILD.bazel                            # py_library (depends on //proto/codehealth/v1:report_py_proto), py_test(:schema_test, :cross_layer_contract_test)
      __init__.py
      schema.py                              # Wraps report_pb2 + strict JSON/proto validation (extra="forbid", ranges, regexes, Mondays, override) + to_bigquery_row()
      schema_test.py
      cross_layer_contract_test.py           # Verifies report_pb2.CodeHealthMetrics.DESCRIPTOR <-> bigquery.tf + repo_snapshots.sql
  services/
    codehealth_ingestor/
      BUILD.bazel                            # py_library, py_binary, py_test, pkg_tar(:app_layer), oci_service_image(:image on @debian_slim)
      __init__.py
      bq_writer.py
      config.py
      main.py                                # GET /healthz, POST /pubsub/push (supports JSON & binary Protobuf Pub/Sub encodings)
      models.py                              # PubSubPushEnvelope + strict validation delegating to //python/libs/codehealth_schema
      main_test.py
ts/
  libs/
    codehealth-api-client/
      BUILD.bazel                            # npm_link_all_packages, ts_proto_bundle(:report_proto_js), ts_project(:lib), npm_package(:pkg), js_test(:api_client_test)
      package.json                           # name: "@polyglot/codehealth-api-client"
      tsconfig.json                          # ES2022, bundler, rootDirs: ["src", "dist"], types: ["node"]
      src/
        index.ts                             # Re-exports generated proto types + typed BFF DTOs, evaluateHandoffGate(), parseSafeMarkdownBlocks(), HTTP wrappers
        index.test.ts                        # node --test unit tests (proto round-trip, gate & markdown tests)
  apps/
    codehealth_dashboard/
      BUILD.bazel                            # npm_link_all_packages, ng_bin.ng(:dist), ng_bin.ng_binary(:serve), pkg_tar(:static_layer)
      angular.json                           # preserveSymlinks: true, analytics: false, cache.enabled: false
      package.json                           # Angular 22.3.3, @angular/router, echarts ^6.1.0, @bufbuild/protobuf 2.17.0, @polyglot/codehealth-api-client: workspace:*
      proxy.conf.json                        # Dev proxy /api -> http://localhost:8080
      tsconfig.json
      tsconfig.app.json
      src/
        index.html
        main.ts
        styles.css
        app/
          app.config.ts
          app.routes.ts
          app.component.ts
          services/dashboard-api.service.ts
          components/
            markdown-blocks.component.ts     # Safe Angular template renderer (NO innerHTML)
            handoff-gate.component.ts        # 6-check readiness card + override rationale banner
            echarts-wrapper.component.ts     # Reusable ECharts 6 wrapper
          pages/
            portfolio.component.ts
            repo-explorer.component.ts
            my-repos.component.ts
            metrics-guide.component.ts
skills/
  codehealth/
    SKILL.md                                 # Unified agent skill (setup/doctor, offline audit default, override, gated publish/backfill)
    references/
      setup-wizard.md
      publish.md
      metrics-guide.md
```

---

## 3. Exact Protobuf & Bazel Wiring Blueprints

### 3.1 `proto/codehealth/v1/BUILD.bazel` (Exact Verified Pattern)
```starlark
load("@aspect_rules_js//js:defs.bzl", "js_library")
load("@protobuf//bazel:proto_library.bzl", "proto_library")
load("@protobuf//bazel:py_proto_library.bzl", "py_proto_library")
load("@rules_rust_prost//:defs.bzl", "rust_prost_library")

package(default_visibility = ["//visibility:public"])

# Export raw .proto for Terraform google_pubsub_schema and contract tests
exports_files(["report.proto"])

proto_library(
    name = "report_proto",
    srcs = ["report.proto"],
)

rust_prost_library(
    name = "report_rust_proto",
    proto = ":report_proto",
)

py_proto_library(
    name = "report_py_proto",
    deps = [":report_proto"],
)

js_library(
    name = "report_js_proto",
    deps = [":report_proto"],
)
```

### 3.2 Consuming the Generated Proto Per Language

- **Rust (`rust/libs/codehealth_schema/BUILD.bazel`):**
  - Depend on `"//proto/codehealth/v1:report_rust_proto"`.
  - `rust_prost_library` names the crate after the `proto_library` target (`report_proto`), so import as `use report_proto::codehealth::v1::{CodeHealthMetrics, OrgContributor};`.
  - Provide `from_strict_json(&str) -> Result<CodeHealthMetrics, SchemaError>`, `to_wire_json(&CodeHealthMetrics) -> serde_json::Value`, `to_bigquery_row(&CodeHealthMetrics, message_id: &str) -> serde_json::Value`, and `validate(&CodeHealthMetrics) -> Result<(), SchemaError>`.
  - **ProtoJSON / storage rule:** `to_wire_json()` and `to_bigquery_row()` MUST emit `snake_case` field names and JSON numbers for `int64` counts (NOT canonical ProtoJSON stringified `"18420"` or `camelCase`!), and always emit non-optional `0`/`false` fields.
- **Python (`python/libs/codehealth_schema/BUILD.bazel`):**
  - Depend on `"//proto/codehealth/v1:report_py_proto"`, import via `from proto.codehealth.v1 import report_pb2`.
  - Support decoding BOTH UTF-8 JSON (strict unknown-key rejection + domain validation -> `report_pb2.CodeHealthMetrics`) and binary Protobuf (`ParseFromString`), and serialize BigQuery rows with `snake_case` integer counts and ISO dates.
- **TypeScript (`ts/libs/codehealth-api-client/BUILD.bazel`):**
  - Use `ts_proto_bundle` from `//bazel/proto:defs.bzl`:
    ```starlark
    load("//bazel/proto:defs.bzl", "ts_proto_bundle")

    ts_proto_bundle(
        name = "report_proto_js",
        out = "dist/proto",
        proto = "//proto/codehealth/v1:report_js_proto",
        root_paths = ["proto/codehealth/v1"],
    )
    ```
  - Include `:report_proto_js` in `npm_package(name = "pkg", srcs = ["package.json", ":lib", ":report_proto_js"])`.

### 3.3 Rust, Python & TypeScript Dependencies

- **Rust (`rust/Cargo.toml`):** Add 6 new members (`libs/codehealth_schema`, `libs/codehealth_sinks`, `libs/codehealth_sources`, `libs/codehealth_analyzer`, `tools/codehealth`, `services/codehealth_dashboard`). Key crates: `serde`, `serde_json`, `serde_yaml`/`serde_yml`, `chrono`, `regex`, `thiserror`, `anyhow`, `base64`, `sha2`, `hmac`, `hex`, `uuid`, `prost`, `clap`, `rayon`, `globset`, `walkdir`, `streaming-iterator`, `tree-sitter` + 9 grammar crates (`python`, `typescript`, `javascript`, `java`, `kotlin-ng`/`kotlin`, `go`, `rust`, `cpp`, `hcl`), `axum` (`0.8`), `tokio`, `tower`, `tower-http` (`cors,fs,trace,compression-gzip`), `reqwest` (`default-features = false, features = ["json", "rustls-tls"]` so NO OpenSSL library is needed in `@distroless_cc`), `jsonwebtoken`, `moka` (`future`), `async-trait`, `tracing`, `tracing-subscriber`. Regenerate via `cargo generate-lockfile --manifest-path rust/Cargo.toml`.
- **Python (`python/requirements.in`):** `fastapi`, `google-cloud-bigquery`, `httpx`, `loguru`, `pydantic`, `pytest`, `uvicorn[standard]`. Recompile via `uv pip compile --generate-hashes --python-version 3.14 --universal -o python/requirements_lock.txt python/requirements.in`.
- **TypeScript (`MODULE.bazel`, `.bazelignore`, `ts/`):** Register `//ts/libs/codehealth-api-client:package.json` and `//ts/apps/codehealth_dashboard:package.json` in `npm.npm_translate_lock`, add `.bazelignore` entries, pin Angular `22.3.3` / CLI & build `22.3.1` / TS `6.0.3` / ECharts `^6.1.0` / `@bufbuild/protobuf` `2.17.0`, and regenerate `ts/pnpm-lock.yaml`.

### 3.4 Exact Bazel Container Blueprints

- **`ts/apps/codehealth_dashboard/BUILD.bazel`:** `pkg_tar(name = "static_layer", srcs = [":dist"], package_dir = "/app/static", strip_prefix = "dist/codehealth-dashboard/browser", visibility = ["//visibility:public"])`.
- **`rust/services/codehealth_dashboard/BUILD.bazel`:** `oci_service_image` on `@distroless_cc`, `entrypoint = ["/app/codehealth_dashboard"]`, `env = {"HOST": "0.0.0.0", "PORT": "8080", "STATIC_DIR": "/app/static"}`, `exposed_ports = ["8080/tcp"]`, `tars = [":app_layer", "//ts/apps/codehealth_dashboard:static_layer"]`.
- **`python/services/codehealth_ingestor/BUILD.bazel`:** `oci_service_image` on `@debian_slim`, `entrypoint = ["/app/codehealth_ingestor"]`, `env = {"HOST": "0.0.0.0", "PORT": "8080"}`, `exposed_ports = ["8080/tcp"]`, `tars = [":app_layer"]`.

Push to any registry preset (`push_gar_us`, `push_gar_eu`, `push_ghcr`, `push_dockerhub`, or `--//bazel/oci:registry=... :push`):
```bash
bazel run --config=stamp --embed_label=v0.5.0 \
  --//bazel/oci:ghcr_owner=my-org \
  //rust/services/codehealth_dashboard:push_ghcr
```

---

## 4. Canonical Proto3 Contract (`proto/codehealth/v1/report.proto`) & Data Model

### 4.1 Exact Proto3 Message Definition (47 Fields)

All nullable fields use explicit Proto3 `optional` for unambiguous presence across Rust (`Option<T>`), Python (`HasField(...)`), and TypeScript (`T | undefined`):

```protobuf
syntax = "proto3";

package codehealth.v1;

message OrgContributor {
  // Bare organization user identifier slug matching ^[a-z0-9][a-z0-9._-]{0,127}$
  // (e.g. email local-part, OIDC handle, or truncated HMAC hash; never a raw email address).
  string user_id = 1;
  // Sorted, deduplicated ISO Monday DATE strings (YYYY-MM-DD).
  repeated string active_weeks = 2;
}

message CodeHealthMetrics {
  // Metadata (6)
  string schema_version = 1;                  // "1.0"
  string captured_at = 2;                     // UTC ISO-8601 timestamp
  string project_id = 3;                      // ^[a-z0-9][a-z0-9_-]{0,127}$ (project, team, or engagement slug)
  string repo_slot = 4;                       // ^[a-z0-9][a-z0-9_-]{0,127}$ (opaque IP-safe repo label)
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

### 4.2 Domain Validation Rules (Enforced in Both `rust/libs/codehealth_schema` and `python/libs/codehealth_schema`)
- `schema_version == "1.0"`, `scope_mode in {"scoped_paths_only", "full_repo_agg"}`
- `captured_at`: valid UTC ISO-8601 timestamp
- `project_id`, `repo_slot`: match `^[a-z0-9][a-z0-9_-]{0,127}$`
- `analyzer_version`: match `^[0-9]+\.[0-9]+\.[0-9]+([a-zA-Z0-9.+-]*)?$`
- `echs_score`, `ai_friendliness_score`: `1.0 ..= 10.0`
- All `*_pct` fields (when present): `0.0 ..= 100.0`; all counts/ratios/densities: `>= 0`
- `contributors`: every `user_id` matches `^[a-z0-9][a-z0-9._-]{0,127}$` and MUST NOT contain `@` (no raw emails); every `active_weeks` date parses as `YYYY-MM-DD` with `weekday == Monday`, sorted & deduplicated
- `short_summary` (`<= 280`), `findings_summary` (`<= 8192`), `handoff_override_rationale` (`<= 1024`): strip whitespace -> `None` if empty
- Cross-field override rule: `handoff_override == true` REQUIRES non-empty `handoff_override_rationale`; `handoff_override == false` FORBIDS `handoff_override_rationale`

### 4.3 Reference BigQuery Model (`infra/terraform/sql/`)

Dataset names are parameterized via Terraform `dataset_prefix` (default `codehealth`, e.g. `codehealth_raw` + `codehealth`):
- `<prefix>_raw.projects`: `project_id`, `org_unit`, `region`, `lead_user_id`, `delivery_stage`, `updated_at`.
- `<prefix>_raw.repo_snapshots`: `message_id STRING NOT NULL`, `snapshot_date DATE NOT NULL`, plus all proto columns above (except `schema_version`); `PARTITION BY snapshot_date`, `CLUSTER BY project_id, repo_slot`, `OPTIONS (partition_expiration_days = 730)`.
- `<prefix>.v_project_daily`: Joins with `projects`, deduplicates same-day snapshots via `QUALIFY ROW_NUMBER() OVER (PARTITION BY project_id, repo_slot, snapshot_date ORDER BY captured_at DESC) = 1`, projects OUT `contributors`.
- `<prefix>.v_project_latest`: Latest row per `(project_id, repo_slot)` from `v_project_daily`.
- `<prefix>.v_weekly_portfolio_trends`: Latest snapshot per `(project_id, repo_slot, DATE_TRUNC(snapshot_date, WEEK(MONDAY)))`, omitting `contributors`.
- `<prefix>.v_my_repos`: Unnests `contributors` + `active_weeks` strictly filtered by `WHERE c.user_id = LOWER(SPLIT(SESSION_USER(), '@')[OFFSET(0)])` (works for any GCP/Workspace domain).

---

## 5. Prescriptive Component Specifications

### 5.1 Flexible Organization Identity (`identity:` in `.codehealth/config.yaml`)

Avoid tying contributor attribution to any single company or directory service:

```yaml
identity:
  # Email domains belonging to the adopting organization. Authors outside these domains
  # (external contributors, customer engineers, bots) are always dropped locally.
  # Can also be set via CODEHEALTH_ORG_DOMAINS="acme.io,subsidiary.com" (comma-separated).
  org_domains: ["acme.io"]

  # How matched org emails are converted into `OrgContributor.user_id`:
  #   - "local_part" (default): lowercase email prefix (e.g. "jane.doe@acme.io" -> "jane.doe")
  #   - "hashed": 16-hex-char HMAC-SHA256(salt, normalized_email) using salt from `hash_salt_env`
  #   - "disabled": never collect or emit `contributors` (always emits `[]`)
  mode: "local_part"
  hash_salt_env: "CODEHEALTH_IDENTITY_SALT"   # required only when mode == "hashed"

  # Optional: map the publisher's non-org Git commit email(s) (e.g. a client-issued laptop email)
  # to their own organization user_id so their repos appear in "My Repos".
  my_commit_emails: ["jane@client.example"]
  my_user_id: "jane.doe"
```

Example Google FDE reference config: set `org_domains: ["google.com"]`, `mode: "local_part"` -> bare LDAPs (`msteiner`) with zero hardcoded Google logic in the binary!

---

### 5.2 Pluggable Telemetry Sinks (`rust/libs/codehealth_sinks`)

Decouple telemetry publishing from Cloud Pub/Sub via a single async trait:

```rust
#[async_trait]
pub trait TelemetrySink: Send + Sync {
    fn kind(&self) -> &'static str;
    async fn check_ready(&self) -> Result<SinkHealth, SinkError>;
    async fn publish(
        &self,
        payload: &CodeHealthMetrics,
        idempotency_key: &str,
    ) -> Result<PublishReceipt, SinkError>;
    async fn publish_batch(
        &self,
        items: &[(CodeHealthMetrics, String)],
    ) -> Result<Vec<PublishReceipt>, SinkError>;
}
```

#### Declarative Sink Config in `.codehealth/config.yaml`

Tagged enum `SinkConfig` (`#[serde(tag = "type", rename_all = "snake_case")]`). Secrets/tokens MUST reference env var names (`*_env`), never literal values:

```yaml
# v1 Sink 1: Cloud Pub/Sub (REST API via gcloud ADC)
sink:
  type: pubsub
  topic: "projects/my-gcp-project/topics/codehealth-reports-v1"
  encoding: "json"                   # json (default, human-inspectable) | proto_binary

# v1 Sink 2: Generic HTTP REST endpoint
sink:
  type: http
  url: "https://telemetry.internal.example/v1/codehealth/reports"
  method: "POST"
  bearer_token_env: "CODEHEALTH_API_TOKEN"
  extra_headers:
    X-Source: "codehealth-cli"
  timeout_seconds: 15
  max_retries: 3

# v1 Sink 3: Local JSONL file or stdout
sink:
  type: file                         # or type: stdout
  path: ".codehealth/published.jsonl"

# Extension Sink 4 (feature-gated `sink-postgres` / `sink-sqlite` / `sink-bigquery`): Direct DB write
sink:
  type: db
  driver: "postgres"                 # postgres | sqlite | bigquery
  dsn_env: "CODEHEALTH_DB_URL"
  table: "repo_snapshots"

# Extension Sink 5 (feature-gated `sink-kafka`): Kafka topic producer
sink:
  type: kafka
  brokers: ["kafka-1.internal:9092"]
  topic: "codehealth-reports-v1"
  encoding: "json"                   # json | proto_binary
  sasl_username_env: "KAFKA_USER"
  sasl_password_env: "KAFKA_PASS"
```

- **`pubsub.rs` (v1):** `reqwest` (`rustls-tls`) `POST https://pubsub.googleapis.com/v1/{topic}:publish`, base64-encoded JSON (`to_wire_json`) or Protobuf binary (`prost::Message::encode_to_vec`), `gcloud` ADC token (`CLOUDSDK_AUTH_ACCESS_TOKEN` or `gcloud auth application-default print-access-token`).
- **`http.rs` (v1):** `reqwest` (`rustls-tls`) `POST <url>` with `Content-Type: application/json`, `X-CodeHealth-Idempotency-Key`, optional `Authorization: Bearer $<bearer_token_env>`, exponential backoff on `429`/`5xx`.
- **`file.rs` (v1):** Appends validated JSONL lines to `path` or stdout.
- **`extensions.rs`:** Validates `db` and `kafka` config variants; returns `SinkError::UnsupportedSinkFeature { kind, feature_flag }` when compiled without `sink-postgres` / `sink-bigquery` / `sink-kafka` Cargo features.

---

### 5.3 Rust Polyglot Analyzer & CLI (`rust/libs/codehealth_analyzer` + `rust/tools/codehealth`)

#### Supported Languages (9 Embedded `.scm` Query Packs)
Embed via `include_str!("queries/<lang>.scm")` (`compile_data = glob(["queries/*.scm"])` in `BUILD.bazel`):
- **Imperative (full M1-M14):** `python.scm`, `typescript.scm` (also TSX), `javascript.scm`, `java.scm`, `kotlin.scm`, `go.scm`, `rust.scm`, `cpp.scm`.
- **Declarative:** `hcl.scm` (Terraform/HCL). **Exclude HCL from M1/M2 imperative function denominators and M13 runtime hygiene**; evaluate HCL on M3 duplicated `resource`/`module` blocks, M7 `module { source = "..." }` graph, M10 `terraform test` `assert` blocks, M11 IaC checks, M12 SATD comments, and M14 Git practices.

#### Five-Stage Deterministic Pipeline & Anti-False-Positive Rules
1. **Stage 1 (`discovery.rs`, `config.rs`):** `git ls-files`, `globset` scoping (`scoped_paths_only` vs `full_repo_agg`), worktree-safe `.git/info/exclude` via `git rev-parse --git-path info/exclude`.
2. **Stage 2 (`ast_engine.rs`, `clones.rs`, `dsm.rs`, `cache.rs`):**
   - `tree-sitter` C-side `QueryCursor` + `rayon::par_iter()` memoized by Git blob SHA in `.codehealth/cache/`.
   - **M1/M2:** Innermost nested-function attribution only.
   - **M3:** AST-normalized statement-block clone hashing (>= 50 token-equivalent blocks).
   - **M4:** Exports >= 2 chars; same-file non-def refs + DI annotations (`@Bean`, `@Inject`, `@Service`) treated as live.
   - **M7:** Bitset Warshall transitive reachability (`propagation_cost_pct`) + Tarjan SCCs (`cyclic_component_count`, size > 1).
   - **M13:** Filter narrow typed catches, single-statement resource/browser cleanup guards, commented catches, and Go non-error `_` slots. `type_suppression_per_kloc = None` if zero Python/TS files.
3. **Stage 3 (`git_mining.rs`):** `git log --numstat -M -C --since=90.days` for M4/M5/M6/M8/AI trailers/M14 (`--first-parent`, `> 800 prod LOC` excluding tests/lockfiles), plus full-history `git log --format="%ae|%ad"` applying `IdentityConfig` (`org_domains`, `mode: local_part | hashed | disabled`, `my_commit_emails` -> `my_user_id`) to produce `contributors` as ISO Mondays (dropping all non-matching external authors, bots, commit hashes, and per-person counts locally).
4. **Stage 4 (`verification.rs`, `sast.rs`, `scoring.rs`):**
   - **M9:** Lockfile + local `.venv` `*.dist-info` import resolution, optional OSV check (offline-safe), copyleft/restricted SPDX license count.
   - **M10:** Monorepo branch-weighted `coverage.xml`/`lcov.info` aggregation + AST assertions strictly on runnable test files (`test_*.py`, `*_test.*`, `*.spec.*`, `*.test.*`). `mutation_score_pct = None` in v1.
   - **M11:** Parallel file-cached SAST (`bandit`, `gosec`, `cargo-clippy`, `semgrep`; `None` uncached if no scanner on `PATH`, `--no-sast` skips) + hardcoded-secrets scanner.
   - **M12:** SATD, agent stubs (`NotImplementedError`, `todo!()`, `TODO()`, mock returns), agent eval coverage scoped to `*Agent(...)` `tools=[...]`.
   - **Rollups & 6-Check Handoff Gate:** `echs_score` (weighted geometric mean 1.0-10.0), `ai_friendliness_score`, `sqale_tdr_pct`, and 6 gate checks (`echs_score >= 7.0`, `agent_stub_count == 0`, `hallucinated_pkg_count == 0`, `restricted_license_count == 0`, `secrets_count == 0`, `agent_eval_coverage_pct >= 70.0` if present).
5. **Stage 5 (`report.rs`, `summary.rs`, `pipeline.rs`):** Write `.codehealth/local-audit.json`, untruncated `.codehealth/CODEHEALTH_LOCAL.md`, and `.codehealth/metrics.json`. `set-summary` stamps `.codehealth/ai-summary.json` with `HEAD`. `backfill --weekly --since 60d` attaches summaries & override **only to the latest (`HEAD`) snapshot**.

#### CLI Subcommands (`rust/tools/codehealth/src/main.rs`)
All 8 `clap` v4 subcommands (respecting `NO_COLOR`): `init-config` (accepts `--project-id`, `--repo-slot`, `--scope-mode`, `--org-domain`, `--identity-mode`, `--my-commit-email`, `--my-user-id`, `--sink-type`, etc.), `doctor` (runs `sink.check_ready()`), `analyze`, `set-summary`, `set-handoff-override`, `summarize`, `publish` (`--yes`, `--dry-run`, `--no-summary`, `--sink-type` overrides), `backfill`. Distribute per `docs/rust-cli-packaging.md`.

---

### 5.4 Pluggable Dashboard Data Sources (`rust/libs/codehealth_sources`) & Rust Axum BFF (`rust/services/codehealth_dashboard`)

#### Pluggable Read Trait (`rust/libs/codehealth_sources/src/lib.rs`)
```rust
#[async_trait]
pub trait DashboardDataSource: Send + Sync {
    fn kind(&self) -> &'static str;

    async fn get_portfolio(&self, refresh: bool) -> Result<PortfolioPayload, SourceError>;

    async fn get_daily_snapshots(
        &self,
        filter: &DailyFilter, // project_id, repo_slot, start_date, end_date
        refresh: bool,
    ) -> Result<Vec<RepoSnapshotView>, SourceError>;

    async fn get_my_repos(
        &self,
        caller_user_id: &str,
        start_date: Option<NaiveDate>,
        end_date: Option<NaiveDate>,
        refresh: bool,
    ) -> Result<MyReposPayload, SourceError>;
}
```

#### Shared Rollup & Privacy Invariants (`rollup.rs`)
- **Same-day deduplication:** Keep only the latest `captured_at` per `(project_id, repo_slot, snapshot_date)`.
- **Weekly tier trend deduplication:** Keep only the latest snapshot per `(project_id, repo_slot, iso_monday_week)`.
- **Contributor isolation:** `RepoSnapshotView` omits `contributors` at the Rust type level, making accidental leakage from `get_portfolio()` / `get_daily_snapshots()` a compile-time error across every source.

#### Supported Data Sources (`DataSourceConfig` tagged enum)
Configured via `DASHBOARD_SOURCE_TYPE` env vars OR `DASHBOARD_CONFIG_PATH` YAML (secrets always via `*_env`):

```yaml
# v1 Source 1 (default): BigQuery REST API
source:
  type: bigquery
  project_id: "my-gcp-project"
  views_dataset: "codehealth"
  raw_dataset: "codehealth_raw"

# v1 Source 2: Local JSONL file or directory (zero-cloud mode matching CLI `file` sink)
source:
  type: jsonl
  path: "/data/published.jsonl"
  projects_path: "/data/projects.json" # optional metadata join

# v1 Source 3: Upstream HTTP REST feed
source:
  type: http
  base_url: "https://telemetry.internal.example/v1/codehealth"
  bearer_token_env: "DASHBOARD_UPSTREAM_TOKEN"
  timeout_seconds: 15

# Extension Source 4 (feature-gated `source-postgres` / `source-sqlite`): SQL database
source:
  type: db
  driver: "postgres"                 # postgres | sqlite
  dsn_env: "CODEHEALTH_DB_URL"
  snapshots_table: "repo_snapshots"
  projects_table: "projects"

# Extension Source 5 (optional): Composite read-only fan-out across multiple sources
source:
  type: composite
  sources:
    - { type: bigquery, project_id: "my-gcp-project", views_dataset: "codehealth", raw_dataset: "codehealth_raw" }
    - { type: jsonl, path: "/data/airgapped-imports/" }
```

- **`bigquery.rs` (v1):** Calls BigQuery Jobs Query REST API (`useLegacySql: false`, parameterized `queryParameters`) via Cloud Run metadata server / local ADC token; queries Authorized Views for portfolio/daily and parameterized `WHERE c.user_id = @caller_user_id` on `<raw_dataset>.repo_snapshots` for `/api/my-repos`.
- **`jsonl.rs` (v1):** Streams and validates `CodeHealthMetrics` JSONL lines via `codehealth_schema`, applies `rollup.rs` deduplication and `caller_user_id` filtering in memory.
- **`http.rs` (v1):** Fetches snapshots from an upstream REST endpoint with optional `Authorization: Bearer $<bearer_token_env>`, applying `rollup.rs` privacy/dedup guarantees.
- **`cached.rs`:** Generic `CachedDataSource` wrapping any `Arc<dyn DashboardDataSource>` with `moka::future::Cache` (`CACHE_TTL_SECONDS=60`, `CACHE_MAX_ENTRIES=256`, disabled at `0`, bypassed via `?refresh=true`).
- **`extensions.rs`:** Parses & validates `db` (`postgres`/`sqlite`) and `composite` configs, returning `SourceError::UnsupportedSourceFeature { kind, feature_flag }` when the Cargo feature is not enabled.

#### Pluggable Dashboard Auth (`rust/services/codehealth_dashboard/src/auth.rs`)
Define an async `DashboardAuthenticator` trait returning `Option<AuthenticatedUser>` (`{ user_id: String, email: Option<String>, provider: &'static str }`), selected via `AUTH_PROVIDER`:

1. **`oidc` (v1, standard open-source / enterprise):** Verifies `Authorization: Bearer <jwt>` (RS256/ES256) against any OIDC provider's JWKS (`OIDC_JWKS_URL` or discovery from `OIDC_ISSUER_URL`), validating `iss`, `aud` (`OIDC_AUDIENCE`), `exp`, optional `AUTH_ALLOWED_DOMAINS` (comma-separated, e.g. `acme.io`), and extracting `user_id` from `OIDC_USER_ID_CLAIM` (default: lowercase email local-part, or `preferred_username` / `sub`; optionally HMAC-hashed with `CODEHEALTH_IDENTITY_SALT` when `IDENTITY_MODE=hashed`). Works with Okta, Auth0, Keycloak, Entra ID, GitHub, and Google Identity.
2. **`iap` (v1, GCP Cloud Run IAP):** Verifies `X-Goog-IAP-JWT-Assertion` ES256 signature against `https://www.gstatic.com/iap/verify/public_key-jwk` (cached, refreshed on unknown `kid`), `iss == "https://cloud.google.com/iap"`, `aud == IAP_AUDIENCE`, `exp`, and configurable `AUTH_ALLOWED_DOMAINS` (e.g. `google.com` or any Workspace domain). Never trusts raw email headers.
3. **`proxy_header` (v1, opt-in behind trusted reverse proxy):** Reads `AUTH_PROXY_HEADER` (e.g. `X-Forwarded-User` or `X-Auth-Request-Email`, normalized to `user_id`) ONLY when explicitly configured behind a trusted proxy (`oauth2-proxy`, Envoy, Tailscale).
4. **`none` (v1, local / air-gapped dev mode):** Uses optional `DEV_USER_ID` (if set) for `/api/my-repos`, or serves portfolio/repo-explorer read-only as unauthenticated.

#### Rust Axum BFF Routes & Env Vars (`main.rs`, `config.rs`)
- **Routes:** `GET /healthz`, `GET /api/me` (`{authenticated, user_id, email, auth_provider, source_kind}`), `GET /api/portfolio`, `GET /api/daily`, `GET /api/my-repos` (`401` unless authenticated), and `ServeDir(STATIC_DIR)` with SPA `index.html` fallback + `404` JSON for unknown `/api/*`.
- **Env Vars:** `HOST`, `PORT`, `AUTH_PROVIDER` (`oidc|iap|proxy_header|none`), `AUTH_ALLOWED_DOMAINS`, `IDENTITY_MODE` (`local_part|hashed`), `CODEHEALTH_IDENTITY_SALT`, `OIDC_ISSUER_URL`, `OIDC_JWKS_URL`, `OIDC_AUDIENCE`, `OIDC_USER_ID_CLAIM`, `IAP_AUDIENCE`, `AUTH_PROXY_HEADER`, `DEV_USER_ID`, `DASHBOARD_SOURCE_TYPE` (`bigquery|jsonl|http|db`), `DASHBOARD_CONFIG_PATH`, `BQ_PROJECT_ID`, `BQ_VIEWS_DATASET`, `BQ_RAW_DATASET`, `JSONL_SOURCE_PATH`, `HTTP_SOURCE_URL`, `HTTP_SOURCE_TOKEN_ENV`, `STATIC_DIR` (`/app/static`), `LOG_LEVEL`, `CACHE_TTL_SECONDS`, `CACHE_MAX_ENTRIES`.

---

### 5.5 Python FastAPI Ingestor (`python/services/codehealth_ingestor` + `python/libs/codehealth_schema`)

- **Endpoints:** `GET /healthz`, `POST /pubsub/push` (decodes base64 `message.data`, enforces `MAX_PAYLOAD_BYTES=65536`, decodes JSON or binary Protobuf into `report_pb2.CodeHealthMetrics` via `codehealth_schema` with strict unknown-key rejection and domain validation -> `400` on invalid payload, `503` on transient BigQuery error, `204` on success using `insertId = message.messageId`, one structured `loguru` JSON log per message).
- **Env Vars:** `BQ_PROJECT_ID`, `BQ_RAW_DATASET` (default `codehealth_raw`), `BQ_SNAPSHOTS_TABLE` (`repo_snapshots`), `MAX_PAYLOAD_BYTES` (`65536`), `LOG_LEVEL` (`INFO`).

---

### 5.6 TypeScript Client & Angular 22 / ECharts 6 SPA (`ts/`)

- **`ts/libs/codehealth-api-client` (`@polyglot/codehealth-api-client`):** Bundles `//proto/codehealth/v1:report_js_proto` via `ts_proto_bundle`, exports typed BFF wrappers, `evaluateHandoffGate()`, and `parseSafeMarkdownBlocks()` (zero `innerHTML`).
- **`ts/apps/codehealth_dashboard` (Angular 22.3 + ECharts 6):** WCAG 2.1 AA accessible (Red/Yellow/Green paired with `Critical`/`Warning`/`Healthy`, `▲`/`◆`/`●`, numeric `ECHS`, >= 4.5:1 contrast) across 4 routed views: **Portfolio & Handoff** (`/portfolio`, Weekly Health Tier Trend with Repos/% toggle + searchable paginated table), **Repo Explorer** (`/repo/:projectId/:repoSlot`, 6-check Handoff Gate + override rationale + safe Markdown AI summary + two single-axis ECharts trends + M1-M14 tagged signals + history), **My Repos** (`/my-repos`, Priority Matrix scatterplot + weekly activity + table), and **Metrics Guide** (`/metrics-guide`).

---

### 5.7 Reference Terraform (`infra/terraform/`) & Unified Agent Skill (`skills/codehealth/`)

- **`infra/terraform/`:** Parameterized GCP reference deployment (`var.project_id`, `var.dataset_prefix`, `var.team_group_email`, `var.allowed_auth_domains`). Provisions Artifact Registry, Pub/Sub topic `codehealth-reports-v1` attaching `file("${path.module}/../../proto/codehealth/v1/report.proto")` + DLQ, Cloud Run Gen 2 `codehealth-ingestor` & `codehealth-dashboard`, BigQuery `<prefix>_raw` (730d TTL) + `<prefix>` Authorized Views, IAM (`var.team_group_email` read-only on Authorized Views ONLY), alerting, plus `BUILD.bazel` exporting `filegroup(:contract_files)` (`bigquery.tf`, `sql/repo_snapshots.sql`).
- **`skills/codehealth/`:** `SKILL.md` + `references/{setup-wizard,publish,metrics-guide}.md` for `/codehealth setup`, `/codehealth doctor`, offline `/codehealth audit` (default), `/codehealth override`, and gated `/codehealth publish` / `/codehealth backfill`.

---

## 6. Ordered Implementation & Verification Plan (For Implementing Agent)

Execute phases strictly in order. Do NOT advance until each phase's gate passes.

### Phase 0: Canonical `.proto`, Terraform Contracts & Lockfiles
1. Create `proto/codehealth/v1/{report.proto,BUILD.bazel}` matching Section 3.1 and Section 4.1 (`OrgContributor`, `user_id`, `project_id`, `scoped_paths_only`, `contributors`).
2. Create `infra/terraform/{versions.tf,variables.tf,main.tf,bigquery.tf,dashboard.tf,outputs.tf,terraform.tfvars.example,BUILD.bazel}` and `infra/terraform/sql/*.sql`.
3. Update `rust/Cargo.toml` (`cargo generate-lockfile --manifest-path rust/Cargo.toml`) and `python/requirements.in` (`uv pip compile --generate-hashes --python-version 3.14 --universal -o python/requirements_lock.txt python/requirements.in`).
4. **Gate:** `bazel build //proto/codehealth/v1:all && bazel query //infra/terraform:contract_files` succeeds.

### Phase 1: Dual-Language Domain Validators & Proto-to-Storage Contract Tests
1. Implement `rust/libs/codehealth_schema` depending on `//proto/codehealth/v1:report_rust_proto` (`validate()`, `from_strict_json()`, `to_wire_json()`, `to_bigquery_row()`, `cross_layer_contract_test`).
2. Implement `python/libs/codehealth_schema` depending on `//proto/codehealth/v1:report_py_proto` (strict JSON & binary proto decoding, domain validation, `to_bigquery_row()`, `cross_layer_contract_test`).
3. **Gate:** `bazel test //proto/codehealth/v1/... //rust/libs/codehealth_schema/... //python/libs/codehealth_schema/...` passes 100%.

### Phase 2: Pluggable Telemetry Sinks (`rust/libs/codehealth_sinks`)
1. Implement `TelemetrySink`, `SinkConfig`, `pubsub.rs` (JSON + proto binary), `http.rs`, `file.rs`, `extensions.rs`, and `build_sink()`.
2. **Gate:** `bazel test //rust/libs/codehealth_sinks/...` passes 100% (mock HTTP/PubSub server tests, `bearer_token_env`, idempotency key, JSONL file output, and unenabled `db`/`kafka` feature-gate error).

### Phase 3: Rust Polyglot Analyzer & `codehealth` CLI
1. Implement `rust/libs/codehealth_analyzer` (9 `.scm` query packs, `IdentityConfig` with `local_part` / `hashed` / `disabled` modes and multi-domain `org_domains`, Stages 1-5, golden parity & false-positive tests; construct secret-scanner test strings programmatically).
2. Implement `rust/tools/codehealth` (8 `clap` v4 subcommands wired to `codehealth_analyzer` + `codehealth_sinks`).
3. **Gate:**
   - `bazel test //rust/libs/codehealth_analyzer/... //rust/tools/codehealth/...` passes 100% (including tests verifying non-org authors are dropped, `mode: hashed` produces deterministic salted IDs, and `mode: disabled` emits `[]`).
   - Offline self-audit: `bazel run //rust/tools/codehealth -- analyze --repo "$PWD" --no-sast`.
   - File-sink dry publish: `bazel run //rust/tools/codehealth -- publish --repo "$PWD" --sink-type file --file-path /tmp/ch_smoke.jsonl --yes && rm -f /tmp/ch_smoke.jsonl`.

### Phase 4: Python FastAPI Ingestor (`python/services/codehealth_ingestor`)
1. Implement `python/services/codehealth_ingestor` (`oci_service_image` on `@debian_slim`).
2. **Gate:**
   - `bazel test //python/services/codehealth_ingestor/...` passes (400 on bad base64/unknown field/bounds/oversize/raw email in `user_id`, 503 on BQ error, 204 + `insertId = messageId` on JSON & binary Protobuf payloads).
   - Podman smoke test: load `//python/services/codehealth_ingestor:image.tar`, run on `:8080`, verify `GET /healthz` -> `200 {"status":"ok"}`.

### Phase 5: TypeScript Client (`ts_proto_bundle`) & Angular 22 / ECharts 6 SPA (`ts/`)
1. Implement `ts/libs/codehealth-api-client` using `ts_proto_bundle(proto = "//proto/codehealth/v1:report_js_proto", ...)`, `evaluateHandoffGate()`, `parseSafeMarkdownBlocks()`, and `node --test` unit tests.
2. Implement `ts/apps/codehealth_dashboard` (Angular 22.3 + ECharts 6, all 4 views, `:dist`, `:serve`, `:static_layer`).
3. Wire into `MODULE.bazel` + `.bazelignore` and regenerate `ts/pnpm-lock.yaml`.
4. **Gate:** `bazel test //ts/...` and `bazel build //ts/apps/codehealth_dashboard:static_layer` pass cleanly.

### Phase 6: Pluggable Dashboard Sources, Pluggable Auth, Rust Axum BFF & Distroless OCI Image
1. Implement `rust/libs/codehealth_sources` (`DashboardDataSource`, `DataSourceConfig`, `rollup.rs`, `bigquery.rs`, `jsonl.rs`, `http.rs`, `cached.rs`, `extensions.rs`, `build_source()`).
2. Implement `rust/services/codehealth_dashboard` (`auth.rs` with OIDC + IAP + proxy header + dev/none providers, `config.rs`, `main.rs`, tests, `oci_service_image` on `@distroless_cc` combining `:app_layer` + `//ts/apps/codehealth_dashboard:static_layer`).
3. **Gate:**
   - `bazel test //rust/libs/codehealth_sources/... //rust/services/codehealth_dashboard/...` passes (dedup & contributor-stripping parity across BigQuery mock + JSONL + HTTP sources, OIDC RS256/ES256 & IAP ES256 JWT verification with `AUTH_ALLOWED_DOMAINS`, `proxy_header` opt-in, `moka` cache + `?refresh=true`, `/api/my-repos` 401 unauthenticated, SPA static + `/api/*` 404).
   - Verify max GLIBC <= 2.41 (`objdump -T`) and zero `libssl` dependency.
   - End-to-end zero-cloud Podman smoke test: write a sample snapshot using CLI `file` sink to a temp `.jsonl`, mount it into `//rust/services/codehealth_dashboard:image.tar` with `-e AUTH_PROVIDER=none -e DEV_USER_ID=alice -e DASHBOARD_SOURCE_TYPE=jsonl -e JSONL_SOURCE_PATH=/data/smoke.jsonl`, and verify `GET /healthz`, `GET /api/me`, `GET /api/portfolio`, `GET /api/my-repos`, and `GET /` (Angular 22 SPA) all return HTTP 200 with real data.

### Phase 7: Skill, Docs & Full Monorepo Verification
1. Author `skills/codehealth/SKILL.md` and `skills/codehealth/references/{setup-wizard,publish,metrics-guide}.md`.
2. Update `AGENTS.md` and `README.md`.
3. **Final Gate:**
   - `bazel test //...` passes across all Proto, Rust, Python, and TypeScript targets.
   - Stamped multi-registry URLs verify cleanly for both `//rust/services/codehealth_dashboard:image_repo_gar_us`, `:image_repo_ghcr` and `//python/services/codehealth_ingestor:image_repo_gar_us`, `:image_repo_ghcr`.
   - `terraform -chdir=infra/terraform validate` passes (when `terraform` is installed).

---

## 7. Operations, Privacy & Academic References

- **Privacy & Workforce Data Minimization:** Week-coarsened `active_weeks` (ISO Mondays), configurable `identity.mode` (`local_part` / `hashed` / `disabled`), strict external-author stripping, type-level omission of `contributors` from portfolio/daily views, and a 2-year retention TTL (`partition_expiration_days = 730`) align with GDPR data minimization, EMEA Works Council requirements, and internal workforce-data policies.
- **Latency & Availability:** Local Rust CLI `--no-sast` target `p50 <= 1.5s` cold / `<= 0.5s` warm on 150k SLOC repos; full SAST run `<= 10s` cold / `<= 3s` warm; `publish` `p95 <= 1.0s`; 99.5% monthly ingestion availability when deployed with Pub/Sub + 7-day retention.
- **Deferred to v1.1+ / Parked:** Sampled mutation testing (`mutation_score_pct`), opt-in VCS PR review hygiene (`--with-pr-metrics`), direct DB / Kafka sink & Postgres / SQLite / Composite data source feature implementations (behind `sink-*` / `source-*` Cargo features), `protovalidate` CEL annotations inside `report.proto`, and CI worker automation (optional per org).
- **Academic Grounding (M1-M14):** Campbell (2018); Muñoz Barón et al. (2020); McCabe (1976); Heitlager, Kuipers, & Visser (2007); GitClear (2025); Liu et al. (2026); Nagappan & Ball (2005); Tornhill & Borg (2022); Borg et al. (2024, 2026); MacCormack, Rusnak, & Baldwin (2006); Chidamber & Kemerer (1994); Spracklen et al. (2025); Athanasiou et al. (2014); Just et al. (2014); Petrović & Ivanković (2018); Foster et al. (2025); Pearce et al. (2022); Potdar & Shihab (2014); Letouzey (2012); Sadowski et al. (2018); Kamei et al. (2013); Zaidman et al. (2011); Avelino et al. (2016).
