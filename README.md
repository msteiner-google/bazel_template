# Bazel Polyglot Monorepo Template

Bazel 9 (Bzlmod) polyglot monorepo supporting **Rust**, **Python**, **TypeScript / Angular**, and **OCI container images** with multi-registry push targets.

## Workspace Layout

```text
.
├── MODULE.bazel                      # Bzlmod toolchains: Rust, Python, Node/TS, OCI
├── .bazelrc                          # Common flags, stamping, registry defaults
├── bazel/
│   ├── oci/                          # Reusable OCI image + multi-registry push macros
│   └── proto/                        # JS/TS Protobuf toolchain + ts_proto_bundle macro
├── docs/                             # Design and packaging guides
├── infra/terraform/codehealth/       # Parameterized GCP Terraform IaC + BigQuery SQL & Authorized Views
├── projects/                         # Prescriptive project design docs
├── skills/codehealth/                # Agent skill & reference playbooks (/codehealth setup/audit/verify/publish)
├── proto/
│   ├── greeter/v1/                   # Starter Proto3 contract -> Rust, Python, and TS codegen
│   └── codehealth/v1/                # Canonical CodeHealthMetrics & VerificationReceipt Proto3 contracts
├── rust/
│   ├── Cargo.toml / Cargo.lock       # Rust workspace manifest & lockfile
│   ├── libs/
│   │   ├── greeter/                  # Starter Rust crate
│   │   ├── platform/                 # Reusable domain-agnostic platform crates (sinks, ingest, query, auth, verify+Z3)
│   │   └── codehealth/               # CodeHealth domain crates (schema, sources, analyzer with 9 tree-sitter packs)
│   ├── tools/codehealth/             # Standalone `codehealth` CLI (static Z3 embedded, 9 subcommands)
│   └── services/
│       ├── axum_server/              # Starter Rust Axum HTTP server + OCI image
│       └── codehealth/               # Thin Distroless Rust services (ingestor, dashboard BFF + Angular SPA)
├── python/
│   ├── requirements.in / _lock.txt   # Pip/uv requirements & pinned hashed lockfile
│   ├── libs/greeter/                 # Custom Python module (called by FastAPI server)
│   └── services/fastapi_server/      # Python FastAPI HTTP server + OCI image
└── ts/
    ├── package.json / pnpm-lock.yaml # JS/TS workspace manifests & lockfile
    ├── libs/
    │   ├── api-client/               # Starter TypeScript library (@polyglot/api-client)
    │   └── codehealth/api-client/    # CodeHealth TS client (@polyglot/codehealth-api-client) + ts_proto_bundle
    └── apps/
        ├── angular_client/           # Starter Angular 22 SPA + Nginx OCI image
        └── codehealth/dashboard/     # CodeHealth Angular 22 + ECharts 6 SPA (bundled into Rust dashboard image)
```

## Build and Test

```bash
bazel test //...        # All languages & proto contracts
bazel test //proto/...  # Protobuf codegen tests
bazel test //rust/...   # Rust only
bazel test //python/... # Python only
bazel test //ts/...     # TypeScript & Angular only
bazel build //...       # Build all binaries, bundles, and OCI images
```

## Run Locally

Start either (or both) backends and the Angular client in separate terminals:

```bash
# Rust Axum server (http://localhost:3001)
bazel run //rust/services/axum_server

# Python FastAPI server (http://localhost:8001)
bazel run //python/services/fastapi_server

# Angular client dev server (http://localhost:4200)
bazel run //ts/apps/angular_client:serve
```

Open `http://localhost:4200` and switch between **Axum (Rust)**, **FastAPI (Python)**, or any custom backend URL (or pass `?backend=http://localhost:8001`).

Both servers implement the same API:
- `GET /api/health`
- `GET /api/greet?name=Bazel`
- `POST /api/greet` (`{"name": "Bazel"}`)

## Container Images and Multi-Registry Push

Every app uses `oci_service_image` from `bazel/oci/container.bzl`, which creates:
- `:image` (OCI image layout)
- `:image.tar` (Docker-format tarball for `docker load -i` / `podman load -i`)
- `:load` (loads `bazel-template/<name>:latest` into local Docker/Podman)
- `:push_gar_us`, `:push_gar_eu`, `:push_ghcr`, `:push_dockerhub`, `:push_local`
- `:push` (custom registry via `--//bazel/oci:registry=...` or `-- --repository ...`)
- `:push_all` (pushes to multiple registries via `rules_multirun`)

### Load and Run Locally

```bash
bazel run //rust/services/axum_server:load
bazel run //python/services/fastapi_server:load
bazel run //ts/apps/angular_client:load

# Or build tarballs for podman/docker load -i:
bazel build //rust/services/axum_server:image.tar //python/services/fastapi_server:image.tar //ts/apps/angular_client:image.tar
```

### Push to Artifact Registries

Configure coordinates via flags (or in `user.bazelrc`) and tag with `--config=stamp --embed_label=<tag>` or `-- --tag <tag>`:

```bash
# Google Cloud Artifact Registry (US)
bazel run --config=stamp --embed_label=v1.0.0 \
  --//bazel/oci:gar_project=my-gcp-project \
  --//bazel/oci:gar_repo=my-repo \
  //rust/services/axum_server:push_gar_us

# GitHub Container Registry
bazel run --//bazel/oci:ghcr_owner=my-org \
  //python/services/fastapi_server:push_ghcr -- --tag v1.0.0

# Docker Hub
bazel run --//bazel/oci:dockerhub_org=my-org \
  //ts/apps/angular_client:push_dockerhub -- --tag v1.0.0

# Any arbitrary registry (e.g. AWS ECR)
bazel run --//bazel/oci:registry=123456789012.dkr.ecr.us-east-1.amazonaws.com \
  //rust/services/axum_server:push -- --tag v1.0.0

# Push to multiple registries in one command
bazel run --config=stamp --embed_label=v1.0.0 \
  --//bazel/oci:gar_project=my-gcp-project \
  --//bazel/oci:gar_repo=my-repo \
  --//bazel/oci:ghcr_owner=my-org \
  //rust/services/axum_server:push_all
```

## Updating Lockfiles

- **Rust**: Edit `rust/Cargo.toml`, run `cargo generate-lockfile --manifest-path rust/Cargo.toml`
- **Python**: Edit `python/requirements.in`, run `uv pip compile --generate-hashes --python-version 3.14 --universal -o python/requirements_lock.txt python/requirements.in`
- **TypeScript / Angular**: Edit `ts/package.json` (or a workspace package's `package.json`), run `bazel run -- @pnpm --dir ts install --lockfile-only`
