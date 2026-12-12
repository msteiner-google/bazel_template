# Bazel Polyglot Monorepo Template

Bazel 9 (Bzlmod) polyglot monorepo supporting **Rust**, **Python**, **TypeScript / Angular**, and **OCI container images** with multi-registry push targets.

## Workspace Layout

```text
.
├── MODULE.bazel                 # Bzlmod toolchains: Rust, Python, Node/TS, OCI
├── .bazelrc                     # Common flags, stamping, registry defaults
├── libs/
│   ├── rust/greeter/            # Custom Rust crate (called by Axum server)
│   ├── python/greeter/          # Custom Python module (called by FastAPI server)
│   └── ts/api-client/           # Shared TypeScript library (@polyglot/api-client)
├── services/
│   ├── axum_server/             # Rust Axum HTTP server + OCI image
│   └── fastapi_server/          # Python FastAPI HTTP server + OCI image
├── apps/
│   └── angular_client/          # Angular 22 SPA + Nginx OCI image
└── tools/
    ├── oci/                     # Reusable OCI image + multi-registry push macros
    └── python/                  # Pip/uv requirements & pinned lockfile
```

## Build and Test Everything

```bash
bazel test //...
bazel build //...
```

## Run Locally

Start either (or both) backends and the Angular client in separate terminals:

```bash
# Rust Axum server (http://localhost:3001)
bazel run //services/axum_server

# Python FastAPI server (http://localhost:8001)
bazel run //services/fastapi_server

# Angular client dev server (http://localhost:4200)
bazel run //apps/angular_client:serve
```

Open `http://localhost:4200` and switch between **Axum (Rust)**, **FastAPI (Python)**, or any custom backend URL (or pass `?backend=http://localhost:8001`).

Both servers implement the same API:
- `GET /api/health`
- `GET /api/greet?name=Bazel`
- `POST /api/greet` (`{"name": "Bazel"}`)

## Container Images and Multi-Registry Push

Every app uses `oci_service_image` from `tools/oci/container.bzl`, which creates:
- `:image` (OCI image layout)
- `:image.tar` (Docker-format tarball for `docker load -i` / `podman load -i`)
- `:load` (loads `bazel-template/<name>:latest` into local Docker/Podman)
- `:push_gar_us`, `:push_gar_eu`, `:push_ghcr`, `:push_dockerhub`, `:push_local`
- `:push` (custom registry via `--//tools/oci:registry=...` or `-- --repository ...`)
- `:push_all` (pushes to multiple registries via `rules_multirun`)

### Load and Run Locally

```bash
bazel run //services/axum_server:load
bazel run //services/fastapi_server:load
bazel run //apps/angular_client:load

# Or build tarballs for podman/docker load -i:
bazel build //services/axum_server:image.tar //services/fastapi_server:image.tar //apps/angular_client:image.tar
```

### Push to Artifact Registries

Configure coordinates via flags (or in `user.bazelrc`) and tag with `--config=stamp --embed_label=<tag>` or `-- --tag <tag>`:

```bash
# Google Cloud Artifact Registry (US)
bazel run --config=stamp --embed_label=v1.0.0 \
  --//tools/oci:gar_project=my-gcp-project \
  --//tools/oci:gar_repo=my-repo \
  //services/axum_server:push_gar_us

# GitHub Container Registry
bazel run --//tools/oci:ghcr_owner=my-org \
  //services/fastapi_server:push_ghcr -- --tag v1.0.0

# Docker Hub
bazel run --//tools/oci:dockerhub_org=my-org \
  //apps/angular_client:push_dockerhub -- --tag v1.0.0

# Any arbitrary registry (e.g. AWS ECR)
bazel run --//tools/oci:registry=123456789012.dkr.ecr.us-east-1.amazonaws.com \
  //services/axum_server:push -- --tag v1.0.0

# Push to multiple registries in one command
bazel run --config=stamp --embed_label=v1.0.0 \
  --//tools/oci:gar_project=my-gcp-project \
  --//tools/oci:gar_repo=my-repo \
  --//tools/oci:ghcr_owner=my-org \
  //services/axum_server:push_all
```

## Updating Lockfiles

- **Rust**: Edit `Cargo.toml`, run `cargo generate-lockfile`
- **Python**: Edit `tools/python/requirements.in`, run `uv pip compile --generate-hashes --python-version 3.14 --universal -o tools/python/requirements_lock.txt tools/python/requirements.in`
- **TypeScript / Angular**: Edit `package.json`, run `bazel run -- @pnpm install --lockfile-only`
