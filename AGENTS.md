# AGENTS.md

Guide to this Bazel 9 (Bzlmod) polyglot monorepo: how each stack is wired, how to add dependencies or packages, and the sandbox gotchas to keep in mind.

## Workspace Layout

```text
MODULE.bazel                  # Bzlmod deps, toolchains (Rust, Python, Node/TS), OCI base pulls
.bazelrc                      # Shared flags, Python script bootstrap, stamping, registry overrides
.bazelignore                  # Host build dirs ignored by Bazel (node_modules, target, .venv)
bazel/
  oci/                        # oci_service_image macro, registry presets, string_flag coordinates
  proto/                      # js_proto_toolchain (@bufbuild/protoc-gen-es) + ts_proto_bundle macro
docs/                         # Architecture and packaging guides (CLI packaging, Protobuf codegen)
infra/terraform/codehealth/   # Optional GCP Terraform IaC + BigQuery raw tables & Authorized Views
projects/                     # Prescriptive project design docs targeting this template
skills/codehealth/            # Agent skill for /codehealth setup, doctor, audit, verify, publish
proto/                        # Canonical Proto3 contracts compiled to Rust, Python, and TypeScript
  greeter/v1/                 # Reference .proto + Rust/Python/TS codegen tests
  codehealth/v1/              # report.proto (CodeHealthMetrics) + receipt.proto (VerificationReceipt)
rust/
  Cargo.toml / Cargo.lock     # Rust workspace manifest & lockfile (read by crate_universe)
  libs/greeter/               # Custom Rust crate (rust_library + rust_test)
  libs/platform/              # Domain-agnostic platform crates (ZERO codehealth deps): sinks, ingest, query, auth, verify (static @z3)
  libs/codehealth/            # CodeHealth domain crates: schema, sources, analyzer (9 tree-sitter .scm packs)
  tools/codehealth/           # Standalone `codehealth` CLI (static Z3 embedded, 9 subcommands)
  services/axum_server/       # Rust Axum HTTP server + Distroless OCI image
  services/codehealth/        # Thin Distroless Rust services: ingestor + dashboard BFF (serving Angular SPA)
python/
  requirements.in             # Direct PyPI dependencies
  requirements_lock.txt       # Universal hashed lockfile (read by rules_python pip.parse)
  libs/greeter/               # Custom Python module (py_library + py_test)
  services/fastapi_server/    # Python FastAPI HTTP server + Debian Slim OCI image
ts/
  package.json                # Root JS devDependencies (TypeScript, @types/node)
  pnpm-workspace.yaml         # JS/TS workspace globs & lifecycle-hook allowlist
  pnpm-lock.yaml              # Pinned npm lockfile (translated by aspect_rules_js)
  libs/api-client/            # Shared TS package @polyglot/api-client (ts_project + npm_package + js_test)
  libs/codehealth/api-client/ # @polyglot/codehealth-api-client (ts_proto_bundle + safe Markdown AST + Handoff Gate)
  apps/angular_client/        # Angular 22 SPA consuming @polyglot/api-client + Nginx OCI image
  apps/codehealth/dashboard/  # CodeHealth Angular 22 + ECharts 6 SPA (:dist, :serve, :static_layer)
```

## Core Commands

```bash
bazel test //...                             # Run all Proto, Rust, Python, and TS tests + build all images
bazel test //proto/...                       # Protobuf codegen & Rust/Python proto tests
bazel test //rust/...                        # Rust tests & builds only
bazel test //python/...                      # Python tests & builds only
bazel test //ts/...                          # TypeScript & Angular tests & builds only
bazel build //...                            # Build every target including OCI layouts
bazel run //rust/services/axum_server        # Rust server on http://localhost:3001
bazel run //python/services/fastapi_server   # Python server on http://localhost:8001
bazel run //ts/apps/angular_client:serve     # Angular dev server on http://localhost:4200
```

## Protobuf Contracts (`proto/`)

### How it works
- `MODULE.bazel` registers `protobuf` (`33.4`), `rules_proto` (`7.1.0`), `rules_rust_prost` (`0.75.0`), and `//bazel/proto:gen_es_toolchain_toolchain` (`@bufbuild/protoc-gen-es` `2.17.0` + `@bufbuild/protobuf` `2.17.0`).
- `.bazelrc` enables `--@protobuf//bazel/toolchains:prefer_prebuilt_protoc` for version-matched prebuilt `protoc`.
- `proto/<domain>/v1/BUILD.bazel` defines `proto_library`, `rust_prost_library` (`@rules_rust_prost//:defs.bzl`), `py_proto_library` (`@protobuf//bazel:py_proto_library.bzl`), and `js_library(deps = [":<name>_proto"])`.
- **Rust crate name gotcha**: `rust_prost_library` names the Rust crate after the `proto_library` target (`use greeter_proto::greeter::v1::Greeting;`), not the `rust_prost_library` target name.
- **TypeScript consumption**: Because Node ESM resolves `@bufbuild/protobuf` from parent directories (`ts/node_modules`), consume `js_library` proto targets inside `//ts/...` via `ts_proto_bundle` from `//bazel/proto:defs.bzl` (see `ts/libs/api-client/BUILD.bazel` and `docs/protobuf-codegen-in-bazel.md`).

## Rust (`rules_rust` + `crate_universe`)

### How it works
- `MODULE.bazel` registers the hermetic Rust toolchain (`edition = "2024"`) and configures `crate.from_cargo(name = "crates", cargo_lockfile = "//rust:Cargo.lock", manifests = ["//rust:Cargo.toml"])`.
- Only `rust/Cargo.toml` belongs in `manifests`; `crate_universe` automatically reads workspace members from it.
- External crates are consumed in `BUILD.bazel` as `@crates//:<crate_name>`.

### Add an external Rust crate
1. Add the crate to `[workspace.dependencies]` in `rust/Cargo.toml` and reference `{ workspace = true }` in the consuming crate's `Cargo.toml`.
2. Regenerate the lockfile:
   ```bash
   cargo generate-lockfile --manifest-path rust/Cargo.toml
   ```
3. Add `"@crates//:<crate_name>"` to `deps` in the target's `BUILD.bazel`.
4. Verify with `bazel test //rust/...`.

### Add a new internal Rust crate, CLI, or service
1. Create `rust/libs/<name>/`, `rust/tools/<name>/`, or `rust/services/<name>/` with `Cargo.toml`, `src/lib.rs` (or `src/main.rs`), and `BUILD.bazel`.
2. Add the path (relative to `rust/`) to `members` in `rust/Cargo.toml` and run `cargo generate-lockfile --manifest-path rust/Cargo.toml`.
3. In `BUILD.bazel`, export `Cargo.toml` (`exports_files(["Cargo.toml"])`) and define `rust_library` / `rust_binary` / `rust_test` (set `size = "small"` on fast unit tests).
4. Reference internal crates directly by Bazel label (e.g., `"//rust/libs/greeter"`), not via `@crates`.

### Using Rust nightly for specific targets
- `rules_rust` registers both `stable` and `nightly` toolchains (pin exact versions in `MODULE.bazel` with `versions = ["1.99.1", "nightly/2026-10-15"]` if needed).
- **ABI rule**: `rustc` has no stable ABI across channels, so a nightly `rust_library` cannot link into a stable `rust_binary`. Nightly applies to a binary/test and its entire transitive Rust graph.
- **Ad-hoc CLI**: `bazel test --@rules_rust//rust/toolchain/channel=nightly //rust/path/to:target`.
- **Per-target in `bazel test //...`**: Mark nightly-only libraries with `target_compatible_with = ["@rules_rust//rust/toolchain/channel:nightly"]` so default stable builds skip them, and wrap the consuming `rust_binary` / `rust_test` in a Starlark transition setting `"@rules_rust//rust/toolchain/channel": "nightly"`.
- **Single-crate escape hatch**: `rustc_env = {"RUSTC_BOOTSTRAP": "1"}` unlocks unstable `#![feature(...)]` flags using the stable `rustc` binary (preserves ABI, unsupported by upstream Rust).

## Python (`rules_python` 2.x + `uv`)

### How it works
- `MODULE.bazel` registers hermetic Python 3.14 (`python.toolchain`) and parses `python/requirements_lock.txt` into the `@pip_deps` hub (`pip.parse(hub_name = "pip_deps", ...)`). Note: `@pypi` is reserved in `rules_python` 2.x.
- `rules_python_config.explicit_init_py(default = True)` disables legacy implicit `__init__.py` generation.
- `.bazelrc` sets `--@rules_python//python/config_settings:bootstrap_impl=script` so `py_binary` wrappers use `#!/bin/sh` and invoke the hermetic CPython inside `.runfiles` directly (no system `python3` required in containers).
- Third-party dependencies use `rules_python` 2.x subpackage syntax: `@pip_deps//fastapi` (double slash, no colon).

### Add a PyPI package
1. Add the requirement to `python/requirements.in`.
2. Recompile the universal hashed lockfile:
   ```bash
   uv pip compile --generate-hashes --python-version 3.14 --universal \
     -o python/requirements_lock.txt python/requirements.in
   ```
3. Add `"@pip_deps//<normalized_pkg_name>"` to `deps` in `BUILD.bazel`.
4. Verify with `bazel test //python/...`.

### Add a new internal Python module or service
1. Create `python/libs/<name>/`, `python/tools/<name>/`, or `python/services/<name>/` with an explicit `__init__.py` listed in `srcs`.
2. Import modules using their full repo-relative path (e.g., `from python.libs.greeter import build_greeting`).
3. Define `py_library`, `py_binary`, and `py_test` (`size = "small"`) in `BUILD.bazel`.

## TypeScript & Angular (`aspect_rules_js` + `aspect_rules_ts` + `pnpm`)

### How it works
- `MODULE.bazel` registers Node 24 (`rules_nodejs`, `24.22.1`), `@pnpm`, `@npm` (`npm.npm_translate_lock` from `//ts:pnpm-lock.yaml`), and `@npm_typescript` (`aspect_rules_ts`, pinned via `version_from = "//ts:package.json"`).
- Each JS/TS package `BUILD.bazel` calls `npm_link_all_packages(name = "node_modules")`, exposing `:node_modules/<pkg>` targets.
- `ts/libs/api-client` builds TypeScript with `ts_project(transpiler = "tsc")` and packages it via `npm_package(name = "pkg")`. `ts/apps/angular_client` depends on it as `"@polyglot/api-client": "workspace:*"` in `package.json` and `:node_modules/@polyglot/api-client` in `BUILD.bazel`.
- `ts/apps/angular_client` runs Angular CLI hermetically via `@npm//ts/apps/angular_client:@angular/cli/package_json.bzl` (`ng_bin.ng` / `ng_bin.ng_binary`) with `chdir = package_name()`.

### Add an npm package
1. Add the dependency to the relevant package's `package.json` (or `ts/package.json` for shared JS/TS dev tools).
2. Regenerate `ts/pnpm-lock.yaml` without creating host `node_modules`:
   ```bash
   bazel run -- @pnpm --dir ts install --lockfile-only
   ```
   (Or run `npx --yes pnpm@10.6.5 install --lockfile-only` inside `ts/`.)
3. If the new package requires npm lifecycle build scripts, explicitly allow it in `ts/pnpm-workspace.yaml` under `onlyBuiltDependencies` (required by `aspect_rules_js` 3.x).
4. Add `":node_modules/<pkg>"` to `deps` / `srcs` / `data` in the package's `BUILD.bazel`.

### Add a new TypeScript library
1. Create `ts/libs/<name>/` with `package.json`, `tsconfig.json`, `src/`, and `BUILD.bazel`.
2. Add `"//ts/libs/<name>:package.json"` to `npm.npm_translate_lock(data = [...])` in `MODULE.bazel`.
3. Add `ts/libs/<name>/node_modules` and `ts/libs/<name>/dist` to `.bazelignore`.
4. In `BUILD.bazel`, export `package.json`, call `npm_link_all_packages(name = "node_modules")`, use `ts_project(transpiler = "tsc", ...)`, and expose `npm_package(name = "pkg", srcs = ["package.json", ":lib"])`.
5. Regenerate `ts/pnpm-lock.yaml` and run `bazel test //ts/...`.

### TypeScript & Angular sandbox conventions
- Keep `"module": "ES2022"` and `"moduleResolution": "bundler"` in `ts/libs/*/tsconfig.json` (with `"rootDirs": ["src", "dist"]` when tests import sibling compiled files, and explicit `"types": ["node"]` required by TypeScript 6) so `tsc` emits ESM compatible with `"type": "module"` without needing `package.json` in `ts_project` inputs.
- Keep `"preserveSymlinks": true` and `"cli": { "analytics": false, "cache": { "enabled": false } }` in `ts/apps/angular_client/angular.json` so `@angular/build` resolves symlinked Bazel inputs and never writes `.angular/cache` in the read-only sandbox.

## Container Images & Multi-Registry Push (`rules_oci`)

### How it works
- Base images are pulled hermetically by immutable digest in `MODULE.bazel`:
  - `@distroless_cc`: `gcr.io/distroless/cc-debian13` (`nonroot`, GLIBC 2.41) for Rust binaries
  - `@debian_slim`: `docker.io/library/debian:bookworm-slim` for hermetic Python binaries
  - `@nginx_alpine`: `docker.io/library/nginx:1.27-alpine` for Angular static bundles
- `oci_service_image` (`bazel/oci/container.bzl`) wraps `oci_image`, `oci_load`, `oci_push`, `expand_template`, and `rules_multirun`. For any service, it creates:
  - `:image` (OCI layout) and `:image.tar` (Docker-format tarball)
  - `:load` (loads `bazel-template/<image_name>:latest` into local Docker/Podman)
  - `:push_gar_us`, `:push_gar_eu`, `:push_ghcr`, `:push_dockerhub`, `:push_local`
  - `:push` (uses `--//bazel/oci:registry=...` or runtime `-- --repository <url>`)
  - `:push_all` (pushes sequentially to `push_all_registries`, default `["gar_us", "ghcr"]`)
- Registry URLs are generated via `oci_repository_file` (`bazel/oci/registries.bzl`) from `bazel_skylib` `string_flag`s in `bazel/oci/BUILD.bazel`.
- Image tags default to `latest`, or use `--embed_label` when built with `--config=stamp` (e.g., `bazel run --config=stamp --embed_label=v1.2.3 //rust/services/axum_server:push_gar_us`), or additional runtime `-- --tag <tag>`.

### Containerize a new service
1. Pack the binary/assets with `pkg_tar` from `@rules_pkg//pkg:tar.bzl`:
   - Rust binary: `pkg_tar(name = "app_layer", srcs = [":my_bin"], package_dir = "/app")` on `base = "@distroless_cc"`.
   - Python binary: `pkg_tar(name = "app_layer", srcs = [":my_bin"], include_runfiles = True, package_dir = "/app")` on `base = "@debian_slim"`.
   - Static frontend: `pkg_tar` with `strip_prefix` into `/usr/share/nginx/html` + nginx config layer on `base = "@nginx_alpine"`.
2. Load `oci_service_image` from `//bazel/oci:container.bzl` and call `oci_service_image(name = "image", image_name = "my-service", base = ..., tars = [...], entrypoint = [...], exposed_ports = [...])`.
3. Test locally with `bazel build //<pkg>:image.tar && podman load -i bazel-bin/<pkg>/load/tarball.tar` (or `bazel run //<pkg>:load`) and run the container to verify it boots cleanly.

### Add a new container registry preset
1. If the registry needs new coordinates, add `string_flag` targets in `bazel/oci/BUILD.bazel` and wire them into `oci_repository_file` in `bazel/oci/registries.bzl`.
2. Add the preset entry to `REGISTRIES` in `bazel/oci/registries.bzl`.
3. Include the preset key in `active_registries` in `bazel/oci/container.bzl` (or pass `registries = [...]` on a specific `oci_service_image`).

### Changing Container Base Images

All base images are pinned by immutable manifest-index digest in `MODULE.bazel` (`oci.pull`) so builds stay reproducible across machines and CI.

#### 1. Resolve the multi-arch manifest index digest
Pick the image and tag you want, then fetch its **index/manifest-list** digest (not a single-arch manifest digest, so `linux/amd64` and `linux/arm64` both work):

```bash
# With crane (if installed)
crane digest gcr.io/distroless/cc-debian13:nonroot

# With curl for gcr.io / Google Artifact Registry (public)
curl -sI "https://gcr.io/v2/distroless/cc-debian13/manifests/nonroot" \
  -H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json" \
  | grep -i docker-content-digest

# With curl for Docker Hub (requires anonymous pull token)
TOKEN=$(curl -s "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/nginx:pull" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")
curl -sI "https://registry-1.docker.io/v2/library/nginx/manifests/1.27-alpine" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json" \
  | grep -i docker-content-digest
```

#### 2. Update or add the `oci.pull` entry in `MODULE.bazel`
- **To bump an existing base image** (e.g., newer `@nginx_alpine` or `@debian_slim`): replace its `digest` (and `image` path if moving repos) in `MODULE.bazel`.
- **To add a new base image** (e.g., `@ubuntu_noble` or a private GAR base image): add a new `oci.pull` call and expose both the alias and every per-platform repo in `use_repo`:
  ```starlark
  oci.pull(
      name = "ubuntu_noble",
      digest = "sha256:<resolved-digest>",
      image = "docker.io/library/ubuntu",
      platforms = [
          "linux/amd64",
          "linux/arm64",
      ],
  )
  use_repo(
      oci,
      # ...existing repos...
      "ubuntu_noble",
      "ubuntu_noble_linux_amd64",
      "ubuntu_noble_linux_arm64",
  )
  ```
  Note: `rules_oci` reads host Docker/Podman credential helpers (e.g., `gcloud auth configure-docker`) automatically when pulling from private registries.

#### 3. Point the service's `oci_service_image` at the new base
In the service's `BUILD.bazel`, update `base = "@<name>"` (and adjust `entrypoint`, `user`, `workdir`, or `tars` if the new base image has different paths or defaults).

#### 4. Check runtime compatibility and smoke-test
- **Rust**: Verify the base image's GLIBC is >= the max symbol in the binary (`objdump -T bazel-bin/rust/services/<svc>/<svc> | grep -o 'GLIBC_[0-9.]*' | sort -Vu | tail`).
- **Python**: Because `.bazelrc` enables `bootstrap_impl=script`, the base image must include `/bin/sh` and a compatible `libc` (no system `python3` needed).
- **Static frontends**: Match the web server's static root and config directory (for `@nginx_alpine`: `/usr/share/nginx/html` and `/etc/nginx/conf.d/default.conf`).
- **Smoke-test the rebuilt container**:
  ```bash
  bazel build //rust/services/<svc>:image.tar
  podman load -i bazel-bin/rust/services/<svc>/load/tarball.tar
  podman run --rm -p 8080:<port> localhost/bazel-template/<image_name>:latest
  ```

## Gotchas & Verification Checklist

- **GLIBC mismatch in Rust containers**: Host toolchains on Debian Testing/gLinux link against GLIBC 2.39+. Keep `@distroless_cc` on Debian 13+ (or configure a hermetic C++ toolchain) and always smoke-test running the built image.
- **No host `node_modules` in Bazel**: Never commit or let Bazel scan `node_modules`; keep every JS workspace package's `node_modules` listed in `.bazelignore`.
- **Keep backend API contracts aligned**: Both `rust/services/axum_server` and `python/services/fastapi_server` implement `GET /api/health`, `GET /api/greet?name=...`, `POST /api/greet`, and permissive CORS so `ts/apps/angular_client` can switch between them seamlessly.
- **Before finishing any change**: Run `bazel test //...` and, when touching packaging or base images, load `:image.tar` into Podman/Docker and verify the container starts and serves requests.
