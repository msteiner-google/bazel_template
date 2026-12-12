# Protobuf Code Generation in Bazel 9 (Bzlmod)

This monorepo ships with **Option 2 (full Bazel Protobuf codegen)** active out of the box across **Rust**, **Python**, and **TypeScript**, anchored in a top-level `proto/` directory.

Working reference example: `proto/greeter/v1/greeter.proto` (tested across Rust, Python, and TypeScript in `bazel test //proto/... //ts/libs/api-client:greeter_ts_proto_test`).

## 1. How It Is Wired

- **`MODULE.bazel`**:
  - `protobuf` `33.4` and `rules_proto` `7.1.0`
  - `rules_rust_prost` `0.75.0` (auto-registers `//:default_prost_toolchain` using `prost 0.13.x`)
  - `register_toolchains("//bazel/proto:gen_es_toolchain_toolchain")` for JS/TS codegen via `@bufbuild/protoc-gen-es` `2.17.0` and `@bufbuild/protobuf` `2.17.0`
- **`.bazelrc`**:
  - `build --@protobuf//bazel/toolchains:prefer_prebuilt_protoc` enables `@protobuf`'s official version-matched prebuilt `protoc` binary (no separate `toolchains_protoc` module needed).
- **`bazel/proto/BUILD.bazel`**:
  - Defines `protoc_gen_es` binary and `js_proto_toolchain(name = "gen_es_toolchain", ...)` emitting ESM `_pb.js` + `_pb.d.ts` files.
- **`bazel/proto/defs.bzl`**:
  - Provides `ts_proto_bundle`, which extracts generated `_pb.js` / `_pb.d.ts` files from `JsInfo` (`js_info_files` + `copy_to_directory`) into a `//ts/...` package so Node ESM and `tsc` resolve `@bufbuild/protobuf` cleanly from `ts/node_modules`.

## 2. Adding a New `.proto` Contract

Create `proto/<domain>/v1/<name>.proto` and `proto/<domain>/v1/BUILD.bazel`:

```starlark
load("@aspect_rules_js//js:defs.bzl", "js_library")
load("@protobuf//bazel:proto_library.bzl", "proto_library")
load("@protobuf//bazel:py_proto_library.bzl", "py_proto_library")
load("@rules_rust_prost//:defs.bzl", "rust_prost_library")

package(default_visibility = ["//visibility:public"])

# Export raw .proto for Terraform (google_pubsub_schema) and contract tests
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

### Consuming Generated Targets Per Language

- **Rust**: Add `"//proto/<domain>/v1:report_rust_proto"` to `deps`. Note that `rust_prost_library` names the Rust crate after the `proto_library` target (`report_proto`), so import as:
  ```rust
  use report_proto::codehealth::v1::CodeHealthMetrics;
  ```
- **Python**: Add `"//proto/<domain>/v1:report_py_proto"` to `deps` and import via repo-relative path:
  ```python
  from proto.codehealth.v1 import report_pb2
  ```
- **TypeScript / Angular**: Inside your `ts/libs/<pkg>/BUILD.bazel`, call `ts_proto_bundle` from `//bazel/proto:defs.bzl`:
  ```starlark
  load("//bazel/proto:defs.bzl", "ts_proto_bundle")

  ts_proto_bundle(
      name = "report_proto_js",
      out = "dist/proto",
      proto = "//proto/codehealth/v1:report_js_proto",
      root_paths = ["proto/codehealth/v1"],
  )
  ```
  Then import with full TypeScript 6 typing and `@bufbuild/protobuf` runtime helpers:
  ```ts
  import { create, fromBinary, toBinary, toJson } from '@bufbuild/protobuf';
  import { CodeHealthMetricsSchema } from './proto/report_pb.js';
  ```

## 3. Three Important Caveats to Plan Around

### Caveat A: Domain Validation Still Lives in a Thin Validator Layer
Proto3 guarantees field names and wire types, NOT business or IP-safety invariants:
- Rejecting unknown JSON keys (`#[serde(deny_unknown_fields)]` / `extra="forbid"`)
- Numeric bounds (`[0.0, 100.0]`, `[1.0, 10.0]`, `>= 0`)
- String length limits (`short_summary <= 280`, `findings_summary <= 8192`) and regexes (`^[a-z0-9_-]+$`)
- Cross-field constraints (`handoff_override == true => handoff_override_rationale != None`)
- Calendar rules (`active_weeks` entries must be ISO Mondays)

Keep a thin validator library in Rust (`rust/libs/<domain>_schema`) and Python (`python/libs/<domain>_schema`) that wraps the generated Protobuf types (or adopt `protovalidate` CEL options later).

### Caveat B: Canonical ProtoJSON vs. BigQuery / REST JSON
Canonical ProtoJSON differs from standard JSON in four ways:
1. **`int64` / `uint64` serialize as JSON strings** (`"18420"` instead of `18420`) to avoid JS IEEE-754 53-bit precision loss (`@bufbuild/protobuf` uses `bigint` in TS and emits strings in `toJson`).
2. **Field names default to `camelCase`** (`echsScore`) instead of `snake_case` (`echs_score`). In Python, pass `preserving_proto_field_name=True` to `MessageToDict`; in Rust, write a dedicated `to_wire_json()` / `to_bigquery_row()` helper emitting `snake_case` JSON numbers.
3. **Default scalar omission**: Non-`optional` Proto3 scalars equal to `0` or `false` are omitted by default in ProtoJSON unless `always_print_fields_with_no_presence=True`. Declare nullable fields (`branch_coverage_pct`, `sast_high_per_kloc`, `short_summary`, etc.) with explicit `optional` in `.proto`.
4. **Dates**: Represent `DATE` fields (`active_weeks`) as ISO-8601 `"YYYY-MM-DD"` strings so BigQuery streaming inserts and Pub/Sub JSON payloads need no date-struct translation.

### Caveat C: `rules_rust_prost` C++ `protoc` Note
`proto_library`, `py_proto_library`, and `js_proto_toolchain` use `@protobuf`'s prebuilt `protoc` immediately via `--@protobuf//bazel/toolchains:prefer_prebuilt_protoc`. `rules_rust_prost`'s default toolchain builds `@protobuf//:protoc` once on the first cold Rust proto build and caches it in Bazel's action cache thereafter.
