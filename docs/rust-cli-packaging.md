# Packaging and Distributing Cross-Platform Rust CLIs

Reference guide for shipping Rust command-line tools from this monorepo so users on Linux, macOS, and Windows can run them as standalone binaries (like `ripgrep`) or as Cargo subcommands (like `cargo fmt`).

## 1. Standalone Binary vs. Cargo Subcommand

### Standalone CLI (e.g., `rg`)
Define a normal binary name in `Cargo.toml` and `BUILD.bazel`:

```toml
[[bin]]
name = "mytool"
path = "src/main.rs"
```

### Cargo Subcommand (e.g., `cargo mytool`)
Cargo automatically discovers any executable on `$PATH` named `cargo-<name>` and maps `cargo <name>` to it.

1. Name the binary `cargo-<name>` in both `Cargo.toml` (`[[bin]] name = "cargo-mytool"`) and `BUILD.bazel` (`rust_binary(name = "cargo-mytool", ...)`).
2. Handle Cargo's extra argument: running `cargo mytool --flag` executes `cargo-mytool mytool --flag`, passing `"mytool"` as `argv[1]`. When using `clap`, wrap the CLI so both `cargo mytool --flag` and `cargo-mytool --flag` work:

```rust
use clap::Parser;

#[derive(Parser)]
#[command(name = "cargo", bin_name = "cargo")]
enum CargoCli {
    Mytool(MytoolArgs),
}
```

## 2. Building Cross-Platform Binaries

### Option A: Cargo Workspace + `cargo-dist` or Native CI Matrix (Recommended for Linux + macOS + Windows)

Because this repo keeps a valid Cargo workspace (`Cargo.toml` + `Cargo.lock`) alongside Bazel, native CI runners can build release artifacts directly with Cargo without maintaining macOS SDKs or Windows MSVC sysroots in Bazel.

- **Target triples**:
  - `x86_64-unknown-linux-musl` (static Linux x86_64, no GLIBC dependency)
  - `aarch64-unknown-linux-musl` (static Linux ARM64)
  - `aarch64-apple-darwin` (macOS Apple Silicon)
  - `x86_64-apple-darwin` (macOS Intel, if needed)
  - `x86_64-pc-windows-msvc` (Windows x86_64)
- **Packaging**: Use [`cargo-dist`](https://opensource.axo.dev/cargo-dist/) (`dist init`) or a GitHub Actions matrix running `cargo build --release --target <triple>` and archiving each binary + `README.md` + `LICENSE` into `.tar.gz` (Unix) / `.zip` (Windows) with SHA256 checksums.
- **Trade-off**: Fastest path to full OS coverage (~30 minutes with `cargo-dist`), including shell/PowerShell/Homebrew installers and automatic `cargo-binstall` metadata. Release builds run through Cargo rather than Bazel.

### Option B: Bazel Cross-Compilation + `rules_pkg` (Recommended for Hermetic Linux Builds)

One Linux machine (or CI runner) can build static, zero-GLIBC-dependency binaries for Linux `x86_64` and `aarch64` hermetically inside Bazel.

1. **Register extra Rust targets** in `MODULE.bazel`:
   ```starlark
   rust.toolchain(
       edition = "2024",
       extra_target_triples = [
           "x86_64-unknown-linux-musl",
           "aarch64-unknown-linux-musl",
       ],
   )
   ```
2. **Register a hermetic C/C++ cross-linker** (`hermetic_cc_toolchain` / Zig CC or `toolchains_llvm`), because `rustc` still invokes a C linker for native executables.
3. **Package release archives** using `@rules_pkg` (`pkg_tar` for `.tar.gz`, `pkg_zip` for `.zip`) containing the `rust_binary`, `LICENSE`, `README.md`, and optional shell completions/manpages.
4. **Optional single-command fan-out**: Add a small Starlark platform transition rule so one `bazel build //tools/my_cli:release_archives` builds every target triple at once.
- **Trade-off**: 100% hermetic Bazel builds (~1 to 2 hours for Linux musl). Adding macOS and Windows targets to Bazel requires supplying macOS SDKs and Windows MSVC/LLVM sysroots (a full day or more plus ongoing maintenance).

### Option C: Hybrid
Use Bazel (Option B) for internal dev builds, tests, and static Linux server/CLI binaries, and use `cargo-dist` / native CI runners (Option A) when cutting public or cross-OS (macOS/Windows) CLI releases.

## 3. Installing via Cargo

### Source Install (`cargo install <crate>`)
Works on any platform with a Rust toolchain installed.

1. Add publishing metadata (`version`, `license`, `description`, `repository`) to the CLI crate's `Cargo.toml`.
2. Any internal workspace dependency (such as `libs/rust/greeter`) must specify both `path` and `version`:
   ```toml
   greeter = { path = "../../libs/rust/greeter", version = "0.1.0" }
   ```
3. Publish internal library crates first, then the CLI crate, to crates.io or a private Cargo registry (e.g., sparse HTTP registry, JFrog Artifactory, Cloudsmith, or GCP Artifact Registry / internal mirror).

### Fast Prebuilt Install (`cargo binstall <crate>`)
Avoids compiling from source on every developer machine while still letting users install through Cargo (with automatic fallback to `cargo install`).

1. Upload per-target release archives (e.g., `cargo-mytool-x86_64-unknown-linux-musl.tar.gz`) to GitHub Releases, GCS, or an internal artifact server.
2. Add `binstall` metadata to the CLI crate's `Cargo.toml`:
   ```toml
   [package.metadata.binstall]
   pkg-url = "{ repo }/releases/download/v{ version }/{ name }-{ target }.{ archive-format }"
   bin-dir = "{ bin }{ binary-ext }"
   pkg-fmt = "tgz"

   [package.metadata.binstall.overrides.x86_64-pc-windows-msvc]
   pkg-fmt = "zip"
   ```
3. Developers install prebuilt binaries with `cargo binstall <crate>`.

## 4. Reverse Case: Using Third-Party Rust CLIs Inside Bazel

If the goal is instead to make existing third-party Rust CLIs (like `ripgrep` or `rustfmt`) available hermetically inside Bazel actions or `bazel run`:

- **`rustfmt` / `clippy`**: Already provided by `rules_rust` (e.g., `@rules_rust//:rustfmt` and `@rules_rust//rust:clippy`).
- **Prebuilt external CLIs (e.g., `ripgrep`)**: Fetch per-platform release archives via `http_archive` (or a small Bzlmod module extension) and register them as Bazel toolchains matched by `@platforms//os:*` and `@platforms//cpu:*`.

## Decision Checklist

- **Need macOS + Windows + Linux releases quickly?** Pick Option A (`cargo-dist` + `cargo-binstall`).
- **Linux-only internal CLIs with strict Bazel hermeticity?** Pick Option B (Bazel + `hermetic_cc_toolchain` + musl + `rules_pkg`).
- **Both internal Linux Bazel builds and external macOS/Windows users?** Pick Option C (Hybrid).
