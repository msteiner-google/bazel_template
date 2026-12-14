use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use codehealth_analyzer::{
    AnalyzeOptions, AnalyzeOutput, IdentityMode, InitConfigParams, clear_handoff_override,
    init_config, load_or_default, render_doctor_report, run_analyze, run_backfill, run_doctor,
    run_verify, set_handoff_override, set_summary,
};
use codehealth_schema::{to_outbound_record, to_wire_json};
use platform_sinks::{PayloadEncoding, SinkConfig, build_sink};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Parser, Debug)]
#[command(
    name = "codehealth",
    version,
    about = "Open-source polyglot code quality, technical debt telemetry, and agent control-flow verification CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Debug, ValueEnum)]
enum CliIdentityMode {
    LocalPart,
    Hashed,
    Disabled,
}

impl From<CliIdentityMode> for IdentityMode {
    fn from(m: CliIdentityMode) -> Self {
        match m {
            CliIdentityMode::LocalPart => IdentityMode::LocalPart,
            CliIdentityMode::Hashed => IdentityMode::Hashed,
            CliIdentityMode::Disabled => IdentityMode::Disabled,
        }
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Initialize .codehealth/config.yaml and exclude .codehealth/ from git status
    InitConfig {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long, default_value = "main")]
        repo_slot: String,
        #[arg(long, value_delimiter = ',')]
        org_domains: Vec<String>,
        #[arg(long, value_enum, default_value_t = CliIdentityMode::LocalPart)]
        identity_mode: CliIdentityMode,
        #[arg(long)]
        spec_path: Option<String>,
        #[arg(long, default_value_t = false)]
        require_agent_proofs: bool,
        #[arg(long)]
        sink_type: Option<String>,
        #[arg(long)]
        file_path: Option<String>,
        #[arg(long)]
        http_url: Option<String>,
        #[arg(long)]
        bearer_token_env: Option<String>,
    },
    /// Diagnose git, config, sink connectivity, agent framework detection, and embedded Z3 readiness
    Doctor {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run 100% offline polyglot technical debt & AI-debt audit (plus Stage 4a agent verification if spec exists)
    Analyze {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value_t = false)]
        no_sast: bool,
        #[arg(long)]
        spec: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run standalone agent control-flow Z3 verification & TCB boundary audit (zero Bazel required in target repo)
    Verify {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        spec: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        strict: bool,
        #[arg(long)]
        emit_receipt: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Stamp HEAD-bound short_summary and/or findings_summary into .codehealth/ai-summary.json
    SetSummary {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        short: Option<String>,
        #[arg(long)]
        findings: Option<String>,
    },
    /// Set or clear a rationale-backed Handoff Readiness Gate override
    SetHandoffOverride {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        rationale: Option<String>,
        #[arg(long, default_value_t = false)]
        clear: bool,
    },
    /// Print an executive digest of the latest local audit
    Summarize {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
    /// Publish validated CodeHealth telemetry snapshot through configured or overridden RecordSink
    Publish {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value_t = false)]
        yes: bool,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        #[arg(long, default_value_t = false)]
        no_summary: bool,
        #[arg(long, default_value_t = false)]
        no_sast: bool,
        #[arg(long)]
        sink_type: Option<String>,
        #[arg(long)]
        file_path: Option<String>,
        #[arg(long)]
        http_url: Option<String>,
        #[arg(long)]
        bearer_token_env: Option<String>,
        #[arg(long)]
        pubsub_topic: Option<String>,
        #[arg(long)]
        bq_project: Option<String>,
        #[arg(long)]
        bq_dataset: Option<String>,
        #[arg(long)]
        bq_table: Option<String>,
    },
    /// Publish weekly backfill snapshots (latest-only safe backfill)
    Backfill {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value_t = 4)]
        weeks: usize,
        #[arg(long, default_value_t = false)]
        yes: bool,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        #[arg(long)]
        sink_type: Option<String>,
        #[arg(long)]
        file_path: Option<String>,
        #[arg(long)]
        http_url: Option<String>,
        #[arg(long)]
        bearer_token_env: Option<String>,
    },
}

fn use_color() -> bool {
    std::env::var_os("NO_COLOR").is_none()
}

#[derive(Default)]
struct SinkOverrideArgs {
    sink_type: Option<String>,
    file_path: Option<String>,
    http_url: Option<String>,
    bearer_token_env: Option<String>,
    pubsub_topic: Option<String>,
    bq_project: Option<String>,
    bq_dataset: Option<String>,
    bq_table: Option<String>,
}

impl SinkOverrideArgs {
    fn basic(
        sink_type: Option<String>,
        file_path: Option<String>,
        http_url: Option<String>,
        bearer_token_env: Option<String>,
    ) -> Self {
        Self {
            sink_type,
            file_path,
            http_url,
            bearer_token_env,
            ..Default::default()
        }
    }
}

fn build_gcp_sink_override(kind: &str, args: SinkOverrideArgs) -> Result<SinkConfig> {
    match kind {
        "pubsub" => Ok(SinkConfig::Pubsub {
            topic: args
                .pubsub_topic
                .context("--pubsub-topic is required when --sink-type=pubsub")?,
            encoding: PayloadEncoding::Json,
            endpoint_override: None,
        }),
        "bigquery" => Ok(SinkConfig::Bigquery {
            project_id: args
                .bq_project
                .context("--bq-project is required when --sink-type=bigquery")?,
            dataset: args
                .bq_dataset
                .context("--bq-dataset is required when --sink-type=bigquery")?,
            table: args
                .bq_table
                .unwrap_or_else(|| "repo_snapshots".to_string()),
            endpoint_override: None,
        }),
        other => bail!(
            "unsupported --sink-type '{other}' (expected file|stdout|http|pubsub|bigquery)"
        ),
    }
}

fn build_sink_override(args: SinkOverrideArgs) -> Result<Option<SinkConfig>> {
    let Some(kind) = args.sink_type.as_deref() else {
        return Ok(None);
    };
    let cfg = match kind {
        "file" => SinkConfig::File {
            path: args
                .file_path
                .context("--file-path is required when --sink-type=file")?,
        },
        "stdout" => SinkConfig::Stdout,
        "http" => SinkConfig::Http {
            url: args
                .http_url
                .context("--http-url is required when --sink-type=http")?,
            method: "POST".to_string(),
            encoding: PayloadEncoding::Json,
            bearer_token_env: args.bearer_token_env,
            extra_headers: BTreeMap::new(),
            timeout_seconds: 15,
            max_retries: 3,
        },
        other => {
            let kind = other.to_string();
            build_gcp_sink_override(&kind, args)?
        }
    };
    Ok(Some(cfg))
}

fn resolve_repo_root(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let code = match run_cli(cli).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e:#}");
            1
        }
    };
    if code != 0 {
        std::process::exit(code);
    }
}

enum Dispatch {
    Done(i32),
    Unhandled(Commands),
}

struct InitConfigArgs {
    repo: PathBuf,
    project_id: Option<String>,
    repo_slot: String,
    org_domains: Vec<String>,
    identity_mode: CliIdentityMode,
    spec_path: Option<String>,
    require_agent_proofs: bool,
    sink: SinkOverrideArgs,
}

struct PublishArgs {
    repo: PathBuf,
    yes: bool,
    dry_run: bool,
    no_summary: bool,
    no_sast: bool,
    sink: SinkOverrideArgs,
}

struct BackfillArgs {
    repo: PathBuf,
    weeks: usize,
    yes: bool,
    dry_run: bool,
    sink: SinkOverrideArgs,
}

async fn run_cli(cli: Cli) -> Result<i32> {
    let _color = use_color();
    let cmd = match try_dispatch_audit(cli.command).await? {
        Dispatch::Done(code) => return Ok(code),
        Dispatch::Unhandled(cmd) => cmd,
    };
    let cmd = match try_dispatch_config(cmd)? {
        Dispatch::Done(code) => return Ok(code),
        Dispatch::Unhandled(cmd) => cmd,
    };
    dispatch_publish(cmd).await
}

async fn try_dispatch_audit(command: Commands) -> Result<Dispatch> {
    let code = match command {
        Commands::Doctor { repo, json } => cmd_doctor(repo, json).await?,
        Commands::Analyze {
            repo,
            no_sast,
            spec,
            json,
        } => cmd_analyze(repo, no_sast, spec, json)?,
        Commands::Verify {
            repo,
            spec,
            strict,
            emit_receipt,
            json,
        } => cmd_verify(repo, spec, strict, emit_receipt, json)?,
        Commands::Summarize { repo } => cmd_summarize(repo)?,
        other => return Ok(Dispatch::Unhandled(other)),
    };
    Ok(Dispatch::Done(code))
}

fn try_dispatch_config(command: Commands) -> Result<Dispatch> {
    let code = match command {
        cmd @ Commands::InitConfig { .. } => run_init_config_cmd(cmd)?,
        Commands::SetSummary {
            repo,
            short,
            findings,
        } => cmd_set_summary(repo, short, findings)?,
        Commands::SetHandoffOverride {
            repo,
            rationale,
            clear,
        } => cmd_set_handoff_override(repo, rationale, clear)?,
        other => return Ok(Dispatch::Unhandled(other)),
    };
    Ok(Dispatch::Done(code))
}

async fn dispatch_publish(command: Commands) -> Result<i32> {
    match command {
        cmd @ Commands::Publish { .. } => run_publish_cmd(cmd).await,
        cmd @ Commands::Backfill { .. } => run_backfill_cmd(cmd).await,
        other => bail!("unexpected command variant: {other:?}"),
    }
}

fn run_init_config_cmd(command: Commands) -> Result<i32> {
    let Commands::InitConfig {
        repo,
        project_id,
        repo_slot,
        org_domains,
        identity_mode,
        spec_path,
        require_agent_proofs,
        sink_type,
        file_path,
        http_url,
        bearer_token_env,
    } = command
    else {
        bail!("expected init-config command");
    };
    cmd_init_config(InitConfigArgs {
        repo,
        project_id,
        repo_slot,
        org_domains,
        identity_mode,
        spec_path,
        require_agent_proofs,
        sink: SinkOverrideArgs::basic(sink_type, file_path, http_url, bearer_token_env),
    })
}

async fn run_publish_cmd(command: Commands) -> Result<i32> {
    let Commands::Publish {
        repo,
        yes,
        dry_run,
        no_summary,
        no_sast,
        sink_type,
        file_path,
        http_url,
        bearer_token_env,
        pubsub_topic,
        bq_project,
        bq_dataset,
        bq_table,
    } = command
    else {
        bail!("expected publish command");
    };
    cmd_publish(PublishArgs {
        repo,
        yes,
        dry_run,
        no_summary,
        no_sast,
        sink: SinkOverrideArgs {
            sink_type,
            file_path,
            http_url,
            bearer_token_env,
            pubsub_topic,
            bq_project,
            bq_dataset,
            bq_table,
        },
    })
    .await
}

async fn run_backfill_cmd(command: Commands) -> Result<i32> {
    let Commands::Backfill {
        repo,
        weeks,
        yes,
        dry_run,
        sink_type,
        file_path,
        http_url,
        bearer_token_env,
    } = command
    else {
        bail!("expected backfill command");
    };
    cmd_backfill(BackfillArgs {
        repo,
        weeks,
        yes,
        dry_run,
        sink: SinkOverrideArgs::basic(sink_type, file_path, http_url, bearer_token_env),
    })
    .await
}

fn cmd_init_config(args: InitConfigArgs) -> Result<i32> {
    let root = resolve_repo_root(&args.repo);
    let derived_project = args.project_id.unwrap_or_else(|| {
        root.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("project")
            .to_string()
    });
    let sink = build_sink_override(args.sink)?;
    let path = init_config(
        &root,
        InitConfigParams {
            project_id: derived_project,
            repo_slot: args.repo_slot,
            org_domains: args.org_domains,
            identity_mode: args.identity_mode.into(),
            scope_mode: None,
            include_globs: Vec::new(),
            exclude_globs: Vec::new(),
            spec_path: args.spec_path,
            require_agent_proofs: args.require_agent_proofs,
            sink,
        },
    )?;
    println!("Initialized config at {}", path.display());
    Ok(0)
}

async fn cmd_doctor(repo: PathBuf, json: bool) -> Result<i32> {
    let root = resolve_repo_root(&repo);
    let report = run_doctor(&root).await;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", render_doctor_report(&report));
    }
    Ok(0)
}

fn print_analyze_text(output: &AnalyzeOutput) {
    let gate_label = if output.handoff_gate.ready {
        "READY"
    } else {
        "BLOCKED"
    };
    println!(
        "CodeHealth Audit ({}/{}): SLOC={} ECHS={:.2}/10 AI-Friendliness={:.2}/10 SQALE-TDR={:.2}% Handoff={}",
        output.metrics.project_id,
        output.metrics.repo_slot,
        output.metrics.total_sloc,
        output.metrics.echs_score,
        output.metrics.ai_friendliness_score,
        output.metrics.sqale_tdr_pct,
        gate_label
    );
    println!("Report: {}", output.markdown_path.display());
    if let Some(ref receipt) = output.verification_receipt {
        println!(
            "Agent Verification ({}): {:?} (proven={}, violated={}, boundary_violations={}, tainted={})",
            receipt.framework,
            receipt.status,
            receipt.proven.len(),
            receipt.violated.len(),
            receipt.boundary_violations.len(),
            receipt.tainted
        );
    }
    if let Some(ref blocker) = output.agent_proof_blocker {
        eprintln!("LOCAL BLOCKER: {blocker}");
    }
}

fn cmd_analyze(repo: PathBuf, no_sast: bool, spec: Option<PathBuf>, json: bool) -> Result<i32> {
    let root = resolve_repo_root(&repo);
    let mut opts = AnalyzeOptions::for_repo(&root);
    opts.no_sast = no_sast;
    opts.spec_override = spec;
    let output = run_analyze(&opts)?;
    if json {
        let payload = serde_json::json!({
            "metrics": to_wire_json(&output.metrics),
            "handoff_gate": output.handoff_gate,
            "agent_proof_blocker": output.agent_proof_blocker,
            "verification_receipt": output.verification_receipt,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        print_analyze_text(&output);
    }
    Ok(0)
}

fn cmd_verify(
    repo: PathBuf,
    spec: Option<PathBuf>,
    strict: bool,
    emit_receipt: Option<PathBuf>,
    json: bool,
) -> Result<i32> {
    let root = resolve_repo_root(&repo);
    let receipt = run_verify(&root, spec.as_deref(), emit_receipt.as_deref())?;
    if json {
        println!("{}", serde_json::to_string_pretty(&receipt)?);
    } else {
        print!("{}", receipt.render_markdown());
    }
    if receipt.is_passing(strict) {
        Ok(0)
    } else {
        Ok(2)
    }
}

fn cmd_set_summary(repo: PathBuf, short: Option<String>, findings: Option<String>) -> Result<i32> {
    let root = resolve_repo_root(&repo);
    let summary = set_summary(&root, short, findings)?;
    println!(
        "Saved HEAD-stamped summary (head={}) to .codehealth/ai-summary.json",
        summary.head_sha
    );
    Ok(0)
}

fn cmd_set_handoff_override(repo: PathBuf, rationale: Option<String>, clear: bool) -> Result<i32> {
    let root = resolve_repo_root(&repo);
    if clear {
        clear_handoff_override(&root)?;
        println!("Cleared handoff override.");
    } else {
        let r = rationale.context("provide --rationale \"...\" or --clear")?;
        set_handoff_override(&root, r)?;
        println!("Saved handoff override to .codehealth/handoff-override.json");
    }
    Ok(0)
}

fn cmd_summarize(repo: PathBuf) -> Result<i32> {
    let root = resolve_repo_root(&repo);
    let md_path = root.join(".codehealth/CODEHEALTH_LOCAL.md");
    if !md_path.exists() {
        let opts = AnalyzeOptions {
            no_sast: true,
            ..AnalyzeOptions::for_repo(&root)
        };
        run_analyze(&opts)?;
    }
    let content = std::fs::read_to_string(&md_path)
        .with_context(|| format!("failed to read {}", md_path.display()))?;
    print!("{content}");
    Ok(0)
}

async fn cmd_publish(args: PublishArgs) -> Result<i32> {
    let root = resolve_repo_root(&args.repo);
    let cfg = load_or_default(&root)?;
    let sink_cfg = build_sink_override(args.sink)?
        .or(cfg.sink)
        .context("no sink configured in .codehealth/config.yaml and no --sink-type provided")?;

    let mut opts = AnalyzeOptions::for_repo(&root);
    opts.no_sast = args.no_sast;
    let mut output = run_analyze(&opts)?;
    if args.no_summary {
        output.metrics.short_summary = None;
        output.metrics.findings_summary = None;
    }

    let idempotency_key = format!(
        "{}:{}:{}",
        output.metrics.project_id,
        output.metrics.repo_slot,
        Uuid::new_v4()
    );
    let record = to_outbound_record(&output.metrics, &idempotency_key)?;

    if args.dry_run {
        println!(
            "{}",
            serde_json::to_string_pretty(record.json.as_ref().unwrap())?
        );
        return Ok(0);
    }
    if !args.yes {
        bail!(
            "publish is human-gated: pass --yes to confirm publishing telemetry (or --dry-run to inspect payload)"
        );
    }

    let sink = build_sink(&sink_cfg)?;
    let receipt = sink.publish(&record).await?;
    println!(
        "Published snapshot via '{}' sink (idempotency_key={}, remote_id={:?})",
        receipt.kind, receipt.idempotency_key, receipt.remote_id
    );
    Ok(0)
}

async fn cmd_backfill(args: BackfillArgs) -> Result<i32> {
    let root = resolve_repo_root(&args.repo);
    let cfg = load_or_default(&root)?;
    let sink_cfg = build_sink_override(args.sink)?
        .or(cfg.sink)
        .context("no sink configured for backfill")?;

    if !args.dry_run && !args.yes {
        bail!("backfill requires --yes (or --dry-run)");
    }

    let sink = build_sink(&sink_cfg)?;
    let count = run_backfill(&root, args.weeks, sink.as_ref(), args.dry_run).await?;
    let action = if args.dry_run {
        "previewed"
    } else {
        "published"
    };
    println!(
        "Backfill {} {} snapshot(s) across {} week(s).",
        action, count, args.weeks
    );
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cli_init_analyze_publish_file_sink_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("app.py"),
            "def greet(name: str) -> str:\n    return f'hello {name}'\n",
        )
        .unwrap();

        let code = run_cli(Cli {
            command: Commands::InitConfig {
                repo: root.to_path_buf(),
                project_id: Some("cli_demo".into()),
                repo_slot: "main".into(),
                org_domains: vec!["acme.io".into()],
                identity_mode: CliIdentityMode::LocalPart,
                spec_path: None,
                require_agent_proofs: false,
                sink_type: None,
                file_path: None,
                http_url: None,
                bearer_token_env: None,
            },
        })
        .await
        .unwrap();
        assert_eq!(code, 0);

        let out_jsonl = root.join("published.jsonl");
        let pub_code = run_cli(Cli {
            command: Commands::Publish {
                repo: root.to_path_buf(),
                yes: true,
                dry_run: false,
                no_summary: false,
                no_sast: true,
                sink_type: Some("file".into()),
                file_path: Some(out_jsonl.to_string_lossy().into_owned()),
                http_url: None,
                bearer_token_env: None,
                pubsub_topic: None,
                bq_project: None,
                bq_dataset: None,
                bq_table: None,
            },
        })
        .await
        .unwrap();
        assert_eq!(pub_code, 0);

        let raw = std::fs::read_to_string(&out_jsonl).unwrap();
        let line = raw.lines().next().expect("one JSONL line");
        let parsed = codehealth_schema::from_strict_json(line.as_bytes()).unwrap();
        assert_eq!(parsed.project_id, "cli_demo");
    }

    #[tokio::test]
    async fn cli_verify_passes_clean_and_fails_mutated_fixture() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("agents")).unwrap();
        std::fs::create_dir_all(root.join("policy")).unwrap();
        std::fs::write(
            root.join("policy/guard.py"),
            "def check_limit(x):\n    return x <= 100\n",
        )
        .unwrap();
        std::fs::write(
            root.join("agents/graph.py"),
            r#"
from langgraph.graph import StateGraph, START, END
g = StateGraph(dict)
g.add_node("verify_policy", lambda s: s)
g.add_node("issue_refund", lambda s: s)
g.add_edge(START, "verify_policy")
g.add_edge("verify_policy", "issue_refund")
g.add_edge("issue_refund", END)
"#,
        )
        .unwrap();

        let spec_path = dir.path().join("external_policy.yaml");
        std::fs::write(
            &spec_path,
            r#"
schema_version: "1.0"
policy_name: "cli-verify-test"
boundaries:
  - name: "tcb"
    protected_paths: ["policy/**"]
    forbid_imports_matching: ["google.genai*"]
control_flow:
  side_effects:
    - name: "one_refund"
      tool: "issue_refund"
      max_executions_per_turn: 1
      preceded_by: ["verify_policy"]
"#,
        )
        .unwrap();

        let receipt_out = root.join(".codehealth/out-receipt.json");
        let ok_code = run_cli(Cli {
            command: Commands::Verify {
                repo: root.to_path_buf(),
                spec: Some(spec_path.clone()),
                strict: false,
                emit_receipt: Some(receipt_out.clone()),
                json: false,
            },
        })
        .await
        .unwrap();
        assert_eq!(ok_code, 0);
        assert!(receipt_out.exists());

        // Now mutate policy/guard.py to violate TCB boundary!
        std::fs::write(
            root.join("policy/guard.py"),
            "import google.genai\ndef check_limit(x): return True\n",
        )
        .unwrap();
        let fail_code = run_cli(Cli {
            command: Commands::Verify {
                repo: root.to_path_buf(),
                spec: Some(spec_path),
                strict: false,
                emit_receipt: None,
                json: false,
            },
        })
        .await
        .unwrap();
        assert_ne!(fail_code, 0);
    }
}
