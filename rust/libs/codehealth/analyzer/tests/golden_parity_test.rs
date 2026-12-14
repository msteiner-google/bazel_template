use codehealth_analyzer::{
    AnalyzeOptions, Language, aggregate_ast_metrics, analyze_source, compile_query, run_analyze,
    scan_secrets_in_text,
};
use std::path::PathBuf;

fn golden_dir() -> PathBuf {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string());
    let direct = PathBuf::from(&manifest_dir).join("tests/golden");
    if direct.is_dir() {
        return direct;
    }
    // Bazel runfiles layout
    PathBuf::from("rust/libs/codehealth/analyzer/tests/golden")
}

#[test]
fn all_nine_scm_queries_compile_and_parse_golden_fixtures() {
    let dir = golden_dir();
    let cases = [
        ("sample.py", Language::Python, true),
        ("sample.ts", Language::TypeScript, true),
        ("sample.js", Language::JavaScript, true),
        ("sample.java", Language::Java, true),
        ("sample.kt", Language::Kotlin, true),
        ("sample.go", Language::Go, true),
        ("sample.rs", Language::Rust, true),
        ("sample.cpp", Language::Cpp, true),
        ("sample.tf", Language::Hcl, false),
    ];

    let mut analyses = Vec::new();
    for (file_name, lang, expect_fns) in cases {
        compile_query(lang, file_name)
            .unwrap_or_else(|e| panic!("query compilation failed for {lang:?}: {e:#}"));
        let src = std::fs::read_to_string(dir.join(file_name))
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", dir.join(file_name).display()));
        let analysis = analyze_source(file_name, lang, false, &src);
        assert!(analysis.sloc > 0, "{file_name} should have SLOC > 0");
        if expect_fns {
            assert!(
                !analysis.functions.is_empty(),
                "{file_name} ({lang:?}) should extract at least one function"
            );
            assert!(
                !analysis.imports.is_empty(),
                "{file_name} ({lang:?}) should extract at least one import"
            );
            assert!(
                analysis.functions.iter().any(|f| f.mccabe > 1 && f.ccog >= 1),
                "{file_name} ({lang:?}) should compute complexity > baseline: {:?}",
                analysis.functions
            );
        } else {
            // HCL is declarative: must have zero functions and zero silent failures
            assert!(analysis.functions.is_empty(), "HCL must not produce imperative functions");
            assert_eq!(analysis.silent_failures, 0);
        }
        analyses.push(analysis);
    }

    // Verify Python nested function attribution on sample.py
    let py = analyses.iter().find(|a| a.path == "sample.py").unwrap();
    let outer = py.functions.iter().find(|f| f.name == "compute_score").unwrap();
    let inner = py.functions.iter().find(|f| f.name == "helper").unwrap();
    assert_eq!(inner.mccabe, 3, "helper has 2 nested ifs -> mccabe 3");
    assert_eq!(inner.ccog, 3, "helper has 2 nested ifs -> ccog 1 + 2 = 3");
    assert_eq!(
        outer.mccabe, 5,
        "compute_score has for + if + and + except = 4 branches -> mccabe 5 (no double-counting helper!)"
    );
    assert_eq!(py.silent_failures, 1, "sample.py has 1 bare except ValueError: pass");

    // Verify HCL-only repo produces 0 imperative risk & None type suppression
    let hcl_only = analyses.iter().find(|a| a.path == "sample.tf").unwrap().clone();
    let hcl_agg = aggregate_ast_metrics(&[hcl_only]);
    assert_eq!(hcl_agg.ccog_high_risk_pct, 0.0);
    assert_eq!(hcl_agg.unit_size_high_risk_pct, 0.0);
    assert_eq!(hcl_agg.mccabe_high_risk_pct, 0.0);
    assert_eq!(hcl_agg.silent_failure_count, 0);
    assert_eq!(hcl_agg.type_suppression_per_kloc, None);
}

#[test]
fn secrets_detector_catches_synthetic_tokens_and_ignores_benign() {
    let synthetic_gh = ["ghp", "_", "9x8y7z6w5v4u3t2s1r0q9p8o7n6m5l4k3j2i"].concat();
    let synthetic_gcp = ["AIza", "SyD4mP1eK3yV4lu3F0rT3st1ng0nly98765"].concat();
    let synthetic_priv = ["-----BEGIN ", "RSA PRIVATE KEY-----"].concat();
    let body = format!(
        "GH = '{synthetic_gh}'\nGCP = '{synthetic_gcp}'\nKEY = '{synthetic_priv}'\n\
         api_key = 'your_placeholder_example_value_here'\n\
         greeting = 'Hello world from bazel template'\n"
    );
    let findings = scan_secrets_in_text("src/config.py", &body);
    assert_eq!(findings.len(), 3, "findings: {findings:?}");
    let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(rules.contains(&"github_pat"));
    assert!(rules.contains(&"gcp_api_key"));
    assert!(rules.contains(&"private_key_header"));
}

#[test]
fn run_analyze_produces_schema_valid_metrics_and_reports() {
    let src_dir = golden_dir();
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path();
    std::fs::create_dir_all(repo_root.join("src")).unwrap();
    std::fs::create_dir_all(repo_root.join("tests")).unwrap();

    for entry in std::fs::read_dir(&src_dir).unwrap() {
        let entry = entry.unwrap();
        if entry.path().is_file() {
            let dst = repo_root.join("src").join(entry.file_name());
            std::fs::copy(entry.path(), dst).unwrap();
        }
    }
    std::fs::write(
        repo_root.join("tests/test_sample.py"),
        "def test_ok():\n    assert 1 + 1 == 2\n    assert True\n",
    )
    .unwrap();

    let mut opts = AnalyzeOptions::for_repo(repo_root);
    opts.no_sast = true;
    let out = run_analyze(&opts).expect("run_analyze should succeed");

    codehealth_schema::validate(&out.metrics).expect("metrics must pass codehealth_schema::validate");
    assert!(
        out.metrics.total_sloc > 50,
        "expected total_sloc > 50, got {}",
        out.metrics.total_sloc
    );
    assert!(out.metrics.assertion_density_100loc > 0.0);
    assert!(out.metrics.type_suppression_per_kloc.is_some());
    assert!(out.local_audit_path.is_file());
    assert!(out.metrics_path.is_file());
    assert!(out.markdown_path.is_file());

    // Strict JSON decode check on written metrics.json
    let wire_bytes = std::fs::read(&out.metrics_path).unwrap();
    let decoded = codehealth_schema::from_strict_json(&wire_bytes).expect("strict json decode");
    assert_eq!(decoded.total_sloc, out.metrics.total_sloc);
}

#[test]
fn git_repo_wizard_unscoped_tcb_audit_and_contributors() {
    use codehealth_analyzer::{InitConfigParams, init_config};
    use std::process::Command;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    // Initialize a real git repo with one org commit
    assert!(Command::new("git").args(["init"]).current_dir(root).output().unwrap().status.success());
    assert!(Command::new("git").args(["config", "user.email", "alice@acme.io"]).current_dir(root).output().unwrap().status.success());
    assert!(Command::new("git").args(["config", "user.name", "Alice"]).current_dir(root).output().unwrap().status.success());

    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("policy")).unwrap();
    std::fs::write(root.join("src/app.py"), "def run(x):\n    if x > 0:\n        return x\n    return 0\n").unwrap();
    // Deliberately put a TCB boundary violation OUTSIDE `scope.include_globs` (`src/**`) to prove Stage 4a is unscoped!
    std::fs::write(root.join("policy/guard.py"), "import google.genai\ndef allow(): return True\n").unwrap();

    assert!(Command::new("git").args(["add", "."]).current_dir(root).output().unwrap().status.success());
    assert!(Command::new("git").args(["commit", "-m", "initial commit"]).current_dir(root).output().unwrap().status.success());

    init_config(
        root,
        InitConfigParams {
            project_id: "acme_demo".into(),
            repo_slot: "agent_core".into(),
            org_domains: vec!["acme.io".into()],
            include_globs: vec!["src/**".into()],
            require_agent_proofs: true,
            ..Default::default()
        },
    )
    .expect("init_config");

    std::fs::write(
        root.join(".codehealth/invariants.yaml"),
        r#"
schema_version: "1.0"
policy_name: "demo-tcb"
framework: "auto"
boundaries:
  - name: "tcb"
    protected_paths: ["policy/**"]
    forbid_imports_matching: ["google.genai*"]
"#,
    )
    .unwrap();

    let mut opts = AnalyzeOptions::for_repo(root);
    opts.no_sast = true;
    let out = run_analyze(&opts).expect("run_analyze");

    codehealth_schema::validate(&out.metrics).expect("schema valid");
    assert_eq!(out.metrics.project_id, "acme_demo");
    assert_eq!(out.metrics.scope_mode, "scoped_paths_only");
    assert_eq!(out.metrics.contributors.len(), 1);
    assert_eq!(out.metrics.contributors[0].user_id, "alice");
    assert!(!out.metrics.contributors[0].active_weeks.is_empty());

    // Unscoped TCB audit must catch `policy/guard.py` despite `include_globs: ["src/**"]`
    let receipt = out.verification_receipt.expect("verification receipt");
    assert_eq!(receipt.boundary_violations.len(), 1);
    assert!(out.agent_proof_blocker.is_some());

    let md = std::fs::read_to_string(&out.markdown_path).unwrap();
    assert!(md.contains("LOCAL BLOCKER"));
    assert!(md.contains("## Agent Control-Flow Verification & TCB Audit"));
    assert!(md.contains("policy/guard.py"));
}
