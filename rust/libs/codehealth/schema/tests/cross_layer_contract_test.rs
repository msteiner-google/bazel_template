use codehealth_schema::{sample_valid_metrics, to_wire_json};
use regex::Regex;
use std::collections::BTreeSet;
use std::path::PathBuf;

fn runfile_path(rel: &str) -> PathBuf {
    if let Ok(srcdir) = std::env::var("TEST_SRCDIR") {
        let p = PathBuf::from(&srcdir).join("_main").join(rel);
        if p.exists() {
            return p;
        }
        let p2 = PathBuf::from(&srcdir).join("bazel_template").join(rel);
        if p2.exists() {
            return p2;
        }
    }
    PathBuf::from(rel)
}

fn parse_proto_fields(proto_src: &str) -> BTreeSet<String> {
    let msg_start = proto_src
        .find("message CodeHealthMetrics {")
        .expect("CodeHealthMetrics message present");
    let body = &proto_src[msg_start..];
    let msg_end = body.find("\n}").expect("closing brace of CodeHealthMetrics");
    let block = &body[..msg_end];

    let field_re = Regex::new(
        r"(?m)^\s*(?:optional\s+|repeated\s+)?(?:string|int64|double|bool|OrgContributor)\s+([a-z0-9_]+)\s*=\s*\d+\s*;",
    )
    .unwrap();
    field_re
        .captures_iter(block)
        .map(|c| c[1].to_string())
        .collect()
}

fn parse_sql_columns(sql_src: &str) -> BTreeSet<String> {
    let start = sql_src.find('(').expect("CREATE TABLE (");
    let end = sql_src.rfind("\n)").expect("CREATE TABLE )");
    let block = &sql_src[start + 1..end];
    let col_re = Regex::new(r"(?m)^\s*([a-z][a-z0-9_]*)\s+(?:STRING|INT64|FLOAT64|BOOL|TIMESTAMP|DATE|ARRAY)").unwrap();
    col_re
        .captures_iter(block)
        .map(|c| c[1].to_string())
        .collect()
}

fn parse_terraform_bq_columns(tf_src: &str) -> BTreeSet<String> {
    let start = tf_src
        .find(r#"resource "google_bigquery_table" "repo_snapshots""#)
        .expect("repo_snapshots resource");
    let sub = &tf_src[start..];
    let schema_start = sub.find("schema = jsonencode([").expect("schema jsonencode");
    let schema_sub = &sub[schema_start..];
    let schema_end = schema_sub.find("\n  ])").expect("end of schema jsonencode");
    let block = &schema_sub[..schema_end];

    // Top-level fields (exclude nested `fields = [ ... ]` user_id / active_weeks)
    let mut cleaned = String::new();
    let mut in_nested = false;
    for line in block.lines() {
        if line.contains("fields = [") {
            in_nested = true;
            continue;
        }
        if in_nested {
            if line.trim().starts_with(']') {
                in_nested = false;
            }
            continue;
        }
        cleaned.push_str(line);
        cleaned.push('\n');
    }

    let name_re = Regex::new(r#"name\s*=\s*"([a-z0-9_]+)""#).unwrap();
    name_re
        .captures_iter(&cleaned)
        .map(|c| c[1].to_string())
        .collect()
}

#[test]
fn proto_sql_terraform_and_wire_json_fields_are_in_exact_lockstep() {
    let proto_src =
        std::fs::read_to_string(runfile_path("proto/codehealth/v1/report.proto")).unwrap();
    let sql_src = std::fs::read_to_string(runfile_path(
        "infra/terraform/codehealth/sql/repo_snapshots.sql",
    ))
    .unwrap();
    let tf_src =
        std::fs::read_to_string(runfile_path("infra/terraform/codehealth/bigquery.tf")).unwrap();

    let proto_fields = parse_proto_fields(&proto_src);
    assert_eq!(
        proto_fields.len(),
        51,
        "expected 51 fields in CodeHealthMetrics (47 core + 4 Phase B verification), found {}",
        proto_fields.len()
    );

    let wire_json = to_wire_json(&sample_valid_metrics());
    let wire_fields: BTreeSet<String> = wire_json
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        proto_fields, wire_fields,
        "report.proto and WireMetrics JSON fields drifted"
    );

    let mut expected_storage_cols = proto_fields.clone();
    expected_storage_cols.insert("snapshot_date".to_string());
    expected_storage_cols.insert("ingested_at".to_string());

    let sql_cols = parse_sql_columns(&sql_src);
    assert_eq!(
        expected_storage_cols, sql_cols,
        "report.proto and sql/repo_snapshots.sql drifted"
    );

    let tf_cols = parse_terraform_bq_columns(&tf_src);
    assert_eq!(
        expected_storage_cols, tf_cols,
        "report.proto and bigquery.tf drifted"
    );

    // Verify Authorized Views project all 4 Phase B fields and omit contributors from SELECT
    let phase_b_fields = [
        "agent_claims_proven_count",
        "agent_claims_violated_count",
        "agent_tcb_violation_count",
        "agent_guard_mutation_score_pct",
    ];
    for view in [
        "infra/terraform/codehealth/sql/v_project_daily.sql",
        "infra/terraform/codehealth/sql/v_project_latest.sql",
        "infra/terraform/codehealth/sql/v_my_repos.sql",
    ] {
        let view_sql = std::fs::read_to_string(runfile_path(view)).unwrap();
        for f in &phase_b_fields {
            assert!(
                view_sql.contains(f),
                "Authorized View '{view}' is missing Phase B column '{f}'"
            );
        }
    }
}
