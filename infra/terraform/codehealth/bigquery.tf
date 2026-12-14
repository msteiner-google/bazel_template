resource "google_bigquery_dataset" "raw" {
  dataset_id    = "${var.dataset_prefix}_raw"
  friendly_name = "CodeHealth Raw Snapshots (Restricted)"
  description   = "Restricted raw telemetry dataset. Team groups MUST NOT have direct read access here."
  location      = var.bq_location

  access {
    role          = "OWNER"
    special_group = "projectOwners"
  }

  access {
    role          = "WRITER"
    user_by_email = google_service_account.ingestor.email
  }

  access {
    role          = "READER"
    user_by_email = google_service_account.dashboard.email
  }
}

resource "google_bigquery_dataset" "views" {
  dataset_id    = var.dataset_prefix
  friendly_name = "CodeHealth Authorized Views"
  description   = "Contributor-isolated Authorized Views safe for engineering team reads."
  location      = var.bq_location

  access {
    role          = "OWNER"
    special_group = "projectOwners"
  }

  access {
    role           = "READER"
    group_by_email = var.team_group_email
  }

  access {
    role          = "READER"
    user_by_email = google_service_account.dashboard.email
  }
}

resource "google_bigquery_table" "projects" {
  dataset_id = google_bigquery_dataset.raw.dataset_id
  table_id   = "projects"

  schema = jsonencode([
    { name = "project_id", type = "STRING", mode = "REQUIRED" },
    { name = "display_name", type = "STRING", mode = "NULLABLE" },
    { name = "owner_team", type = "STRING", mode = "NULLABLE" },
    { name = "created_at", type = "TIMESTAMP", mode = "REQUIRED" },
  ])
}

resource "google_bigquery_table" "repo_snapshots" {
  dataset_id = google_bigquery_dataset.raw.dataset_id
  table_id   = "repo_snapshots"

  time_partitioning {
    type          = "DAY"
    field         = "snapshot_date"
    expiration_ms = 730 * 24 * 60 * 60 * 1000
  }

  clustering = ["project_id", "repo_slot"]

  schema = jsonencode([
    { name = "snapshot_date", type = "DATE", mode = "REQUIRED" },
    { name = "ingested_at", type = "TIMESTAMP", mode = "REQUIRED" },
    { name = "schema_version", type = "STRING", mode = "REQUIRED" },
    { name = "captured_at", type = "TIMESTAMP", mode = "REQUIRED" },
    { name = "project_id", type = "STRING", mode = "REQUIRED" },
    { name = "repo_slot", type = "STRING", mode = "REQUIRED" },
    { name = "scope_mode", type = "STRING", mode = "REQUIRED" },
    { name = "analyzer_version", type = "STRING", mode = "REQUIRED" },
    { name = "total_sloc", type = "INT64", mode = "REQUIRED" },
    { name = "echs_score", type = "FLOAT64", mode = "REQUIRED" },
    { name = "ai_friendliness_score", type = "FLOAT64", mode = "REQUIRED" },
    { name = "sqale_tdr_pct", type = "FLOAT64", mode = "REQUIRED" },
    { name = "remediation_minutes", type = "INT64", mode = "REQUIRED" },
    { name = "ccog_high_risk_pct", type = "FLOAT64", mode = "REQUIRED" },
    { name = "ccog_very_high_pct", type = "FLOAT64", mode = "REQUIRED" },
    { name = "unit_size_high_risk_pct", type = "FLOAT64", mode = "REQUIRED" },
    { name = "mccabe_high_risk_pct", type = "FLOAT64", mode = "REQUIRED" },
    { name = "clone_density_pct", type = "FLOAT64", mode = "REQUIRED" },
    { name = "move_to_add_ratio", type = "FLOAT64", mode = "REQUIRED" },
    { name = "dead_symbol_pct", type = "FLOAT64", mode = "REQUIRED" },
    { name = "short_term_churn_14d_pct", type = "FLOAT64", mode = "REQUIRED" },
    { name = "red_hotspot_count", type = "INT64", mode = "REQUIRED" },
    { name = "red_hotspot_sloc_pct", type = "FLOAT64", mode = "REQUIRED" },
    { name = "propagation_cost_pct", type = "FLOAT64", mode = "REQUIRED" },
    { name = "cyclic_component_count", type = "INT64", mode = "REQUIRED" },
    { name = "temporal_coupling_pct", type = "FLOAT64", mode = "REQUIRED" },
    { name = "ai_authored_commit_pct", type = "FLOAT64", mode = "REQUIRED" },
    { name = "branch_coverage_pct", type = "FLOAT64", mode = "NULLABLE" },
    { name = "assertion_density_100loc", type = "FLOAT64", mode = "REQUIRED" },
    { name = "mutation_score_pct", type = "FLOAT64", mode = "NULLABLE" },
    { name = "sast_high_per_kloc", type = "FLOAT64", mode = "NULLABLE" },
    { name = "secrets_count", type = "INT64", mode = "REQUIRED" },
    { name = "satd_per_kloc", type = "FLOAT64", mode = "REQUIRED" },
    { name = "agent_stub_count", type = "INT64", mode = "REQUIRED" },
    { name = "hallucinated_pkg_count", type = "INT64", mode = "REQUIRED" },
    { name = "osv_vuln_count", type = "INT64", mode = "REQUIRED" },
    { name = "restricted_license_count", type = "INT64", mode = "REQUIRED" },
    { name = "agent_eval_coverage_pct", type = "FLOAT64", mode = "NULLABLE" },
    { name = "type_suppression_per_kloc", type = "FLOAT64", mode = "NULLABLE" },
    { name = "silent_failure_count", type = "INT64", mode = "REQUIRED" },
    { name = "p50_change_size_loc", type = "INT64", mode = "REQUIRED" },
    { name = "large_change_pct", type = "FLOAT64", mode = "REQUIRED" },
    { name = "test_cochange_pct", type = "FLOAT64", mode = "REQUIRED" },
    { name = "top1_author_share_90d_pct", type = "FLOAT64", mode = "REQUIRED" },
    {
      name = "contributors"
      type = "RECORD"
      mode = "REPEATED"
      fields = [
        { name = "user_id", type = "STRING", mode = "REQUIRED" },
        { name = "active_weeks", type = "DATE", mode = "REPEATED" },
      ]
    },
    { name = "short_summary", type = "STRING", mode = "NULLABLE" },
    { name = "findings_summary", type = "STRING", mode = "NULLABLE" },
    { name = "handoff_override", type = "BOOL", mode = "REQUIRED" },
    { name = "handoff_override_rationale", type = "STRING", mode = "NULLABLE" },
    { name = "agent_claims_proven_count", type = "INT64", mode = "NULLABLE" },
    { name = "agent_claims_violated_count", type = "INT64", mode = "NULLABLE" },
    { name = "agent_tcb_violation_count", type = "INT64", mode = "NULLABLE" },
    { name = "agent_guard_mutation_score_pct", type = "FLOAT64", mode = "NULLABLE" },
  ])
}

resource "google_bigquery_table" "v_project_daily" {
  dataset_id = google_bigquery_dataset.views.dataset_id
  table_id   = "v_project_daily"

  view {
    use_legacy_sql = false
    query = templatefile("${path.module}/sql/v_project_daily.sql", {
      project_id     = var.project_id
      dataset_prefix = var.dataset_prefix
    })
  }
}

resource "google_bigquery_table" "v_project_latest" {
  dataset_id = google_bigquery_dataset.views.dataset_id
  table_id   = "v_project_latest"

  view {
    use_legacy_sql = false
    query = templatefile("${path.module}/sql/v_project_latest.sql", {
      project_id     = var.project_id
      dataset_prefix = var.dataset_prefix
    })
  }
}

resource "google_bigquery_table" "v_weekly_portfolio_trends" {
  dataset_id = google_bigquery_dataset.views.dataset_id
  table_id   = "v_weekly_portfolio_trends"

  view {
    use_legacy_sql = false
    query = templatefile("${path.module}/sql/v_weekly_portfolio_trends.sql", {
      project_id     = var.project_id
      dataset_prefix = var.dataset_prefix
    })
  }
}

resource "google_bigquery_table" "v_my_repos" {
  dataset_id = google_bigquery_dataset.views.dataset_id
  table_id   = "v_my_repos"

  view {
    use_legacy_sql = false
    query = templatefile("${path.module}/sql/v_my_repos.sql", {
      project_id     = var.project_id
      dataset_prefix = var.dataset_prefix
    })
  }
}

resource "google_bigquery_dataset_access" "authorize_v_project_daily" {
  dataset_id = google_bigquery_dataset.raw.dataset_id
  view {
    project_id = var.project_id
    dataset_id = google_bigquery_dataset.views.dataset_id
    table_id   = google_bigquery_table.v_project_daily.table_id
  }
}

resource "google_bigquery_dataset_access" "authorize_v_project_latest" {
  dataset_id = google_bigquery_dataset.raw.dataset_id
  view {
    project_id = var.project_id
    dataset_id = google_bigquery_dataset.views.dataset_id
    table_id   = google_bigquery_table.v_project_latest.table_id
  }
}

resource "google_bigquery_dataset_access" "authorize_v_weekly_portfolio_trends" {
  dataset_id = google_bigquery_dataset.raw.dataset_id
  view {
    project_id = var.project_id
    dataset_id = google_bigquery_dataset.views.dataset_id
    table_id   = google_bigquery_table.v_weekly_portfolio_trends.table_id
  }
}

resource "google_bigquery_dataset_access" "authorize_v_my_repos" {
  dataset_id = google_bigquery_dataset.raw.dataset_id
  view {
    project_id = var.project_id
    dataset_id = google_bigquery_dataset.views.dataset_id
    table_id   = google_bigquery_table.v_my_repos.table_id
  }
}
