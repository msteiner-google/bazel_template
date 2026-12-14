WITH latest_per_repo AS (
  SELECT
    *,
    ROW_NUMBER() OVER (
      PARTITION BY project_id, repo_slot
      ORDER BY captured_at DESC, ingested_at DESC
    ) AS rn
  FROM `${project_id}.${dataset_prefix}_raw.repo_snapshots`
)
SELECT
  snapshot_date,
  schema_version,
  captured_at,
  project_id,
  repo_slot,
  scope_mode,
  analyzer_version,
  total_sloc,
  echs_score,
  ai_friendliness_score,
  sqale_tdr_pct,
  remediation_minutes,
  ccog_high_risk_pct,
  ccog_very_high_pct,
  unit_size_high_risk_pct,
  mccabe_high_risk_pct,
  clone_density_pct,
  move_to_add_ratio,
  dead_symbol_pct,
  short_term_churn_14d_pct,
  red_hotspot_count,
  red_hotspot_sloc_pct,
  propagation_cost_pct,
  cyclic_component_count,
  temporal_coupling_pct,
  ai_authored_commit_pct,
  branch_coverage_pct,
  assertion_density_100loc,
  mutation_score_pct,
  sast_high_per_kloc,
  secrets_count,
  satd_per_kloc,
  agent_stub_count,
  hallucinated_pkg_count,
  osv_vuln_count,
  restricted_license_count,
  agent_eval_coverage_pct,
  type_suppression_per_kloc,
  silent_failure_count,
  p50_change_size_loc,
  large_change_pct,
  test_cochange_pct,
  top1_author_share_90d_pct,
  short_summary,
  findings_summary,
  handoff_override,
  handoff_override_rationale,
  agent_claims_proven_count,
  agent_claims_violated_count,
  agent_tcb_violation_count,
  agent_guard_mutation_score_pct,
  (
    handoff_override
    OR (
      echs_score >= 6.5
      AND sqale_tdr_pct <= 10.0
      AND secrets_count = 0
      AND hallucinated_pkg_count = 0
      AND osv_vuln_count = 0
      AND agent_stub_count = 0
      AND COALESCE(agent_claims_violated_count, 0) = 0
      AND COALESCE(agent_tcb_violation_count, 0) = 0
    )
  ) AS handoff_ready
FROM latest_per_repo
WHERE rn = 1
  AND EXISTS (
    SELECT 1
    FROM UNNEST(contributors) AS c
    WHERE c.user_id = LOWER(SPLIT(SESSION_USER(), '@')[SAFE_OFFSET(0)])
  )
