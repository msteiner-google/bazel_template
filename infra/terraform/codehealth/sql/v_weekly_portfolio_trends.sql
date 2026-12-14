WITH weekly_dedup AS (
  SELECT
    DATE_TRUNC(snapshot_date, WEEK(MONDAY)) AS week_start,
    project_id,
    repo_slot,
    echs_score,
    ROW_NUMBER() OVER (
      PARTITION BY project_id, repo_slot, DATE_TRUNC(snapshot_date, WEEK(MONDAY))
      ORDER BY captured_at DESC, ingested_at DESC
    ) AS rn
  FROM `${project_id}.${dataset_prefix}_raw.repo_snapshots`
)
SELECT
  week_start,
  COUNT(*) AS total_repos,
  COUNTIF(echs_score >= 7.5) AS healthy_repos,
  COUNTIF(echs_score >= 5.5 AND echs_score < 7.5) AS watch_repos,
  COUNTIF(echs_score < 5.5) AS at_risk_repos
FROM weekly_dedup
WHERE rn = 1
GROUP BY week_start
ORDER BY week_start ASC
