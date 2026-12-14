CREATE TABLE IF NOT EXISTS `${project_id}.${dataset_prefix}_raw.projects` (
  project_id STRING NOT NULL,
  display_name STRING,
  owner_team STRING,
  created_at TIMESTAMP NOT NULL
);
