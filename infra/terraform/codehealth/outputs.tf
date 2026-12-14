output "pubsub_topic_id" {
  description = "Full Pub/Sub topic resource ID for CodeHealth telemetry."
  value       = google_pubsub_topic.telemetry.id
}

output "ingestor_url" {
  description = "Cloud Run URL for the CodeHealth ingestor service."
  value       = google_cloud_run_v2_service.ingestor.uri
}

output "dashboard_url" {
  description = "Cloud Run URL for the CodeHealth dashboard BFF + SPA."
  value       = google_cloud_run_v2_service.dashboard.uri
}

output "raw_dataset_id" {
  description = "Restricted BigQuery raw dataset ID."
  value       = google_bigquery_dataset.raw.dataset_id
}

output "views_dataset_id" {
  description = "Authorized Views BigQuery dataset ID."
  value       = google_bigquery_dataset.views.dataset_id
}
