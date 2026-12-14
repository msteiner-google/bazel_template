provider "google" {
  project = var.project_id
  region  = var.region
}

resource "google_artifact_registry_repository" "codehealth" {
  location      = var.region
  repository_id = "codehealth"
  description   = "OCI container images for CodeHealth ingestor and dashboard services"
  format        = "DOCKER"
}

resource "google_pubsub_schema" "codehealth_report" {
  name       = "codehealth-report-v1"
  type       = "PROTOCOL_BUFFER"
  definition = file("${path.module}/../../../proto/codehealth/v1/report.proto")
}

resource "google_pubsub_topic" "telemetry" {
  name = "codehealth-telemetry"

  schema_settings {
    schema   = google_pubsub_schema.codehealth_report.id
    encoding = "JSON"
  }
}

resource "google_pubsub_topic" "telemetry_dlq" {
  name = "codehealth-telemetry-dlq"
}

resource "google_service_account" "ingestor" {
  account_id   = "codehealth-ingestor"
  display_name = "CodeHealth Ingestor Service"
}

resource "google_service_account" "pubsub_push" {
  account_id   = "codehealth-pubsub-push"
  display_name = "CodeHealth Pub/Sub Push Invoker"
}

resource "google_cloud_run_v2_service" "ingestor" {
  name     = "codehealth-ingestor"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_INTERNAL_ONLY"

  template {
    service_account = google_service_account.ingestor.email

    containers {
      image = var.ingestor_image

      ports {
        container_port = 8080
      }

      env {
        name  = "INGEST_SINK_TYPE"
        value = "bigquery"
      }
      env {
        name  = "BQ_PROJECT_ID"
        value = var.project_id
      }
      env {
        name  = "BQ_DATASET"
        value = google_bigquery_dataset.raw.dataset_id
      }
      env {
        name  = "BQ_TABLE"
        value = google_bigquery_table.repo_snapshots.table_id
      }
    }
  }
}

resource "google_cloud_run_v2_service_iam_member" "pubsub_push_invoker" {
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.ingestor.name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.pubsub_push.email}"
}

resource "google_pubsub_subscription" "telemetry_push" {
  name  = "codehealth-telemetry-push"
  topic = google_pubsub_topic.telemetry.id

  ack_deadline_seconds = 30

  push_config {
    push_endpoint = "${google_cloud_run_v2_service.ingestor.uri}/pubsub/push"
    oidc_token {
      service_account_email = google_service_account.pubsub_push.email
    }
  }

  dead_letter_policy {
    dead_letter_topic     = google_pubsub_topic.telemetry_dlq.id
    max_delivery_attempts = 5
  }
}

resource "google_monitoring_alert_policy" "dlq_messages" {
  display_name = "CodeHealth Telemetry DLQ Undelivered Messages"
  combiner     = "OR"

  conditions {
    display_name = "DLQ topic publish count > 0"
    condition_threshold {
      filter          = "resource.type = \"pubsub_topic\" AND resource.labels.topic_id = \"${google_pubsub_topic.telemetry_dlq.name}\" AND metric.type = \"pubsub.googleapis.com/topic/send_message_operation_count\""
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "60s"
    }
  }
}
