resource "google_service_account" "dashboard" {
  account_id   = "codehealth-dashboard"
  display_name = "CodeHealth Dashboard BFF Service"
}

resource "google_project_iam_member" "dashboard_bq_job_user" {
  project = var.project_id
  role    = "roles/bigquery.jobUser"
  member  = "serviceAccount:${google_service_account.dashboard.email}"
}

resource "google_cloud_run_v2_service" "dashboard" {
  name     = "codehealth-dashboard"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"

  template {
    service_account = google_service_account.dashboard.email

    containers {
      image = var.dashboard_image

      ports {
        container_port = 8080
      }

      env {
        name  = "DASHBOARD_SOURCE_TYPE"
        value = "bigquery"
      }
      env {
        name  = "BQ_PROJECT_ID"
        value = var.project_id
      }
      env {
        name  = "BQ_DATASET_PREFIX"
        value = var.dataset_prefix
      }
      env {
        name  = "AUTH_PROVIDER"
        value = var.auth_provider
      }
      env {
        name  = "IAP_AUDIENCE"
        value = var.iap_audience
      }
      env {
        name  = "AUTH_ALLOWED_DOMAINS"
        value = join(",", var.allowed_auth_domains)
      }
      env {
        name  = "STATIC_DIR"
        value = "/app/static"
      }
    }
  }
}
