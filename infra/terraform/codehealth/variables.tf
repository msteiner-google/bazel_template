variable "project_id" {
  description = "GCP project ID hosting CodeHealth telemetry, ingestion, and dashboard services."
  type        = string
}

variable "region" {
  description = "Primary GCP region for Cloud Run and Artifact Registry."
  type        = string
  default     = "us-central1"
}

variable "bq_location" {
  description = "BigQuery dataset location (e.g., US or EU)."
  type        = string
  default     = "US"
}

variable "dataset_prefix" {
  description = "Prefix for BigQuery datasets (<prefix>_raw and <prefix> Authorized Views)."
  type        = string
  default     = "codehealth"
}

variable "team_group_email" {
  description = "Google Group email granted read access ONLY to Authorized Views (<prefix>), never <prefix>_raw."
  type        = string
}

variable "allowed_auth_domains" {
  description = "Allowed email domains for dashboard authentication."
  type        = list(string)
  default     = []
}

variable "ingestor_image" {
  description = "Container image URI for //rust/services/codehealth/ingestor:image."
  type        = string
}

variable "dashboard_image" {
  description = "Container image URI for //rust/services/codehealth/dashboard:image."
  type        = string
}

variable "auth_provider" {
  description = "Dashboard auth provider: iap | oidc | proxy_header | none."
  type        = string
  default     = "iap"
}

variable "iap_audience" {
  description = "Expected GCP IAP JWT audience when auth_provider is iap."
  type        = string
  default     = ""
}
