resource "google_storage_bucket" "telemetry" {
  name     = "acme-codehealth-bucket"
  location = "US"

  uniform_bucket_level_access = true
}

variable "project_id" {
  type    = string
  default = "acme-platform"
}
