provider "google" {
  project = "quickloan-prod"
  region  = "us-central1"
}

resource "google_sql_database_instance" "borrowers" {
  name             = "borrowers"
  database_version = "POSTGRES_16"
  region           = "us-central1"
}
