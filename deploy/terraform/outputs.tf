output "service_url" {
  description = "HTTPS endpoint of the deployed cloudsql-edge Cloud Run gateway"
  value       = google_cloud_run_v2_service.gateway.uri
}

output "service_account_email" {
  description = "Service account email to grant IAM database user access on Cloud SQL"
  value       = google_service_account.gateway.email
}
