terraform {
  required_version = ">= 1.6.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 5.40.0"
    }
  }
}

resource "google_service_account" "gateway" {
  project      = var.project_id
  account_id   = var.service_account_id
  display_name = "cloudsql-edge Cloud Run Gateway"
}

resource "google_project_iam_member" "cloudsql_client" {
  project = var.project_id
  role    = "roles/cloudsql.client"
  member  = "serviceAccount:${google_service_account.gateway.email}"
}

resource "google_project_iam_member" "cloudsql_instance_user" {
  project = var.project_id
  role    = "roles/cloudsql.instanceUser"
  member  = "serviceAccount:${google_service_account.gateway.email}"
}

resource "google_secret_manager_secret_iam_member" "signing_secret_accessor" {
  project   = var.project_id
  secret_id = var.signing_secret_name
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.gateway.email}"
}

resource "google_cloud_run_v2_service" "gateway" {
  name     = var.service_name
  project  = var.project_id
  location = var.region
  ingress  = var.ingress

  template {
    service_account = google_service_account.gateway.email

    scaling {
      min_instance_count = var.min_instances
      max_instance_count = var.max_instances
    }

    dynamic "vpc_access" {
      for_each = var.vpc_network != "" && var.vpc_subnetwork != "" ? [1] : []
      content {
        egress = "PRIVATE_RANGES_ONLY"
        network_interfaces {
          network    = var.vpc_network
          subnetwork = var.vpc_subnetwork
        }
      }
    }

    containers {
      image = var.image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = var.cpu
          memory = var.memory
        }
        startup_cpu_boost = true
        cpu_idle          = true
      }

      env {
        name  = "CLOUDSQL_EDGE_ENV"
        value = "production"
      }
      env {
        name  = "CLOUDSQL_ENGINE"
        value = var.db_engine
      }
      env {
        name  = "CLOUDSQL_INSTANCE"
        value = var.cloudsql_instance
      }
      env {
        name  = "CLOUDSQL_READ_REPLICA_INSTANCE"
        value = var.cloudsql_read_replica_instance
      }
      env {
        name  = "CLOUDSQL_DATABASE"
        value = var.db_name
      }
      env {
        name  = "CLOUDSQL_USER"
        value = trimsuffix(google_service_account.gateway.email, ".gserviceaccount.com")
      }
      env {
        name  = "CLOUDSQL_IAM_AUTH"
        value = "true"
      }
      env {
        name  = "CLOUDSQL_IP_TYPE"
        value = var.ip_type
      }
      env {
        name  = "CLOUDSQL_LAZY_REFRESH"
        value = "true"
      }
      env {
        name  = "CLOUDSQL_EDGE_BLOCK_DDL"
        value = "true"
      }
      env {
        name = "CLOUDSQL_EDGE_SIGNING_SECRET"
        value_source {
          secret_key_ref {
            secret  = var.signing_secret_name
            version = "latest"
          }
        }
      }

      startup_probe {
        http_get {
          path = "/healthz"
        }
        initial_delay_seconds = 1
        period_seconds        = 3
        failure_threshold     = 5
      }

      liveness_probe {
        http_get {
          path = "/healthz"
        }
        period_seconds = 15
      }
    }
  }

  depends_on = [
    google_project_iam_member.cloudsql_client,
    google_project_iam_member.cloudsql_instance_user,
    google_secret_manager_secret_iam_member.signing_secret_accessor,
  ]
}
