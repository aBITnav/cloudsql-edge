variable "project_id" {
  type        = string
  description = "Google Cloud project ID"
}

variable "region" {
  type        = string
  description = "Google Cloud region (co-locate with Cloud SQL instance for sub-5ms latency)"
  default     = "us-central1"
}

variable "service_name" {
  type    = string
  default = "cloudsql-edge"
}

variable "service_account_id" {
  type    = string
  default = "cloudsql-edge-sa"
}

variable "image" {
  type        = string
  description = "Container image URI for cloudsql-edge"
  default     = "ghcr.io/abitnav/cloudsql-edge:latest"
}

variable "cloudsql_instance" {
  type        = string
  description = "Primary Cloud SQL connection name (project:region:instance)"
}

variable "cloudsql_read_replica_instance" {
  type        = string
  description = "Optional Cloud SQL read replica connection name"
  default     = ""
}

variable "db_engine" {
  type        = string
  description = "Database engine: postgres or mysql"
  default     = "postgres"
}

variable "db_name" {
  type        = string
  description = "Target database name"
}

variable "ip_type" {
  type        = string
  description = "Cloud SQL connector IP type: private, psc, or public"
  default     = "private"
}

variable "signing_secret_name" {
  type        = string
  description = "Secret Manager secret ID holding the >=32 char HMAC signing secret"
}

variable "vpc_network" {
  type        = string
  description = "Optional VPC network for Cloud Run Direct VPC Egress (required for Private IP)"
  default     = ""
}

variable "vpc_subnetwork" {
  type        = string
  description = "Optional VPC subnetwork for Direct VPC Egress"
  default     = ""
}

variable "ingress" {
  type    = string
  default = "INGRESS_TRAFFIC_ALL"
}

variable "min_instances" {
  type    = number
  default = 1
}

variable "max_instances" {
  type    = number
  default = 20
}

variable "cpu" {
  type    = string
  default = "1"
}

variable "memory" {
  type    = string
  default = "512Mi"
}
