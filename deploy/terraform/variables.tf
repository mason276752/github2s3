variable "account_id" {
  description = "Cloudflare account ID."
  type        = string
}

variable "script_name" {
  description = "Worker name."
  type        = string
  default     = "github2s3"
}

variable "build_dir" {
  description = "Output directory of `worker-build --release` (contains index.js and index_bg.wasm)."
  type        = string
  default     = null
}

variable "compatibility_date" {
  description = "Workers compatibility date (keep in sync with wrangler.toml)."
  type        = string
  default     = "2026-11-01"
}

variable "admin_setup_token" {
  description = <<-EOT
    Optional ADMIN_SETUP_TOKEN secret: the admin panel's first-time setup
    needs it, and its holder can reset forgotten admin credentials. Without
    it, whoever opens the panel first creates the administrator.
  EOT
  type        = string
  default     = null
  sensitive   = true
}

variable "settings" {
  description = "Plain-text configuration variables (see the README's configuration table)."
  type        = map(string)
  default = {
    SSH_HOST         = "github.com"
    SSH_PORT         = "22"
    DO_LOCATION_HINT = "enam"
  }
  validation {
    condition     = !contains(keys(var.settings), "SSH_KEYS") && !contains(keys(var.settings), "PUBLIC_BUCKETS")
    error_message = "SSH_KEYS and PUBLIC_BUCKETS are no longer read: manage accounts and public buckets in the admin panel."
  }
  validation {
    condition     = !contains(keys(var.settings), "ADMIN_SETUP_TOKEN")
    error_message = "ADMIN_SETUP_TOKEN is a secret; use admin_setup_token."
  }
}

variable "enable_kv_cache" {
  description = "Create a KV namespace (BLOB_META) that persists blob sizes across Durable Object restarts."
  type        = bool
  default     = true
}

variable "workers_dev" {
  description = "Serve the Worker on its workers.dev subdomain."
  type        = bool
  default     = true
}

variable "workers_subdomain" {
  description = "Your account's workers.dev subdomain (only used to print the endpoint URL)."
  type        = string
  default     = null
}

variable "custom_domain" {
  description = <<-EOT
    Optional custom domain, e.g. { hostname = "s3.example.com", zone_id = "..." }.
    Recommended: the edge blob cache (Cache API) only works on custom domains.
  EOT
  type = object({
    hostname = string
    zone_id  = string
  })
  default = null
}

variable "cpu_ms" {
  description = "CPU time limit per request in milliseconds (Workers Paid). null keeps the account default."
  type        = number
  default     = null
}

variable "observability" {
  description = "Enable Workers Logs."
  type        = bool
  default     = true
}
