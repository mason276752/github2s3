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

variable "ssh_key_files" {
  description = <<-EOT
    GitHub account (= S3 Access Key ID) -> path of its OpenSSH private key.
    The keys are read at plan time and stored as the SSH_KEYS secret
    (and therefore in the Terraform state).
  EOT
  type        = map(string)
  default     = {}
}

variable "buckets" {
  description = <<-EOT
    GitHub account -> repositories to return from ListBuckets. SSH cannot
    enumerate repositories, and GUI clients usually start from this list.
    With RESTRICT_BUCKETS = "1" in settings, also the only repositories the
    account may use. Only used together with ssh_key_files.
  EOT
  type        = map(list(string))
  default     = {}
}

variable "github_tokens" {
  description = <<-EOT
    GitHub account -> GitHub personal access token (fine-grained, with Contents
    read/write on the repos; or classic with the repo scope). Git then runs over
    HTTPS (no SSH crypto in wasm) and files of private repositories can be
    downloaded from raw.githubusercontent.com. GitHub App installation tokens
    expire after an hour and are not refreshed, so they cannot be used. Only used
    together with ssh_key_files; stored in the SSH_KEYS secret (and the state).
  EOT
  type        = map(string)
  default     = {}
  sensitive   = true
}

variable "ssh_keys_json" {
  description = <<-EOT
    Alternative to ssh_key_files for CI: the complete SSH_KEYS JSON
    ({"account": "<private key>"} or {"account": {"key": ..., "token": ..., "buckets": [...]}}),
    e.g. from TF_VAR_ssh_keys_json. Leave both unset to manage the secret
    outside Terraform with `wrangler secret put SSH_KEYS`.
  EOT
  type        = string
  default     = null
  sensitive   = true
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
    condition     = !contains(keys(var.settings), "SSH_KEYS")
    error_message = "SSH_KEYS is a secret; use ssh_key_files or ssh_keys_json."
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
