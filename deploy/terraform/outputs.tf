output "endpoint" {
  description = "S3 endpoint URL to give to clients (--endpoint-url)."
  value = (
    var.custom_domain != null ? "https://${var.custom_domain.hostname}" :
    var.workers_dev && var.workers_subdomain != null ? "https://${var.script_name}.${var.workers_subdomain}.workers.dev" :
    var.workers_dev ? "https://${var.script_name}.<your-subdomain>.workers.dev" : null
  )
}

output "script_name" {
  value = cloudflare_workers_script.this.script_name
}

output "kv_namespace_id" {
  value = var.enable_kv_cache ? cloudflare_workers_kv_namespace.blob_meta[0].id : null
}

output "accounts" {
  description = "Access Key IDs configured through Terraform."
  value       = local.ssh_keys_json == null ? [] : sort(keys(jsondecode(local.ssh_keys_json)))
  sensitive   = true
}
