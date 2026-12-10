locals {
  build_dir = coalesce(var.build_dir, abspath("${path.module}/../../build"))

  ssh_keys_json = var.ssh_keys_json != null ? var.ssh_keys_json : (
    length(var.ssh_key_files) > 0
    ? jsonencode({ for account, path in var.ssh_key_files : account => {
      key     = file(pathexpand(path))
      buckets = lookup(var.buckets, account, [])
      token   = lookup(var.github_tokens, account, null)
    } })
    : null
  )

  # All binding objects share one shape so they can be concatenated.
  binding = { type = null, name = null, text = null, class_name = null, namespace_id = null }

  bindings = concat(
    [for k, v in var.settings : merge(local.binding, { type = "plain_text", name = k, text = v })],
    local.ssh_keys_json == null ? [] : [
      merge(local.binding, { type = "secret_text", name = "SSH_KEYS", text = local.ssh_keys_json })
    ],
    var.admin_setup_token == null ? [] : [
      merge(local.binding, { type = "secret_text", name = "ADMIN_SETUP_TOKEN", text = var.admin_setup_token })
    ],
    # One Durable Object per repository: git connections, caches, write coalescing.
    # One more object of the same class stores the admin panel's state.
    [merge(local.binding, { type = "durable_object_namespace", name = "REPO", class_name = "RepoObject" })],
    var.enable_kv_cache ? [
      merge(local.binding, { type = "kv_namespace", name = "BLOB_META", namespace_id = cloudflare_workers_kv_namespace.blob_meta[0].id })
    ] : [],
  )
}

resource "cloudflare_workers_kv_namespace" "blob_meta" {
  count      = var.enable_kv_cache ? 1 : 0
  account_id = var.account_id
  title      = "${var.script_name}-blob-meta"
}

resource "cloudflare_workers_script" "this" {
  account_id         = var.account_id
  script_name        = var.script_name
  compatibility_date = var.compatibility_date

  # worker-build emits an ES module that imports its wasm as "./index_bg.wasm".
  # The wasm hash is appended to the main module as a comment: provider 5.30
  # only expects `etag` to change when the main module changes, so an update
  # touching only the wasm would otherwise fail with "inconsistent result".
  main_module = "index.js"
  # sensitive() only keeps the 30 KB bundle out of plan output.
  content = sensitive("${file("${local.build_dir}/index.js")}\n// index_bg.wasm sha256: ${filesha256("${local.build_dir}/index_bg.wasm")}\n")
  files = {
    "index_bg.wasm" = {
      content_file = "${local.build_dir}/index_bg.wasm"
      content_type = "application/wasm"
    }
  }

  bindings = local.bindings
  # When SSH_KEYS is managed with `wrangler secret put`, keep it across uploads.
  keep_bindings = local.ssh_keys_json == null ? ["secret_text"] : null

  # Same migration as wrangler.toml. The provider reads the Worker's current
  # migration tag and only sends migrations that are not applied yet.
  migrations = {
    new_tag            = "v1"
    new_sqlite_classes = ["RepoObject"]
  }

  limits        = var.cpu_ms == null ? null : { cpu_ms = var.cpu_ms }
  observability = { enabled = var.observability }
}

resource "cloudflare_workers_script_subdomain" "this" {
  count       = var.workers_dev ? 1 : 0
  account_id  = var.account_id
  script_name = cloudflare_workers_script.this.script_name
  enabled     = true
}

resource "cloudflare_workers_custom_domain" "this" {
  count      = var.custom_domain == null ? 0 : 1
  account_id = var.account_id
  zone_id    = var.custom_domain.zone_id
  hostname   = var.custom_domain.hostname
  service    = cloudflare_workers_script.this.script_name
}
