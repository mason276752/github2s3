//! Worker configuration, read from environment variables / secrets.

use crate::error::Result;
use crate::{bail, err};
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Deserialize)]
#[serde(untagged)]
enum AccountJson {
    Key(String),
    Full {
        key: String,
        #[serde(default)]
        secret: Option<String>,
        #[serde(default)]
        buckets: Vec<String>,
    },
}

#[derive(Clone)]
pub struct AccountSpec {
    pub name: String,
    pub key_text: String,
    /// Optional extra secret accepted in addition to the private key forms.
    pub secret: Option<String>,
    /// Repositories returned by ListBuckets (SSH cannot enumerate them).
    pub buckets: Vec<String>,
}

impl AccountSpec {
    pub fn secret_candidates(&self) -> Vec<String> {
        let mut v = crate::ssh::keys::secret_forms(&self.key_text);
        if let Some(s) = &self.secret {
            v.push(s.clone());
        }
        v
    }
}

pub struct Config {
    accounts: HashMap<String, AccountSpec>,
    pub ssh_host: String,
    pub ssh_port: u16,
    pub ssh_user: String,
    /// Empty means "accept any host key" (only when explicitly configured with `*`).
    pub host_fingerprints: Vec<String>,
    pub repo_path_template: String,
    pub commit_name: String,
    pub commit_email: String,
    pub max_object_size: usize,
    pub max_fetch_bytes: usize,
    pub vhost_domain: Option<String>,
    pub default_regions: Vec<String>,
    pub cors_origin: Option<String>,
    /// How stale a ref head may be for reads (0 = verify with ls-refs every time).
    pub head_cache_ms: u64,
    pub ssh_pool_size: usize,
    pub ssh_idle_secs: u64,
    pub tree_cache_bytes: usize,
    pub blob_cache_bytes: usize,
    pub blob_cache_item_bytes: usize,
    /// Durable Object placement hint; GitHub's SSH endpoints are in eastern North America.
    pub location_hint: String,
    pub debug_headers: bool,
}

fn valid_ident_part(s: &str) -> bool {
    !s.is_empty() && !s.contains(['<', '>', '\n', '\0'])
}

impl Config {
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let get = |k: &str| {
            get(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let mut accounts = HashMap::new();
        if let Some(json) = get("SSH_KEYS") {
            let map: HashMap<String, AccountJson> = serde_json::from_str(&json).map_err(|e| {
                err!(
                    Config,
                    "SSH_KEYS must be a JSON object of account -> private key: {e}"
                )
            })?;
            for (name, a) in map {
                let spec = match a {
                    AccountJson::Key(key) => AccountSpec {
                        name: name.clone(),
                        key_text: key,
                        secret: None,
                        buckets: vec![],
                    },
                    AccountJson::Full {
                        key,
                        secret,
                        buckets,
                    } => AccountSpec {
                        name: name.clone(),
                        key_text: key,
                        secret,
                        buckets,
                    },
                };
                accounts.insert(name.to_ascii_lowercase(), spec);
            }
        }
        let fingerprints = match get("SSH_HOST_FINGERPRINTS") {
            Some(v) if v == "*" => vec![],
            Some(v) => v
                .split([',', ' ', '\n'])
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect(),
            None => crate::ssh::GITHUB_FINGERPRINTS
                .iter()
                .map(|s| s.to_string())
                .collect(),
        };
        let num = |k: &str, d: usize| -> Result<usize> {
            match get(k) {
                Some(v) => v.parse().map_err(|_| err!(Config, "{k} must be a number")),
                None => Ok(d),
            }
        };
        let max_object_size = num("MAX_OBJECT_SIZE", 50 * 1024 * 1024)?;
        let cfg = Config {
            accounts,
            ssh_host: get("SSH_HOST").unwrap_or_else(|| "github.com".into()),
            ssh_port: num("SSH_PORT", 22)? as u16,
            ssh_user: get("SSH_USER").unwrap_or_else(|| "git".into()),
            host_fingerprints: fingerprints,
            repo_path_template: get("REPO_PATH_TEMPLATE")
                .unwrap_or_else(|| "{owner}/{repo}.git".into()),
            commit_name: get("COMMIT_NAME").unwrap_or_else(|| "github2s3".into()),
            commit_email: get("COMMIT_EMAIL")
                .unwrap_or_else(|| "github2s3@users.noreply.github.com".into()),
            max_object_size,
            max_fetch_bytes: num(
                "MAX_FETCH_BYTES",
                (max_object_size * 2).max(96 * 1024 * 1024),
            )?,
            vhost_domain: get("S3_VHOST_DOMAIN")
                .map(|d| d.trim_start_matches('.').to_ascii_lowercase()),
            default_regions: get("DEFAULT_BRANCH_REGIONS")
                .unwrap_or_else(|| "auto,us-east-1".into())
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            // Browser-based S3 clients need CORS. Requests still need a valid
            // signature, so allowing any origin is the default; "off" disables it.
            cors_origin: match get("CORS_ALLOW_ORIGIN") {
                Some(v) if v.eq_ignore_ascii_case("off") || v.eq_ignore_ascii_case("none") => None,
                Some(v) => Some(v),
                None => Some("*".to_string()),
            },
            head_cache_ms: num("HEAD_CACHE_MS", 0)? as u64,
            ssh_pool_size: num("SSH_POOL_SIZE", 4)?.max(1),
            ssh_idle_secs: num("SSH_IDLE_SECS", 50)? as u64,
            tree_cache_bytes: num("TREE_CACHE_MB", 32)? * 1024 * 1024,
            blob_cache_bytes: num("BLOB_CACHE_MB", 16)? * 1024 * 1024,
            blob_cache_item_bytes: 1024 * 1024,
            location_hint: get("DO_LOCATION_HINT").unwrap_or_else(|| "enam".into()),
            debug_headers: get("DEBUG_HEADERS").is_some_and(|v| v == "1" || v == "true"),
        };
        if !valid_ident_part(&cfg.commit_name) || !valid_ident_part(&cfg.commit_email) {
            bail!(
                Config,
                "COMMIT_NAME / COMMIT_EMAIL contain invalid characters"
            );
        }
        Ok(cfg)
    }

    /// Look up an account by access key id (GitHub names are case-insensitive).
    pub fn account(&self, access_key: &str) -> Option<&AccountSpec> {
        self.accounts.get(&access_key.to_ascii_lowercase())
    }

    pub fn repo_path(&self, owner: &str, repo: &str) -> String {
        self.repo_path_template
            .replace("{owner}", owner)
            .replace("{repo}", repo)
    }
}
