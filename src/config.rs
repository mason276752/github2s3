//! Worker configuration, read from environment variables / secrets.

use crate::error::Result;
use crate::repo::RefSpec;
use crate::{bail, err};
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Deserialize)]
#[serde(untagged)]
enum AccountJson {
    Key(String),
    Full {
        #[serde(default)]
        key: Option<String>,
        #[serde(default)]
        secret: Option<String>,
        #[serde(default)]
        buckets: Vec<String>,
        #[serde(default)]
        token: Option<String>,
    },
}

#[derive(Clone)]
pub struct AccountSpec {
    pub name: String,
    /// OpenSSH private key (SSH transport, and the default S3 secret).
    pub key_text: Option<String>,
    /// Optional extra secret accepted in addition to the private key forms.
    pub secret: Option<String>,
    /// Repositories returned by ListBuckets (git cannot enumerate them).
    pub buckets: Vec<String>,
    /// GitHub token: git over HTTPS (no SSH crypto in wasm) and raw
    /// downloads from private repositories.
    pub token: Option<String>,
}

impl AccountSpec {
    pub fn secret_candidates(&self) -> Vec<String> {
        let mut v = match &self.key_text {
            Some(k) => crate::ssh::keys::secret_forms(k),
            None => Vec::new(),
        };
        if let Some(s) = &self.secret {
            v.push(s.clone());
        }
        v
    }
}

/// How git operations reach the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// Reads over HTTPS (anonymous for public repositories, or with the
    /// account's token), falling back to SSH; writes over HTTPS when the
    /// account has a token, else SSH.
    Auto,
    Ssh,
    Https,
}

/// A bucket that anonymous (unsigned) requests may read.
#[derive(Clone, Debug)]
pub struct PublicBucket {
    /// The bucket name used in public URLs (lowercase).
    pub name: String,
    pub owner: String,
    pub repo: String,
    pub spec: RefSpec,
    /// Whether anonymous ListObjects is allowed.
    pub list: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PublicJson {
    Short(String),
    Full {
        repo: String,
        #[serde(rename = "ref", default)]
        ref_name: Option<String>,
        #[serde(default)]
        list: bool,
    },
}

pub struct Config {
    accounts: HashMap<String, AccountSpec>,
    public: HashMap<String, PublicBucket>,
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
    /// Ping idle SSH connections from a Durable Object alarm (0 = off).
    pub ssh_keepalive_secs: u64,
    pub tree_cache_bytes: usize,
    pub blob_cache_bytes: usize,
    pub blob_cache_item_bytes: usize,
    /// Durable Object placement hint; GitHub's SSH endpoints are in eastern North America.
    pub location_hint: String,
    pub debug_headers: bool,
    /// Deflate blobs when pushing (`PACK_COMPRESSION=auto`); off by default to save CPU.
    pub pack_compress: bool,
    pub transport: Transport,
    /// Smart HTTP base URL (`https://github.com`), `None` = HTTPS transport off.
    pub http_base: Option<String>,
    /// Raw file base URL (`https://raw.githubusercontent.com`), `None` = off.
    pub raw_base: Option<String>,
    /// `owner/repo` path on the HTTP host (`{owner}`, `{repo}` placeholders).
    pub http_repo_template: String,
    /// At most this many sizes per request are looked up with raw HEAD
    /// requests; more are read from git.
    pub raw_head_max: usize,
    /// GitHub REST API base (`https://api.github.com`), `None` = off. Used
    /// with an account token: blob uploads and tree listings with sizes.
    pub api_base: Option<String>,
    /// Blobs at least this large are uploaded with the REST API (GitHub
    /// computes their id) instead of being hashed and packed here; `None` = off.
    pub api_blob_min: Option<usize>,
    /// Serve `GET /__bench` (CPU micro-benchmarks; debugging only).
    pub bench: bool,
    /// Each account may only use the repositories in its `buckets` list.
    pub restrict_buckets: bool,
}

fn valid_ident_part(s: &str) -> bool {
    !s.is_empty() && !s.contains(['<', '>', '\n', '\0'])
}

fn valid_repo_part(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn parse_public(json: &str) -> Result<HashMap<String, PublicBucket>> {
    let map: HashMap<String, PublicJson> = serde_json::from_str(json).map_err(|e| {
        err!(
            Config,
            "PUBLIC_BUCKETS must be a JSON object of bucket -> \"owner/repo[@ref]\": {e}"
        )
    })?;
    let mut out = HashMap::new();
    for (name, v) in map {
        let (repo_spec, ref_name, list) = match v {
            PublicJson::Short(s) => match s.split_once('@') {
                Some((r, f)) => (r.to_string(), Some(f.to_string()), false),
                None => (s, None, false),
            },
            PublicJson::Full {
                repo,
                ref_name,
                list,
            } => (repo, ref_name, list),
        };
        let bucket = name.to_ascii_lowercase();
        if !valid_repo_part(&bucket) {
            bail!(Config, "PUBLIC_BUCKETS: invalid bucket name '{name}'");
        }
        let (owner, repo) = repo_spec
            .trim()
            .split_once('/')
            .filter(|(o, r)| valid_repo_part(o) && valid_repo_part(r))
            .ok_or_else(|| {
                err!(
                    Config,
                    "PUBLIC_BUCKETS: '{name}' must map to \"owner/repo\" (got '{repo_spec}')"
                )
            })?;
        let spec = match ref_name.as_deref().map(str::trim).filter(|r| !r.is_empty()) {
            None => RefSpec::Default,
            Some(r) => {
                let full = if r.starts_with("refs/") {
                    r.to_string()
                } else {
                    format!("refs/heads/{r}")
                };
                crate::refname::validate_ref(&full)
                    .map_err(|e| err!(Config, "PUBLIC_BUCKETS: '{name}': {}", e.msg))?;
                RefSpec::Ref(full)
            }
        };
        out.insert(
            bucket.clone(),
            PublicBucket {
                name: bucket,
                owner: owner.to_ascii_lowercase(),
                repo: repo.to_ascii_lowercase(),
                spec,
                list,
            },
        );
    }
    Ok(out)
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
                        key_text: Some(key),
                        secret: None,
                        buckets: vec![],
                        token: None,
                    },
                    AccountJson::Full {
                        key,
                        secret,
                        buckets,
                        token,
                    } => {
                        let nonempty = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
                        let (key, secret, token) =
                            (nonempty(key), nonempty(secret), nonempty(token));
                        if key.is_none() && (secret.is_none() || token.is_none()) {
                            bail!(
                                Config,
                                "SSH_KEYS: account '{name}' needs a \"key\", or a \"token\" and a \"secret\""
                            );
                        }
                        AccountSpec {
                            name: name.clone(),
                            key_text: key,
                            secret,
                            buckets,
                            token,
                        }
                    }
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
        let off = |v: &str| {
            ["off", "none", "false", "0"]
                .iter()
                .any(|o| v.eq_ignore_ascii_case(o))
        };
        let ssh_host = get("SSH_HOST").unwrap_or_else(|| "github.com".into());
        let on_github = matches!(
            ssh_host.to_ascii_lowercase().as_str(),
            "github.com" | "ssh.github.com"
        );
        // URL settings: "off" disables; the default depends on the git host.
        let url = |k: &str, github_default: &str| -> Option<String> {
            match get(k) {
                Some(v) if off(&v) => None,
                Some(v) => Some(v.trim_end_matches('/').to_string()),
                None if on_github => Some(github_default.to_string()),
                None => None,
            }
        };
        let repo_path_template =
            get("REPO_PATH_TEMPLATE").unwrap_or_else(|| "{owner}/{repo}.git".into());
        // `owner/repo` on the HTTP host: by default the SSH path without ".git".
        let derived = repo_path_template
            .trim_start_matches('/')
            .trim_end_matches(".git")
            .to_string();
        let http_repo_template = get("HTTP_REPO_TEMPLATE").unwrap_or_else(|| {
            if derived.matches('/').count() == 1 {
                derived
            } else {
                "{owner}/{repo}".into()
            }
        });
        let http_base = url("GIT_HTTP_BASE", "https://github.com");
        let transport = match get("GIT_TRANSPORT").map(|v| v.to_ascii_lowercase()) {
            None => Transport::Auto,
            Some(v) if v == "auto" => Transport::Auto,
            Some(v) if v == "ssh" => Transport::Ssh,
            Some(v) if v == "https" || v == "http" => Transport::Https,
            Some(v) => bail!(
                Config,
                "GIT_TRANSPORT must be auto, ssh or https (got '{v}')"
            ),
        };
        if transport == Transport::Https && http_base.is_none() {
            bail!(Config, "GIT_TRANSPORT=https needs GIT_HTTP_BASE");
        }
        let pack_compress = match get("PACK_COMPRESSION").map(|v| v.to_ascii_lowercase()) {
            None => false,
            Some(v) if off(&v) => false,
            Some(v) if v == "auto" || v == "on" || v == "true" => true,
            Some(v) => bail!(Config, "PACK_COMPRESSION must be none or auto (got '{v}')"),
        };
        let public = match get("PUBLIC_BUCKETS") {
            Some(json) => parse_public(&json)?,
            None => HashMap::new(),
        };
        let api_blob_min = match get("API_BLOB_MIN_BYTES") {
            Some(v) if off(&v) => None,
            Some(v) => Some(
                v.parse()
                    .map_err(|_| err!(Config, "API_BLOB_MIN_BYTES must be a number or off"))?,
            ),
            None => Some(1024 * 1024),
        };
        let max_object_size = num("MAX_OBJECT_SIZE", 50 * 1024 * 1024)?;
        let cfg = Config {
            api_base: url("GITHUB_API_BASE", "https://api.github.com"),
            api_blob_min,
            bench: get("BENCH_ENDPOINT").is_some_and(|v| v == "1" || v == "true"),
            restrict_buckets: get("RESTRICT_BUCKETS").is_some_and(|v| v == "1" || v == "true"),
            accounts,
            public,
            ssh_port: num("SSH_PORT", 22)? as u16,
            ssh_user: get("SSH_USER").unwrap_or_else(|| "git".into()),
            host_fingerprints: fingerprints,
            raw_base: url("RAW_BASE_URL", "https://raw.githubusercontent.com"),
            http_base,
            ssh_host,
            repo_path_template,
            http_repo_template,
            transport,
            pack_compress,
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
            ssh_keepalive_secs: num("SSH_KEEPALIVE_SECS", 0)? as u64,
            tree_cache_bytes: num("TREE_CACHE_MB", 32)? * 1024 * 1024,
            blob_cache_bytes: num("BLOB_CACHE_MB", 16)? * 1024 * 1024,
            blob_cache_item_bytes: 1024 * 1024,
            location_hint: get("DO_LOCATION_HINT").unwrap_or_else(|| "enam".into()),
            debug_headers: get("DEBUG_HEADERS").is_some_and(|v| v == "1" || v == "true"),
            raw_head_max: num("RAW_HEAD_MAX", 20)?,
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

    /// Whether `account` may use the repository `bucket`: always, unless
    /// `RESTRICT_BUCKETS` limits accounts to their `buckets` lists.
    pub fn bucket_allowed(&self, account: &str, bucket: &str) -> bool {
        if !self.restrict_buckets {
            return true;
        }
        self.account(account)
            .is_some_and(|a| a.buckets.iter().any(|b| b.eq_ignore_ascii_case(bucket)))
    }

    /// A bucket open to anonymous reads, by its public name.
    pub fn public_bucket(&self, name: &str) -> Option<&PublicBucket> {
        self.public.get(&name.to_ascii_lowercase())
    }

    pub fn repo_path(&self, owner: &str, repo: &str) -> String {
        self.repo_path_template
            .replace("{owner}", owner)
            .replace("{repo}", repo)
    }

    /// `owner/repo` on the HTTP host (smart HTTP and raw URLs).
    pub fn http_repo(&self, owner: &str, repo: &str) -> String {
        self.http_repo_template
            .replace("{owner}", owner)
            .replace("{repo}", repo)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(vars: &[(&str, &str)]) -> Result<Config> {
        let m: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Config::from_lookup(|k| m.get(k).cloned())
    }

    #[test]
    fn github_defaults() {
        let c = cfg(&[]).unwrap();
        assert_eq!(c.http_base.as_deref(), Some("https://github.com"));
        assert_eq!(
            c.raw_base.as_deref(),
            Some("https://raw.githubusercontent.com")
        );
        assert_eq!(c.http_repo("alice", "data"), "alice/data");
        assert_eq!(c.transport, Transport::Auto);
        assert!(!c.pack_compress);
        assert_eq!(c.api_base.as_deref(), Some("https://api.github.com"));
        assert_eq!(c.api_blob_min, Some(1024 * 1024));
        assert!(!c.bench);
        // Another git host: the GitHub-specific endpoints are off unless configured.
        let c = cfg(&[("SSH_HOST", "git.example.com")]).unwrap();
        assert!(c.http_base.is_none() && c.raw_base.is_none());
        let c = cfg(&[("RAW_BASE_URL", "off"), ("PACK_COMPRESSION", "auto")]).unwrap();
        assert!(c.raw_base.is_none() && c.pack_compress);
        let c = cfg(&[("API_BLOB_MIN_BYTES", "off"), ("GITHUB_API_BASE", "off")]).unwrap();
        assert!(c.api_blob_min.is_none() && c.api_base.is_none());
        // The HTTP path follows a custom SSH path template.
        let c = cfg(&[("REPO_PATH_TEMPLATE", "my-org/{repo}.git")]).unwrap();
        assert_eq!(c.http_repo("alice", "data"), "my-org/data");
        assert!(cfg(&[("GIT_TRANSPORT", "https"), ("GIT_HTTP_BASE", "off")]).is_err());
    }

    #[test]
    fn accounts() {
        let c = cfg(&[(
            "SSH_KEYS",
            r#"{"Alice": {"token": "t", "secret": "s"}, "bob": "KEY"}"#,
        )])
        .unwrap();
        let a = c.account("alice").unwrap();
        assert!(a.key_text.is_none() && a.token.as_deref() == Some("t"));
        assert_eq!(a.secret_candidates(), vec!["s".to_string()]);
        assert_eq!(c.account("BOB").unwrap().key_text.as_deref(), Some("KEY"));
        assert!(c.bucket_allowed("bob", "anything"));
        let c = cfg(&[
            (
                "SSH_KEYS",
                r#"{"alice": {"key": "K", "buckets": ["Data"]}, "bob": "K"}"#,
            ),
            ("RESTRICT_BUCKETS", "1"),
        ])
        .unwrap();
        assert!(c.bucket_allowed("ALICE", "data"));
        assert!(!c.bucket_allowed("alice", "other"));
        assert!(!c.bucket_allowed("bob", "data"));
        assert!(!c.bucket_allowed("mallory", "data"));
        assert!(cfg(&[("SSH_KEYS", r#"{"x": {"token": "t"}}"#)]).is_err());
    }

    #[test]
    fn public_buckets() {
        let c = cfg(&[(
            "PUBLIC_BUCKETS",
            r#"{"Photos": "alice/photos", "assets": "alice/site@refs/data/assets",
                "docs": {"repo": "bob/docs", "ref": "gh-pages", "list": true}}"#,
        )])
        .unwrap();
        let p = c.public_bucket("photos").unwrap();
        assert_eq!((p.owner.as_str(), p.repo.as_str()), ("alice", "photos"));
        assert_eq!(p.spec, RefSpec::Default);
        assert!(!p.list);
        assert_eq!(
            c.public_bucket("assets").unwrap().spec,
            RefSpec::Ref("refs/data/assets".into())
        );
        let d = c.public_bucket("DOCS").unwrap();
        assert_eq!(d.spec, RefSpec::Ref("refs/heads/gh-pages".into()));
        assert!(d.list);
        assert!(c.public_bucket("nope").is_none());
        assert!(cfg(&[("PUBLIC_BUCKETS", r#"{"x": "no-slash"}"#)]).is_err());
        assert!(cfg(&[("PUBLIC_BUCKETS", r#"{"x": "a/b@bad..ref"}"#)]).is_err());
    }
}
