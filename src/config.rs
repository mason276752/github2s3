//! Worker configuration: settings from environment variables (or the admin
//! panel's overrides), accounts and public buckets from the admin panel.

use crate::error::Result;
use crate::repo::RefSpec;
use crate::{bail, err};
use std::collections::HashMap;

/// A repository an account lists, optionally with its own deploy key.
#[derive(Clone, Debug, Default)]
pub struct BucketSpec {
    pub name: String,
    /// OpenSSH private key used for this repository only (a GitHub deploy
    /// key is bound to one repository).
    pub key_text: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct AccountSpec {
    pub name: String,
    /// OpenSSH private key for every repository without its own deploy key
    /// (e.g. a key on a bot account). Also accepted as the S3 secret.
    pub key_text: Option<String>,
    /// S3 secret access key accepted for every bucket of the account.
    pub secret: Option<String>,
    /// Repositories returned by ListBuckets (git cannot enumerate them),
    /// each with an optional deploy key.
    pub buckets: Vec<BucketSpec>,
    /// GitHub token: git over HTTPS (no SSH crypto in wasm) and raw
    /// downloads from private repositories.
    pub token: Option<String>,
}

impl AccountSpec {
    fn bucket(&self, name: &str) -> Option<&BucketSpec> {
        self.buckets
            .iter()
            .find(|b| b.name.eq_ignore_ascii_case(name))
    }

    /// The S3 secrets accepted for a request to `bucket` (`None`: requests
    /// that address no bucket, such as ListBuckets). A deploy key only
    /// opens its own bucket, never the account's other ones.
    pub fn secret_candidates(&self, bucket: Option<&str>) -> Vec<String> {
        let mut keys: Vec<&str> = self.key_text.iter().map(String::as_str).collect();
        match bucket {
            Some(b) => keys.extend(self.bucket(b).and_then(|b| b.key_text.as_deref())),
            None => keys.extend(self.buckets.iter().filter_map(|b| b.key_text.as_deref())),
        }
        let mut v: Vec<String> = keys
            .into_iter()
            .flat_map(crate::ssh::keys::secret_forms)
            .collect();
        v.extend(self.secret.iter().cloned());
        v
    }

    /// The SSH key for `repo`: its deploy key, else the account's key.
    pub fn key_for(&self, repo: &str) -> Option<&str> {
        self.bucket(repo)
            .and_then(|b| b.key_text.as_deref())
            .or(self.key_text.as_deref())
    }

    pub fn bucket_names(&self) -> Vec<String> {
        self.buckets.iter().map(|b| b.name.clone()).collect()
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

impl PublicBucket {
    /// A public bucket `name` reading `repo` ("owner/repo") at `ref_name`
    /// (a branch or a full ref; `None`: the default branch).
    pub fn new(name: &str, repo: &str, ref_name: Option<&str>, list: bool) -> Result<Self> {
        let bucket = name.trim().to_ascii_lowercase();
        if !valid_repo_part(&bucket) {
            bail!(Config, "public bucket: invalid bucket name '{name}'");
        }
        let (owner, repo_name) = repo
            .trim()
            .split_once('/')
            .filter(|(o, r)| valid_repo_part(o) && valid_repo_part(r))
            .ok_or_else(|| {
                err!(
                    Config,
                    "public bucket '{name}' must map to \"owner/repo\" (got '{repo}')"
                )
            })?;
        let spec = match ref_name.map(str::trim).filter(|r| !r.is_empty()) {
            None => RefSpec::Default,
            Some(r) => {
                let full = if r.starts_with("refs/") {
                    r.to_string()
                } else {
                    format!("refs/heads/{r}")
                };
                crate::refname::validate_ref(&full)
                    .map_err(|e| err!(Config, "public bucket '{name}': {}", e.msg))?;
                RefSpec::Ref(full)
            }
        };
        Ok(PublicBucket {
            name: bucket,
            owner: owner.to_ascii_lowercase(),
            repo: repo_name.to_ascii_lowercase(),
            spec,
            list,
        })
    }
}

impl Config {
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let get = |k: &str| {
            get(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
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
            accounts: HashMap::new(),
            public: HashMap::new(),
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

    /// Set the accounts (access key ids are case-insensitive).
    pub fn with_accounts(mut self, accounts: impl IntoIterator<Item = AccountSpec>) -> Self {
        self.accounts = accounts
            .into_iter()
            .map(|a| (a.name.to_ascii_lowercase(), a))
            .collect();
        self
    }

    pub fn with_public(mut self, public: impl IntoIterator<Item = PublicBucket>) -> Self {
        self.public = public.into_iter().map(|p| (p.name.clone(), p)).collect();
        self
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
            .is_some_and(|a| a.bucket(bucket).is_some())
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

    fn account(
        name: &str,
        key: Option<&str>,
        secret: Option<&str>,
        buckets: &[(&str, Option<&str>)],
    ) -> AccountSpec {
        AccountSpec {
            name: name.into(),
            key_text: key.map(String::from),
            secret: secret.map(String::from),
            buckets: buckets
                .iter()
                .map(|(n, k)| BucketSpec {
                    name: n.to_string(),
                    key_text: k.map(String::from),
                })
                .collect(),
            token: None,
        }
    }

    #[test]
    fn accounts() {
        let c = cfg(&[]).unwrap().with_accounts([
            account("Alice", None, Some("s"), &[]),
            account("bob", Some("KEY"), None, &[]),
        ]);
        let a = c.account("alice").unwrap();
        assert_eq!(a.secret_candidates(None), vec!["s".to_string()]);
        assert_eq!(c.account("BOB").unwrap().key_for("any"), Some("KEY"));
        assert!(c.bucket_allowed("bob", "anything"));
        let c = cfg(&[("RESTRICT_BUCKETS", "1")]).unwrap().with_accounts([
            account("alice", Some("K"), None, &[("Data", None)]),
            account("bob", Some("K"), None, &[]),
        ]);
        assert!(c.bucket_allowed("ALICE", "data"));
        assert!(!c.bucket_allowed("alice", "other"));
        assert!(!c.bucket_allowed("bob", "data"));
        assert!(!c.bucket_allowed("mallory", "data"));
    }

    #[test]
    fn deploy_keys() {
        // One deploy key per repository, an account secret for all of them.
        let a = account(
            "carol",
            None,
            Some("S"),
            &[("one", Some("K1")), ("Two", Some("K2")), ("three", None)],
        );
        assert_eq!(a.key_for("ONE"), Some("K1"));
        assert_eq!(a.key_for("two"), Some("K2"));
        assert_eq!(a.key_for("three"), None);
        let one = a.secret_candidates(Some("one"));
        assert!(one.contains(&"K1".to_string()) && one.contains(&"S".to_string()));
        // A deploy key never opens another bucket.
        assert!(!one.contains(&"K2".to_string()));
        assert!(!a
            .secret_candidates(Some("three"))
            .contains(&"K1".to_string()));
        // Requests without a bucket (ListBuckets) accept any of them.
        let all = a.secret_candidates(None);
        assert!(all.contains(&"K1".to_string()) && all.contains(&"K2".to_string()));
        // An account key reaches the repositories without their own key.
        let b = account(
            "dave",
            Some("AK"),
            None,
            &[("one", Some("K1")), ("two", None)],
        );
        assert_eq!(b.key_for("one"), Some("K1"));
        assert_eq!(b.key_for("two"), Some("AK"));
        assert_eq!(b.key_for("unlisted"), Some("AK"));
        assert!(b.secret_candidates(Some("one")).contains(&"AK".to_string()));
    }

    #[test]
    fn public_buckets() {
        let c = cfg(&[]).unwrap().with_public([
            PublicBucket::new("Photos", "alice/photos", None, false).unwrap(),
            PublicBucket::new("assets", "alice/site", Some("refs/data/assets"), false).unwrap(),
            PublicBucket::new("docs", "bob/docs", Some("gh-pages"), true).unwrap(),
        ]);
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
        assert!(PublicBucket::new("x", "no-slash", None, false).is_err());
        assert!(PublicBucket::new("x", "a/b", Some("bad..ref"), false).is_err());
        assert!(PublicBucket::new("a/b", "a/b", None, false).is_err());
    }
}
