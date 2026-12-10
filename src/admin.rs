//! Admin panel backend.
//!
//! The panel (a static page, e.g. on GitHub Pages) talks to `/__admin/*` on
//! the Worker. Everything it manages lives in one Durable Object
//! ([`OBJECT_NAME`]): the administrator's credentials, sessions, and a
//! [`StoredConfig`]: the accounts (Access Key ID, SSH key, PAT, S3 secret,
//! buckets with their own deploy keys) and public buckets, which exist only
//! here, and settings that replace environment variables of the same name.
//!
//! The first request to `setup` creates the administrator (optionally
//! guarded by `ADMIN_SETUP_TOKEN`). Secrets are write-only: the API never
//! returns a private key, token or S3 secret, only what identifies them.
//!
//! This module is independent of the runtime: storage goes through
//! [`AdminStore`], so the whole API is tested natively.

use crate::config::{AccountSpec, BucketSpec, Config, PublicBucket};
use crate::error::Result;
use crate::s3::{HttpRequest, HttpResponse};
use crate::{bail, err};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;

/// Path prefix of the admin API.
pub const PREFIX: &str = "/__admin/";
/// Name of the Durable Object holding the admin state. Repository objects
/// are named `owner/repo`, so a name without '/' never collides.
pub const OBJECT_NAME: &str = "__github2s3_admin";
/// Response header carrying the configuration version after a change.
pub const H_VERSION: &str = "x-github2s3-config-version";

/// Settings the panel may override (see the README's configuration table).
/// `ADMIN*` stay in the environment so the panel cannot lock itself out.
pub const SETTING_KEYS: &[&str] = &[
    "RESTRICT_BUCKETS",
    "GIT_TRANSPORT",
    "CORS_ALLOW_ORIGIN",
    "S3_VHOST_DOMAIN",
    "DEFAULT_BRANCH_REGIONS",
    "MAX_OBJECT_SIZE",
    "MAX_FETCH_BYTES",
    "HEAD_CACHE_MS",
    "COMMIT_NAME",
    "COMMIT_EMAIL",
    "PACK_COMPRESSION",
    "API_BLOB_MIN_BYTES",
    "RAW_HEAD_MAX",
    "GIT_HTTP_BASE",
    "RAW_BASE_URL",
    "GITHUB_API_BASE",
    "HTTP_REPO_TEMPLATE",
    "REPO_PATH_TEMPLATE",
    "SSH_HOST",
    "SSH_PORT",
    "SSH_USER",
    "SSH_HOST_FINGERPRINTS",
    "SSH_POOL_SIZE",
    "SSH_IDLE_SECS",
    "SSH_KEEPALIVE_SECS",
    "TREE_CACHE_MB",
    "BLOB_CACHE_MB",
    "DO_LOCATION_HINT",
    "DEBUG_HEADERS",
    "BENCH_ENDPOINT",
];

/// PBKDF2-HMAC-SHA256 rounds for new password hashes. Kept modest because
/// it runs in wasm under the Workers CPU limit; online guessing is stopped
/// by the lockout instead, and the same storage holds the (far more
/// valuable) keys and tokens anyway. Stored per hash, so it can be raised.
const PBKDF2_ROUNDS: u32 = 10_000;
const SESSION_MS: u64 = 12 * 3600 * 1000;
const MAX_SESSIONS: usize = 20;
/// Failed attempts after which the panel locks: 30 s, doubling with each
/// further failure, up to `MAX_LOCK_MS`. A successful login resets it.
const FREE_FAILURES: u32 = 5;
const MAX_LOCK_MS: u64 = 15 * 60 * 1000;
const MAX_BODY: usize = 1024 * 1024;

// ------------------------------------------------------------------ storage

/// Key/value storage of the admin Durable Object (synchronous, like its SQLite).
pub trait AdminStore {
    fn get(&self, key: &str) -> Result<Option<String>>;
    fn put(&self, key: &str, value: &str) -> Result<()>;
}

const K_ADMIN: &str = "admin";
const K_CONFIG: &str = "config";
const K_SESSIONS: &str = "sessions";
const K_LOCKOUT: &str = "lockout";

fn load<T: for<'de> Deserialize<'de> + Default>(s: &dyn AdminStore, key: &str) -> Result<T> {
    match s.get(key)? {
        Some(v) => serde_json::from_str(&v).map_err(|e| err!(Internal, "admin store '{key}': {e}")),
        None => Ok(T::default()),
    }
}

fn save<T: Serialize>(s: &dyn AdminStore, key: &str, v: &T) -> Result<()> {
    let text = serde_json::to_string(v).map_err(|e| err!(Internal, "admin store: {e}"))?;
    s.put(key, &text)
}

/// The stored configuration (what the Workers load).
pub fn stored_config(s: &dyn AdminStore) -> Result<StoredConfig> {
    load(s, K_CONFIG)
}

// ------------------------------------------------------------------ configuration

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct StoredAccount {
    /// OpenSSH private key for every repository without its own deploy key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// GitHub personal access token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// S3 secret access key accepted for every bucket of the account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(default)]
    pub buckets: Vec<StoredBucket>,
    /// `key` was generated here: nobody else holds it, so clients cannot sign with it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub key_generated: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// A repository of an account, with its own deploy key if it has one.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(from = "BucketForm")]
pub struct StoredBucket {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The deploy key was generated here (only its public key was handed out).
    #[serde(default, skip_serializing_if = "is_false")]
    pub generated: bool,
}

/// A bucket is stored as an object; a bare name (the first stored format)
/// is still read.
#[derive(Deserialize)]
#[serde(untagged)]
enum BucketForm {
    Name(String),
    Full {
        name: String,
        #[serde(default)]
        key: Option<String>,
        #[serde(default)]
        generated: bool,
    },
}

impl From<BucketForm> for StoredBucket {
    fn from(f: BucketForm) -> Self {
        match f {
            BucketForm::Name(name) => StoredBucket {
                name,
                ..Default::default()
            },
            BucketForm::Full {
                name,
                key,
                generated,
            } => StoredBucket {
                name,
                key,
                generated,
            },
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PublicSpec {
    /// `owner/repo`
    pub repo: String,
    #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
    pub ref_name: Option<String>,
    #[serde(default)]
    pub list: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct StoredConfig {
    /// Incremented by every change; 0 = never configured.
    #[serde(default)]
    pub version: u64,
    #[serde(default)]
    pub accounts: BTreeMap<String, StoredAccount>,
    #[serde(default)]
    pub public_buckets: BTreeMap<String, PublicSpec>,
    #[serde(default)]
    pub settings: BTreeMap<String, String>,
}

impl StoredConfig {
    /// Settings lookup: stored settings replace environment variables.
    pub fn overlay<'a>(
        &'a self,
        env: impl Fn(&str) -> Option<String> + 'a,
    ) -> impl Fn(&str) -> Option<String> + 'a {
        move |k: &str| self.settings.get(k).cloned().or_else(|| env(k))
    }

    /// The Worker configuration: settings over `env`, plus the stored
    /// accounts and public buckets.
    pub fn build(&self, env: impl Fn(&str) -> Option<String>) -> Result<Config> {
        let accounts = self.accounts.iter().map(|(name, a)| AccountSpec {
            name: name.clone(),
            key_text: a.key.clone(),
            secret: a.secret.clone(),
            token: a.token.clone(),
            buckets: a
                .buckets
                .iter()
                .map(|b| BucketSpec {
                    name: b.name.clone(),
                    key_text: b.key.clone(),
                })
                .collect(),
        });
        let public = self
            .public_buckets
            .iter()
            .map(|(name, p)| PublicBucket::new(name, &p.repo, p.ref_name.as_deref(), p.list))
            .collect::<Result<Vec<_>>>()?;
        Ok(Config::from_lookup(self.overlay(env))?
            .with_accounts(accounts)
            .with_public(public))
    }
}

// ------------------------------------------------------------------ passwords and sessions

fn pbkdf2_sha256(password: &[u8], salt: &[u8], rounds: u32) -> [u8; 32] {
    let mac = Hmac::<Sha256>::new_from_slice(password).expect("HMAC takes any key length");
    let mut m = mac.clone();
    m.update(salt);
    m.update(&1u32.to_be_bytes());
    let mut u = m.finalize().into_bytes();
    let mut out = u;
    for _ in 1..rounds.max(1) {
        let mut m = mac.clone();
        m.update(&u);
        u = m.finalize().into_bytes();
        out.iter_mut().zip(u.iter()).for_each(|(o, x)| *o ^= x);
    }
    out.into()
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Credentials {
    username: String,
    salt: String,
    rounds: u32,
    hash: String,
}

impl Credentials {
    fn new(username: &str, password: &str) -> Self {
        let salt = crate::util::random_hex(16);
        let hash = hex::encode(pbkdf2_sha256(
            password.as_bytes(),
            salt.as_bytes(),
            PBKDF2_ROUNDS,
        ));
        Credentials {
            username: username.to_string(),
            salt,
            rounds: PBKDF2_ROUNDS,
            hash,
        }
    }

    fn exists(&self) -> bool {
        !self.username.is_empty() && !self.hash.is_empty()
    }

    /// Constant-time check of both the username and the password.
    fn verify(&self, username: &str, password: &str) -> bool {
        if !self.exists() {
            return false;
        }
        let hash = hex::encode(pbkdf2_sha256(
            password.as_bytes(),
            self.salt.as_bytes(),
            self.rounds,
        ));
        let user_ok = Sha256::digest(username.as_bytes())
            .as_slice()
            .ct_eq(Sha256::digest(self.username.as_bytes()).as_slice());
        let pass_ok = hash.as_bytes().ct_eq(self.hash.as_bytes());
        (user_ok & pass_ok).into()
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Lockout {
    fails: u32,
    until: u64,
}

/// SHA-256 of a session token (hex) → expiry (ms).
type Sessions = BTreeMap<String, u64>;

fn token_id(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

// ------------------------------------------------------------------ HTTP helpers

pub struct ApiError {
    status: u16,
    code: &'static str,
    message: String,
}

type ApiResult = std::result::Result<HttpResponse, ApiError>;

fn fail(status: u16, code: &'static str, message: impl Into<String>) -> ApiError {
    ApiError {
        status,
        code,
        message: message.into(),
    }
}

impl From<crate::Error> for ApiError {
    fn from(e: crate::Error) -> Self {
        match e.kind {
            crate::ErrorKind::Config | crate::ErrorKind::Invalid => {
                fail(400, "InvalidConfig", e.msg)
            }
            _ => fail(500, "InternalError", e.msg),
        }
    }
}

fn json_response(status: u16, v: &Value) -> HttpResponse {
    HttpResponse {
        status,
        headers: vec![
            (
                "content-type".into(),
                "application/json; charset=utf-8".into(),
            ),
            ("cache-control".into(), "no-store".into()),
        ],
        body: v.to_string().into_bytes(),
    }
}

fn body_json<T: for<'de> Deserialize<'de>>(body: &[u8]) -> std::result::Result<T, ApiError> {
    if body.len() > MAX_BODY {
        return Err(fail(413, "TooLarge", "request body too large"));
    }
    serde_json::from_slice(body).map_err(|e| fail(400, "BadRequest", format!("invalid JSON: {e}")))
}

/// Whether a request is for the admin API: under [`PREFIX`] and not an S3
/// request (SigV4 header or presigned URL), so a repository named like the
/// prefix stays reachable with signed requests.
pub fn is_admin_request(req: &HttpRequest) -> bool {
    if !req.path.starts_with(PREFIX) {
        return false;
    }
    let sigv4 = req
        .header("authorization")
        .is_some_and(|a| a.trim_start().starts_with("AWS4-"))
        || crate::util::parse_query(&req.query)
            .iter()
            .any(|(k, _)| k.starts_with("X-Amz-"));
    !sigv4
}

/// How long a Worker may use a loaded configuration before reloading it.
pub fn config_ttl_ms(env: &dyn Fn(&str) -> Option<String>) -> u64 {
    env("ADMIN_CONFIG_TTL_SECS")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(10)
        * 1000
}

/// CORS headers for an admin response (`ADMIN_ORIGINS`, any origin by
/// default: the API authenticates with bearer tokens, never cookies).
pub fn cors_headers(
    env: &dyn Fn(&str) -> Option<String>,
    req: &HttpRequest,
) -> Vec<(String, String)> {
    let allowed = env("ADMIN_ORIGINS").unwrap_or_else(|| "*".into());
    let allow = if allowed.trim() == "*" {
        "*".to_string()
    } else {
        match req.header("origin") {
            Some(o)
                if allowed
                    .split(',')
                    .any(|a| a.trim().trim_end_matches('/') == o) =>
            {
                o.to_string()
            }
            _ => return vec![],
        }
    };
    let mut h = vec![("access-control-allow-origin".to_string(), allow.clone())];
    if allow != "*" {
        h.push(("vary".into(), "Origin".into()));
    }
    if req.method == "OPTIONS" {
        h.push((
            "access-control-allow-methods".into(),
            "GET, POST, PUT, OPTIONS".into(),
        ));
        h.push((
            "access-control-allow-headers".into(),
            "authorization, content-type".into(),
        ));
        h.push(("access-control-max-age".into(), "86400".into()));
    }
    h
}

// ------------------------------------------------------------------ the API

/// Handle one admin API request (inside the admin Durable Object).
pub fn handle(
    store: &dyn AdminStore,
    env: &dyn Fn(&str) -> Option<String>,
    now_ms: u64,
    req: &HttpRequest,
    body: &[u8],
) -> HttpResponse {
    let route = req
        .path
        .strip_prefix(PREFIX)
        .unwrap_or("")
        .trim_end_matches('/');
    let api = Api {
        store,
        env,
        now: now_ms,
        req,
    };
    let result = match (req.method.as_str(), route) {
        ("OPTIONS", _) => Ok(HttpResponse::new(204)),
        ("GET", "status") => api.status(),
        ("POST", "setup") => api.setup(body),
        ("POST", "login") => api.login(body),
        ("POST", "logout") => api.logout(),
        ("GET", "config") => api.authorized().and_then(|_| api.config_view()),
        ("PUT", "config") => api.authorized().and_then(|_| api.config_update(body)),
        ("POST", "password") => api.authorized().and_then(|c| api.change_password(&c, body)),
        (_, "status" | "setup" | "login" | "logout" | "config" | "password") => {
            Err(fail(405, "MethodNotAllowed", "method not allowed"))
        }
        _ => Err(fail(404, "NotFound", "no such admin endpoint")),
    };
    match result {
        Ok(r) => r,
        Err(e) => {
            let mut r = json_response(e.status, &json!({"error": e.message, "code": e.code}));
            if e.status == 429 {
                r.headers.push(("retry-after".into(), "60".into()));
            }
            r
        }
    }
}

struct Api<'a> {
    store: &'a dyn AdminStore,
    env: &'a dyn Fn(&str) -> Option<String>,
    now: u64,
    req: &'a HttpRequest,
}

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
    #[serde(default)]
    setup_token: Option<String>,
}

#[derive(Deserialize)]
struct PasswordBody {
    current_password: String,
    #[serde(default)]
    username: Option<String>,
    password: String,
}

#[derive(Deserialize)]
struct AccountUpdate {
    /// Keep unchanged secrets from this account (a rename); default: the same name.
    #[serde(default)]
    from: Option<String>,
    /// For `key`, `token` and `secret`: absent or null keeps the current
    /// value, "" removes it, anything else replaces it.
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    buckets: Vec<BucketUpdate>,
    /// Generate a new account key here (replaces `key`).
    #[serde(default)]
    generate_key: bool,
}

/// A bucket in an update: a name, or `{"name", "key", "generate"}` where
/// `key` follows the same rule as the account's secrets (absent or null
/// keeps the deploy key the bucket of that name had, "" removes it, anything
/// else sets it), and `generate: true` makes a new deploy key here.
#[derive(Deserialize)]
#[serde(untagged)]
enum BucketUpdate {
    Name(String),
    Full {
        name: String,
        #[serde(default)]
        key: Option<String>,
        #[serde(default)]
        generate: bool,
    },
}

#[derive(Deserialize)]
struct ConfigUpdate {
    /// The version the change was made against (optimistic concurrency).
    version: u64,
    #[serde(default)]
    accounts: BTreeMap<String, AccountUpdate>,
    #[serde(default)]
    public_buckets: BTreeMap<String, PublicSpec>,
    #[serde(default)]
    settings: BTreeMap<String, String>,
}

fn valid_name(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn check_credentials(username: &str, password: &str) -> std::result::Result<(), ApiError> {
    if username.trim().is_empty() || username.len() > 64 || username.chars().any(char::is_control) {
        return Err(fail(
            400,
            "InvalidUsername",
            "the username must be 1-64 characters, without control characters",
        ));
    }
    if username.trim() != username {
        return Err(fail(
            400,
            "InvalidUsername",
            "the username cannot start or end with spaces",
        ));
    }
    if password.chars().count() < 8 || password.len() > 256 {
        return Err(fail(
            400,
            "WeakPassword",
            "the password must be 8-256 characters",
        ));
    }
    Ok(())
}

/// A short, non-secret hint of a token: its first and last characters.
fn hint(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= 12 {
        return "…".into();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

/// What identifies a stored private key: never the key itself.
fn key_view(text: &str, generated: bool) -> Value {
    match crate::ssh::keys::parse_private_key(text) {
        Ok(k) => {
            let public = k.public_key();
            json!({
                "set": true,
                "generated": generated,
                "algorithm": public.algorithm().as_str(),
                "fingerprint": public.fingerprint(ssh_key::HashAlg::Sha256).to_string(),
                "public_key": public.to_openssh().ok(),
            })
        }
        Err(e) => json!({"set": true, "generated": generated, "error": e.msg}),
    }
}

/// A new Ed25519 private key (OpenSSH format), generated in the Worker: the
/// private half is stored and never handed out, only its public key.
pub fn generate_key(comment: &str) -> Result<String> {
    use ssh_key::private::{Ed25519Keypair, KeypairData};
    let mut seed = [0u8; 32];
    crate::util::fill_random(&mut seed)?;
    let pair = Ed25519Keypair::from_seed(&seed);
    seed.fill(0);
    let key = ssh_key::PrivateKey::new(KeypairData::Ed25519(pair), comment)
        .map_err(|e| err!(Internal, "generating a key: {e}"))?;
    let pem = key
        .to_openssh(ssh_key::LineEnding::LF)
        .map_err(|e| err!(Internal, "generating a key: {e}"))?;
    Ok(pem.trim().to_string())
}

/// A key generated by a configuration change, for the response.
struct Generated {
    account: String,
    bucket: Option<String>,
    key: String,
}

impl Api<'_> {
    fn credentials(&self) -> Result<Credentials> {
        load(self.store, K_ADMIN)
    }

    fn setup_token(&self) -> Option<String> {
        (self.env)("ADMIN_SETUP_TOKEN")
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
    }

    fn status(&self) -> ApiResult {
        let creds = self.credentials()?;
        Ok(json_response(
            200,
            &json!({
                "setup_required": !creds.exists(),
                "setup_token_required": self.setup_token().is_some(),
            }),
        ))
    }

    /// Fails while the panel is locked after repeated failed logins.
    fn check_lockout(&self) -> std::result::Result<(), ApiError> {
        let l: Lockout = load(self.store, K_LOCKOUT)?;
        if l.until > self.now {
            let secs = (l.until - self.now).div_ceil(1000);
            return Err(fail(
                429,
                "LockedOut",
                format!("too many failed attempts; try again in {secs} s"),
            ));
        }
        Ok(())
    }

    fn record_failure(&self) -> Result<()> {
        let mut l: Lockout = load(self.store, K_LOCKOUT)?;
        l.fails += 1;
        if l.fails >= FREE_FAILURES {
            let exp = (l.fails - FREE_FAILURES).min(10);
            l.until = self.now + (30_000u64 << exp).min(MAX_LOCK_MS);
        }
        save(self.store, K_LOCKOUT, &l)
    }

    fn new_session(&self, username: &str, revoke_others: bool) -> ApiResult {
        let mut sessions: Sessions = if revoke_others {
            Sessions::new()
        } else {
            load(self.store, K_SESSIONS)?
        };
        sessions.retain(|_, exp| *exp > self.now);
        while sessions.len() >= MAX_SESSIONS {
            // Drop the session closest to expiry.
            let oldest = sessions
                .iter()
                .min_by_key(|(_, e)| **e)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => sessions.remove(&k),
                None => break,
            };
        }
        let token = crate::util::random_hex(32);
        let expires = self.now + SESSION_MS;
        sessions.insert(token_id(&token), expires);
        save(self.store, K_SESSIONS, &sessions)?;
        save(self.store, K_LOCKOUT, &Lockout::default())?;
        Ok(json_response(
            200,
            &json!({"token": token, "expires": expires, "username": username}),
        ))
    }

    fn bearer(&self) -> Option<&str> {
        let a = self.req.header("authorization")?.trim();
        let (scheme, token) = a.split_once(' ')?;
        scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
    }

    /// The administrator's credentials, if the request carries a live session.
    fn authorized(&self) -> std::result::Result<Credentials, ApiError> {
        let denied = || {
            fail(
                401,
                "Unauthorized",
                "not signed in or the session has expired",
            )
        };
        let token = self.bearer().ok_or_else(denied)?;
        let sessions: Sessions = load(self.store, K_SESSIONS)?;
        match sessions.get(&token_id(token)) {
            Some(exp) if *exp > self.now => {}
            _ => return Err(denied()),
        }
        let creds = self.credentials()?;
        if !creds.exists() {
            return Err(denied());
        }
        Ok(creds)
    }

    fn setup(&self, body: &[u8]) -> ApiResult {
        let b: LoginBody = body_json(body)?;
        self.check_lockout()?;
        let existing = self.credentials()?;
        // With ADMIN_SETUP_TOKEN, setup needs it, and its holder may also
        // reset forgotten credentials (the stored configuration is kept).
        match self.setup_token() {
            Some(expected) => {
                let given = b.setup_token.as_deref().unwrap_or("").trim();
                if !bool::from(given.as_bytes().ct_eq(expected.as_bytes())) {
                    self.record_failure()?;
                    return Err(fail(403, "BadSetupToken", "the setup token is wrong"));
                }
            }
            None if existing.exists() => {
                return Err(fail(
                    409,
                    "AlreadySetUp",
                    "the administrator account already exists",
                ));
            }
            None => {}
        }
        check_credentials(&b.username, &b.password)?;
        save(
            self.store,
            K_ADMIN,
            &Credentials::new(&b.username, &b.password),
        )?;
        self.new_session(&b.username, true)
    }

    fn login(&self, body: &[u8]) -> ApiResult {
        let b: LoginBody = body_json(body)?;
        self.check_lockout()?;
        let creds = self.credentials()?;
        if !creds.exists() {
            return Err(fail(
                409,
                "SetupRequired",
                "no administrator yet: run the first-time setup",
            ));
        }
        if !creds.verify(&b.username, &b.password) {
            self.record_failure()?;
            return Err(fail(401, "BadCredentials", "wrong username or password"));
        }
        self.new_session(&creds.username, false)
    }

    fn logout(&self) -> ApiResult {
        if let Some(token) = self.bearer() {
            let mut sessions: Sessions = load(self.store, K_SESSIONS)?;
            if sessions.remove(&token_id(token)).is_some() {
                save(self.store, K_SESSIONS, &sessions)?;
            }
        }
        Ok(HttpResponse::new(204))
    }

    fn change_password(&self, creds: &Credentials, body: &[u8]) -> ApiResult {
        let b: PasswordBody = body_json(body)?;
        self.check_lockout()?;
        if !creds.verify(&creds.username, &b.current_password) {
            self.record_failure()?;
            return Err(fail(403, "BadCredentials", "the current password is wrong"));
        }
        let username = b
            .username
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| creds.username.clone());
        check_credentials(&username, &b.password)?;
        save(
            self.store,
            K_ADMIN,
            &Credentials::new(&username, &b.password),
        )?;
        // Every other session ends; the caller gets a new one.
        self.new_session(&username, true)
    }

    fn config_view(&self) -> ApiResult {
        let stored = stored_config(self.store)?;
        let creds = self.credentials()?;
        let env = self.env;
        let accounts: Map<String, Value> = stored
            .accounts
            .iter()
            .map(|(name, a)| {
                (
                    name.clone(),
                    json!({
                        "key": a.key.as_deref().map(|k| key_view(k, a.key_generated)),
                        "token": a.token.as_deref().map(|t| json!({"set": true, "hint": hint(t)})),
                        "secret": a.secret.as_ref().map(|_| json!({"set": true})),
                        "buckets": a.buckets.iter().map(|b| json!({
                            "name": b.name,
                            "key": b.key.as_deref().map(|k| key_view(k, b.generated)),
                        })).collect::<Vec<_>>(),
                    }),
                )
            })
            .collect();
        let env_settings: Map<String, Value> = SETTING_KEYS
            .iter()
            .filter_map(|k| env(k).map(|v| (k.to_string(), Value::String(v))))
            .collect();
        let effective = stored.build(env);
        Ok(json_response(
            200,
            &json!({
                "version": stored.version,
                "accounts": accounts,
                "public_buckets": stored.public_buckets,
                "settings": stored.settings,
                "setting_keys": SETTING_KEYS,
                "env": {"settings": env_settings},
                "error": effective.err().map(|e| e.msg),
                "username": creds.username,
            }),
        ))
    }

    fn config_update(&self, body: &[u8]) -> ApiResult {
        let u: ConfigUpdate = body_json(body)?;
        let current = stored_config(self.store)?;
        if u.version != current.version {
            return Err(fail(
                409,
                "VersionConflict",
                format!(
                    "the configuration changed in the meantime (version {} → {}); reload and try again",
                    u.version, current.version
                ),
            ));
        }
        let (mut next, generated) = apply_update(&current, u)?;
        next.build(self.env)?;
        next.version = current.version + 1;
        save(self.store, K_CONFIG, &next)?;
        let mut r = self.config_view()?;
        if !generated.is_empty() {
            // The public halves of the keys made by this change, to add on GitHub.
            let mut v: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
            v["generated"] = generated
                .iter()
                .map(|g| {
                    let mut k = key_view(&g.key, true);
                    k["account"] = json!(g.account);
                    k["bucket"] = json!(g.bucket);
                    k
                })
                .collect();
            r.body = v.to_string().into_bytes();
        }
        r.headers.push((H_VERSION.into(), next.version.to_string()));
        Ok(r)
    }
}

/// Apply a configuration change: validate names, keep or replace secrets.
/// Apply a configuration change: validate names, keep, replace or generate
/// keys and secrets. Returns the new configuration and the keys generated.
fn apply_update(current: &StoredConfig, u: ConfigUpdate) -> Result<(StoredConfig, Vec<Generated>)> {
    let mut next = StoredConfig {
        version: current.version,
        ..Default::default()
    };
    let mut generated = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (name, a) in u.accounts {
        let name = name.trim().to_string();
        if !valid_name(&name, 39) {
            bail!(
                Invalid,
                "'{name}' is not a valid GitHub user or organization name"
            );
        }
        if !seen.insert(name.to_ascii_lowercase()) {
            bail!(Invalid, "account '{name}' is listed twice");
        }
        let from = a.from.as_deref().unwrap_or(&name);
        let old = current
            .accounts
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(from))
            .map(|(_, v)| v.clone());
        if a.from.is_some() && old.is_none() {
            bail!(
                Invalid,
                "account '{from}' (renamed to '{name}') does not exist"
            );
        }
        let old = old.unwrap_or_default();
        let pick = |new: Option<String>, old: Option<String>| match new {
            None => old,
            Some(v) if v.trim().is_empty() => None,
            Some(v) => Some(v),
        };
        let check_key = |k: Option<String>, what: &str| -> Result<Option<String>> {
            let k = k.map(|k| k.trim().replace("\r\n", "\n"));
            if let Some(k) = &k {
                crate::ssh::keys::parse_private_key(k)
                    .map_err(|e| err!(Invalid, "account '{name}', {what}: {}", e.msg))?;
            }
            Ok(k)
        };
        // A key is "generated" when it was made here; replacing it with an
        // uploaded one clears that, keeping it keeps it.
        let (key, key_generated) = if a.generate_key {
            let k = generate_key(&format!("github2s3 {name}"))?;
            generated.push(Generated {
                account: name.clone(),
                bucket: None,
                key: k.clone(),
            });
            (Some(k), true)
        } else {
            let uploaded = a.key.is_some();
            let k = check_key(pick(a.key, old.key), "SSH key")?;
            let gen = k.is_some() && !uploaded && old.key_generated;
            (k, gen)
        };
        let token = pick(a.token, old.token).map(|t| t.trim().to_string());
        let secret = pick(a.secret, old.secret);
        let mut buckets: Vec<StoredBucket> = Vec::new();
        for b in a.buckets {
            let (bname, bkey, gen) = match b {
                BucketUpdate::Name(n) => (n, None, false),
                BucketUpdate::Full {
                    name,
                    key,
                    generate,
                } => (name, key, generate),
            };
            let bname = bname.trim().to_string();
            if bname.is_empty() {
                continue;
            }
            if !valid_name(&bname, 100) {
                bail!(
                    Invalid,
                    "account '{name}': '{bname}' is not a valid repository name"
                );
            }
            if buckets.iter().any(|x| x.name.eq_ignore_ascii_case(&bname)) {
                bail!(
                    Invalid,
                    "account '{name}': bucket '{bname}' is listed twice"
                );
            }
            let old_bucket = old
                .buckets
                .iter()
                .find(|x| x.name.eq_ignore_ascii_case(&bname));
            let (key, was_generated) = if gen {
                let k = generate_key(&format!("github2s3 {name}/{bname}"))?;
                generated.push(Generated {
                    account: name.clone(),
                    bucket: Some(bname.clone()),
                    key: k.clone(),
                });
                (Some(k), true)
            } else {
                let uploaded = bkey.is_some();
                let what = format!("deploy key of '{bname}'");
                let k = check_key(pick(bkey, old_bucket.and_then(|x| x.key.clone())), &what)?;
                let g = k.is_some() && !uploaded && old_bucket.is_some_and(|x| x.generated);
                (k, g)
            };
            buckets.push(StoredBucket {
                name: bname,
                key,
                generated: was_generated,
            });
        }
        // Clients need something to sign with that they hold (a key generated
        // here never leaves the server), and every listed repository a way in.
        let held_key = (key.is_some() && !key_generated)
            || buckets.iter().any(|b| b.key.is_some() && !b.generated);
        if secret.is_none() && !held_key {
            bail!(
                Invalid,
                "account '{name}' needs a secret access key, or an SSH key you hold: clients sign with one of them (keys generated here never leave the server)"
            );
        }
        if key.is_none() && token.is_none() {
            if let Some(b) = buckets.iter().find(|b| b.key.is_none()) {
                bail!(
                    Invalid,
                    "account '{name}': bucket '{}' needs a deploy key (or the account an SSH key or a token)",
                    b.name
                );
            }
            if buckets.is_empty() {
                bail!(
                    Invalid,
                    "account '{name}' needs an SSH key, a token or buckets with deploy keys"
                );
            }
        }
        next.accounts.insert(
            name,
            StoredAccount {
                key,
                token,
                secret,
                buckets,
                key_generated,
            },
        );
    }
    for (name, p) in u.public_buckets {
        let name = name.trim().to_ascii_lowercase();
        if PREFIX.trim_matches('/') == name {
            bail!(Invalid, "'{name}' is reserved for the admin panel");
        }
        let spec = PublicSpec {
            repo: p.repo.trim().to_string(),
            ref_name: p
                .ref_name
                .map(|r| r.trim().to_string())
                .filter(|r| !r.is_empty()),
            list: p.list,
        };
        next.public_buckets.insert(name, spec);
    }
    for (k, v) in u.settings {
        if !SETTING_KEYS.contains(&k.as_str()) {
            bail!(Invalid, "'{k}' cannot be set from the admin panel");
        }
        let v = v.trim();
        if !v.is_empty() {
            next.settings.insert(k, v.to_string());
        }
    }
    Ok((next, generated))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    #[derive(Default)]
    struct Mem(RefCell<HashMap<String, String>>);

    impl AdminStore for Mem {
        fn get(&self, key: &str) -> Result<Option<String>> {
            Ok(self.0.borrow().get(key).cloned())
        }
        fn put(&self, key: &str, value: &str) -> Result<()> {
            self.0.borrow_mut().insert(key.into(), value.into());
            Ok(())
        }
    }

    const ED25519: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBdTtFier3IpOgWeOEF+nlC6UPvLuFso9Ufm9SfHVtBxAAAAJgKlq31Cpat
9QAAAAtzc2gtZWQyNTUxOQAAACBdTtFier3IpOgWeOEF+nlC6UPvLuFso9Ufm9SfHVtBxA
AAAEBEHUzLtfvp+0ujv93kE/IHp2DxspKHhvgx2vCX5QQlWl1O0WJ6vcik6BZ44QX6eULp
Q+8u4Wyj1R+b1J8dW0HEAAAADnRlc3RAZ2l0aHViMnMzAQIDBAUGBw==
-----END OPENSSH PRIVATE KEY-----";

    struct T {
        store: Mem,
        env: HashMap<String, String>,
        now: u64,
    }

    impl T {
        fn new(env: &[(&str, &str)]) -> Self {
            T {
                store: Mem::default(),
                env: env
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                now: 1_000_000,
            }
        }
        fn call(
            &self,
            method: &str,
            route: &str,
            token: Option<&str>,
            body: Value,
        ) -> (u16, Value) {
            let mut headers = vec![];
            if let Some(t) = token {
                headers.push(("authorization".to_string(), format!("Bearer {t}")));
            }
            let req = HttpRequest {
                method: method.into(),
                path: format!("{PREFIX}{route}"),
                query: String::new(),
                host: "x".into(),
                headers,
            };
            let env = |k: &str| self.env.get(k).cloned();
            let body = if body.is_null() {
                vec![]
            } else {
                body.to_string().into_bytes()
            };
            let r = handle(&self.store, &env, self.now, &req, &body);
            let v = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
            (r.status, v)
        }
        fn login(&self, user: &str, pass: &str) -> (u16, Value) {
            self.call(
                "POST",
                "login",
                None,
                json!({"username": user, "password": pass}),
            )
        }
    }

    #[test]
    fn pbkdf2_vector() {
        // RFC 7914 §11 (PBKDF2-HMAC-SHA256, c = 1).
        let out = pbkdf2_sha256(b"passwd", b"salt", 1);
        assert_eq!(
            hex::encode(out),
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
        );
    }

    #[test]
    fn setup_login_and_sessions() {
        let t = T::new(&[]);
        let (s, v) = t.call("GET", "status", None, Value::Null);
        assert_eq!((s, v["setup_required"].as_bool()), (200, Some(true)));
        assert_eq!(t.login("admin", "password1").0, 409);
        assert_eq!(t.call("GET", "config", None, Value::Null).0, 401);
        // Weak passwords are refused.
        let (s, _) = t.call(
            "POST",
            "setup",
            None,
            json!({"username": "admin", "password": "short"}),
        );
        assert_eq!(s, 400);
        let (s, v) = t.call(
            "POST",
            "setup",
            None,
            json!({"username": "admin", "password": "password1"}),
        );
        assert_eq!(s, 200);
        let token = v["token"].as_str().unwrap().to_string();
        // Only once.
        let (s, _) = t.call(
            "POST",
            "setup",
            None,
            json!({"username": "evil", "password": "password2"}),
        );
        assert_eq!(s, 409);
        assert_eq!(
            t.call("GET", "status", None, Value::Null).1["setup_required"],
            false
        );
        assert_eq!(t.call("GET", "config", Some(&token), Value::Null).0, 200);
        assert_eq!(t.call("GET", "config", Some("nope"), Value::Null).0, 401);
        assert_eq!(t.login("admin", "wrong-pass").0, 401);
        assert_eq!(t.login("Admin", "password1").0, 401);
        let (s, v) = t.login("admin", "password1");
        assert_eq!(s, 200);
        let t2 = v["token"].as_str().unwrap().to_string();
        assert_eq!(t.call("POST", "logout", Some(&t2), Value::Null).0, 204);
        assert_eq!(t.call("GET", "config", Some(&t2), Value::Null).0, 401);
        assert_eq!(t.call("GET", "config", Some(&token), Value::Null).0, 200);
        // Sessions expire.
        let later = T {
            now: t.now + SESSION_MS + 1,
            env: HashMap::new(),
            store: t.store,
        };
        assert_eq!(
            later.call("GET", "config", Some(&token), Value::Null).0,
            401
        );
    }

    #[test]
    fn lockout_after_failures() {
        let mut t = T::new(&[]);
        t.call(
            "POST",
            "setup",
            None,
            json!({"username": "admin", "password": "password1"}),
        );
        for _ in 0..FREE_FAILURES {
            assert_eq!(t.login("admin", "bad-password").0, 401);
        }
        // Locked: even the right password is refused for now.
        assert_eq!(t.login("admin", "password1").0, 429);
        t.now += 31_000;
        assert_eq!(t.login("admin", "password1").0, 200);
        // A success resets the counter.
        assert_eq!(t.login("admin", "bad-password").0, 401);
        assert_eq!(t.login("admin", "password1").0, 200);
    }

    #[test]
    fn setup_token_guards_setup_and_reset() {
        let t = T::new(&[("ADMIN_SETUP_TOKEN", "s3cr3t")]);
        assert_eq!(
            t.call("GET", "status", None, Value::Null).1["setup_token_required"],
            true
        );
        let body =
            |tok: &str, pw: &str| json!({"username": "root", "password": pw, "setup_token": tok});
        assert_eq!(
            t.call("POST", "setup", None, body("wrong", "password1")).0,
            403
        );
        assert_eq!(
            t.call("POST", "setup", None, body("s3cr3t", "password1")).0,
            200
        );
        // The token holder can reset a forgotten password.
        assert_eq!(
            t.call("POST", "setup", None, body("s3cr3t", "password2")).0,
            200
        );
        assert_eq!(t.login("root", "password1").0, 401);
        assert_eq!(t.login("root", "password2").0, 200);
    }

    #[test]
    fn change_password_revokes_sessions() {
        let t = T::new(&[]);
        let (_, v) = t.call(
            "POST",
            "setup",
            None,
            json!({"username": "admin", "password": "password1"}),
        );
        let old = v["token"].as_str().unwrap().to_string();
        let bad = json!({"current_password": "nope-nope", "password": "password2"});
        assert_eq!(t.call("POST", "password", Some(&old), bad).0, 403);
        let good =
            json!({"current_password": "password1", "username": "boss", "password": "password2"});
        let (s, v) = t.call("POST", "password", Some(&old), good);
        assert_eq!(s, 200);
        let new = v["token"].as_str().unwrap().to_string();
        assert_eq!(t.call("GET", "config", Some(&old), Value::Null).0, 401);
        assert_eq!(
            t.call("GET", "config", Some(&new), Value::Null).1["username"],
            "boss"
        );
        assert_eq!(t.login("boss", "password2").0, 200);
    }

    #[test]
    fn config_updates() {
        let t = T::new(&[
            ("COMMIT_NAME", "env-bot"),
            ("SSH_KEYS", r#"{"ignored": "KEY"}"#),
        ]);
        let (_, v) = t.call(
            "POST",
            "setup",
            None,
            json!({"username": "admin", "password": "password1"}),
        );
        let tok = v["token"].as_str().unwrap().to_string();
        let put = |body: Value| t.call("PUT", "config", Some(&tok), body);
        let accounts = |a: Value| put(json!({"version": 0, "accounts": a})).0;

        // Clients need something to sign with; every bucket a way into GitHub.
        assert_eq!(accounts(json!({"alice": {"token": "ghp_x"}})), 400);
        assert_eq!(
            accounts(json!({"alice": {"secret": "s", "buckets": ["data"]}})),
            400
        );
        assert_eq!(accounts(json!({"alice": {"secret": "s"}})), 400);
        // Bad keys, names and settings are refused.
        assert_eq!(accounts(json!({"alice": {"key": "junk"}})), 400);
        assert_eq!(
            accounts(json!({"alice": {"buckets": [{"name": "data", "key": "junk"}]}})),
            400
        );
        assert_eq!(accounts(json!({"a/b": {"key": ED25519}})), 400);
        assert_eq!(
            accounts(json!({"alice": {"key": ED25519, "buckets": ["x", "X"]}})),
            400
        );
        assert_eq!(
            put(json!({"version": 0, "settings": {"ADMIN": "off"}})).0,
            400
        );
        assert_eq!(
            put(json!({"version": 0, "settings": {"GIT_TRANSPORT": "carrier-pigeon"}})).0,
            400
        );
        assert_eq!(
            put(json!({"version": 0, "public_buckets": {"p": {"repo": "no-slash"}}})).0,
            400
        );

        let (s, v) = put(json!({
            "version": 0,
            "accounts": {
                "alice": {"key": ED25519, "token": "github_pat_0123456789abcdef", "buckets": ["data", " more ", ""]},
                "carol": {"token": "ghp_carol_token_xyz", "secret": "carol-secret", "buckets": ["store"]},
                // Deploy keys only: one per repository, nothing account-wide.
                "erin": {"buckets": [{"name": "one", "key": ED25519}]},
            },
            "public_buckets": {"Photos": {"repo": "alice/photos", "ref": "gh-pages", "list": true}},
            "settings": {"RESTRICT_BUCKETS": "1", "HEAD_CACHE_MS": " "},
        }));
        assert_eq!(s, 200, "{v}");
        assert_eq!(v["version"], 1);
        // Secrets never come back; what identifies them does.
        let text = v.to_string();
        assert!(
            !text.contains("carol-secret")
                && !text.contains("0123456789abcdef")
                && !text.contains("b3BlbnNz")
        );
        assert_eq!(v["accounts"]["alice"]["key"]["algorithm"], "ssh-ed25519");
        assert!(v["accounts"]["alice"]["key"]["public_key"]
            .as_str()
            .unwrap()
            .starts_with("ssh-ed25519 AAAA"));
        assert_eq!(v["accounts"]["alice"]["token"]["hint"], "gith…cdef");
        assert_eq!(
            v["accounts"]["alice"]["buckets"],
            json!([{"name": "data", "key": null}, {"name": "more", "key": null}])
        );
        assert_eq!(
            v["accounts"]["erin"]["buckets"][0]["key"]["algorithm"],
            "ssh-ed25519"
        );
        assert_eq!(v["settings"], json!({"RESTRICT_BUCKETS": "1"}));
        assert_eq!(v["env"], json!({"settings": {"COMMIT_NAME": "env-bot"}}));
        assert!(v["error"].is_null());

        // A stale version is refused.
        assert_eq!(put(json!({"version": 0})).0, 409);

        // The Worker configuration: stored accounts only (SSH_KEYS is not read).
        let stored = stored_config(&t.store).unwrap();
        let env = |k: &str| t.env.get(k).cloned();
        let cfg = stored.build(env).unwrap();
        assert!(cfg.account("ignored").is_none());
        let carol = cfg.account("CAROL").unwrap();
        assert_eq!(carol.secret.as_deref(), Some("carol-secret"));
        assert_eq!(carol.bucket_names(), vec!["store".to_string()]);
        assert!(cfg.restrict_buckets && cfg.commit_name == "env-bot");
        assert!(cfg.bucket_allowed("alice", "more") && !cfg.bucket_allowed("alice", "other"));
        assert!(cfg.public_bucket("photos").unwrap().list);
        let erin = cfg.account("erin").unwrap();
        assert!(erin.key_for("one").is_some() && erin.key_for("two").is_none());

        // Unchanged secrets and deploy keys are kept (null / absent), ""
        // removes one, `from` renames.
        let (s, v) = put(json!({
            "version": 1,
            "accounts": {
                "alice2": {"from": "alice", "token": "", "buckets": ["data"]},
                "carol": {"secret": null, "buckets": []},
                "erin": {"buckets": ["one", {"name": "two", "key": ED25519}]},
            },
        }));
        assert_eq!(s, 200, "{v}");
        let stored = stored_config(&t.store).unwrap();
        assert_eq!(stored.version, 2);
        let a = &stored.accounts["alice2"];
        assert!(a.key.is_some() && a.token.is_none());
        assert_eq!(
            stored.accounts["carol"].secret.as_deref(),
            Some("carol-secret")
        );
        assert!(!stored.accounts.contains_key("alice"));
        assert!(stored.settings.is_empty() && stored.public_buckets.is_empty());
        let e = &stored.accounts["erin"].buckets;
        assert!(e[0].key.is_some() && e[1].key.is_some());
        // Removing the only way into a bucket is refused.
        assert_eq!(
            put(json!({"version": 2, "accounts": {"alice2": {"key": ""}}})).0,
            400
        );
        assert_eq!(
            put(json!({"version": 2, "accounts": {"erin": {"buckets": [{"name": "one", "key": ""}, "two"]}}})).0,
            400
        );
    }

    #[test]
    fn generated_keys() {
        let t = T::new(&[]);
        let (_, v) = t.call(
            "POST",
            "setup",
            None,
            json!({"username": "admin", "password": "password1"}),
        );
        let tok = v["token"].as_str().unwrap().to_string();
        let put = |body: Value| t.call("PUT", "config", Some(&tok), body);

        // Nobody holds a generated key: without a secret, clients could not sign.
        let (s, v) = put(json!({"version": 0, "accounts": {
            "erin": {"buckets": [{"name": "one", "generate": true}]}}}));
        assert_eq!(s, 400, "{v}");

        let (s, v) = put(json!({"version": 0, "accounts": {"erin": {
            "secret": "s", "generate_key": true,
            "buckets": [{"name": "one", "generate": true}, "two"]}}}));
        assert_eq!(s, 200, "{v}");
        // The response hands out the public halves only.
        assert!(!v.to_string().contains("PRIVATE KEY"));
        let g = v["generated"].as_array().unwrap();
        assert_eq!(g.len(), 2);
        assert_eq!(
            (&g[0]["account"], &g[0]["bucket"]),
            (&json!("erin"), &Value::Null)
        );
        assert_eq!(g[1]["bucket"], "one");
        let deploy_pub = g[1]["public_key"].as_str().unwrap().to_string();
        assert!(
            deploy_pub.starts_with("ssh-ed25519 AAAA")
                && deploy_pub.ends_with("github2s3 erin/one")
        );
        let erin = &v["accounts"]["erin"];
        assert_eq!(erin["key"]["generated"], true);
        assert_eq!(erin["buckets"][0]["key"]["generated"], true);
        assert_eq!(erin["buckets"][0]["key"]["public_key"], deploy_pub.as_str());

        // The stored private key is a usable OpenSSH key matching that public key.
        let stored = stored_config(&t.store).unwrap();
        let one = stored.accounts["erin"].buckets[0].key.clone().unwrap();
        let parsed = crate::ssh::keys::parse_private_key(&one).unwrap();
        assert_eq!(parsed.public_key().to_openssh().unwrap(), deploy_pub);
        let cfg = stored.build(|_| None).unwrap();
        let a = cfg.account("erin").unwrap();
        assert_eq!(a.key_for("one"), Some(one.as_str()));
        assert_eq!(a.key_for("two"), stored.accounts["erin"].key.as_deref());

        // Kept (with its flag) by later saves, never regenerated by them.
        let (s, v) =
            put(json!({"version": 1, "accounts": {"erin": {"buckets": [{"name": "one"}, "two"]}}}));
        assert_eq!(s, 200, "{v}");
        assert!(v.get("generated").is_none());
        let stored = stored_config(&t.store).unwrap();
        let b = &stored.accounts["erin"].buckets[0];
        assert!(b.generated && b.key.as_deref() == Some(one.as_str()));
        assert!(stored.accounts["erin"].key_generated);

        // Regenerating makes a new key; uploading one clears the flag.
        let (_, v) = put(json!({"version": 2, "accounts": {"erin": {"secret": null,
            "buckets": [{"name": "one", "generate": true}, "two"]}}}));
        assert_ne!(v["generated"][0]["public_key"], deploy_pub.as_str());
        let (s, v) = put(
            json!({"version": 3, "accounts": {"erin": {"buckets": [{"name": "one", "key": ED25519}, "two"]}}}),
        );
        assert_eq!(s, 200, "{v}");
        let stored = stored_config(&t.store).unwrap();
        assert!(!stored.accounts["erin"].buckets[0].generated);
        // With an uploaded key to sign with, the secret is no longer required.
        let (s, v) = put(json!({"version": 4, "accounts": {"erin": {"secret": "",
            "buckets": [{"name": "one"}, "two"]}}}));
        assert_eq!(s, 200, "{v}");
    }

    #[test]
    fn reads_the_first_stored_format() {
        let old =
            r#"{"version": 3, "accounts": {"bob": {"key": "K", "buckets": ["data", "more"]}}}"#;
        let c: StoredConfig = serde_json::from_str(old).unwrap();
        let b = &c.accounts["bob"].buckets;
        assert_eq!((b[0].name.as_str(), b[0].key.as_deref()), ("data", None));
        assert_eq!(b[1].name, "more");
        let again: StoredConfig =
            serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
        assert_eq!(again, c);
    }

    #[test]
    fn admin_routing_and_cors() {
        let req = |path: &str, auth: Option<&str>, query: &str| HttpRequest {
            method: "GET".into(),
            path: path.into(),
            query: query.into(),
            host: "x".into(),
            headers: auth
                .map(|a| vec![("authorization".to_string(), a.to_string())])
                .unwrap_or_default(),
        };
        assert!(is_admin_request(&req("/__admin/status", None, "")));
        assert!(is_admin_request(&req(
            "/__admin/config",
            Some("Bearer abc"),
            ""
        )));
        assert!(!is_admin_request(&req(
            "/__admin/key",
            Some("AWS4-HMAC-SHA256 Credential=x"),
            ""
        )));
        assert!(!is_admin_request(&req(
            "/__admin/key",
            None,
            "X-Amz-Credential=x"
        )));
        assert!(!is_admin_request(&req("/bucket/key", None, "")));
        let none = |_: &str| -> Option<String> { None };
        let mut r = req("/__admin/status", None, "");
        r.headers
            .push(("origin".into(), "https://me.github.io".into()));
        assert_eq!(cors_headers(&none, &r)[0].1, "*");
        let only = |k: &str| (k == "ADMIN_ORIGINS").then(|| "https://me.github.io/".to_string());
        assert_eq!(cors_headers(&only, &r)[0].1, "https://me.github.io");
        r.headers[0].1 = "https://evil.example".into();
        assert!(cors_headers(&only, &r).is_empty());
    }
}
