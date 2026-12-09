//! Per-repository service. One instance lives in each repository's Durable
//! Object and owns everything that makes requests cheap:
//!
//! * a pool of authenticated SSH connections, each keeping a protocol-v2
//!   `git-upload-pack` channel open (no handshake per request, 1 RTT per command);
//! * ref heads with single-flight `ls-refs`, updated by our own pushes and by
//!   every receive-pack advertisement;
//! * immutable, oid-keyed caches: commits, trees (fetched lazily, only along
//!   the paths a request touches), blob sizes and small blobs;
//! * a per-ref write queue that merges concurrent writes into one commit and
//!   pushes it with compare-and-swap, without reading before writing.
//!
//! Git runs over smart HTTP when it can (no SSH crypto in wasm): reads for
//! public repositories or with the account's token, writes with the token.
//! SSH is the fallback and the default for writes without a token. With a
//! token, large blobs are uploaded with the GitHub REST API (GitHub hashes
//! them) and directory listings bring every file's size.

use crate::config::{Config, Transport};
use crate::error::{Error, ErrorKind, Result};
use crate::git::http::{basic_token, Endpoint, HttpIo, USER_AGENT};
use crate::git::object::{
    empty_tree, encode_commit, hash_object, parse_commit, Ident, Kind, Object, ObjectStore, Oid,
    TreeEntry,
};
use crate::git::pack::{PackData, PackObject, PackParser};
use crate::git::protocol::{PushReport, ReceivePack, RefEntry, RefUpdate, UploadPack};
use crate::git::tree::{apply_edits, Edit};
use crate::git::GitIo;
use crate::platform::{HttpExchange, Platform};
use crate::repo::{split_key, BlobMeta, RefSpec};
use crate::ssh::{Channel, Session};
use crate::{bail, err};
use futures_channel::oneshot;
use ssh_key::PrivateKey;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;
use tokio::io::{AsyncRead, AsyncWrite};

const MAX_ATTEMPTS: usize = 6;
/// How long HTTP reads / raw downloads stay off after they were refused.
const OFF_MS: u64 = 5 * 60 * 1000;
/// How long the REST API stays off after a failure (e.g. a rate limit).
const API_OFF_MS: u64 = 60 * 1000;

/// A request waiting on an in-flight `ls-refs` for the same ref.
type HeadWaiter = oneshot::Sender<Result<Option<Oid>>>;
const BATCH_MAX_WRITES: usize = 256;

// ------------------------------------------------------------------ connections

pub struct Conn<S> {
    sess: Session<S>,
    /// Persistent upload-pack channel used for `fetch`: (channel id, v2 capabilities).
    up: Option<(u32, Vec<String>)>,
    /// A pre-opened session channel for the next fresh `ls-refs`.
    spare: Option<u32>,
    last_used: u64,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    async fn upload(&mut self, path: &str) -> Result<UploadPack<Channel<'_, S>>> {
        if let Some((id, _)) = &self.up {
            if !self.sess.is_open(*id) {
                self.up = None;
            }
        }
        if self.up.is_none() {
            let id = self
                .sess
                .exec_id(
                    &format!("git-upload-pack '{path}'"),
                    &[("GIT_PROTOCOL", "version=2")],
                )
                .await?;
            let up = UploadPack::handshake(self.sess.channel(id)).await?;
            let caps = up.caps;
            self.up = Some((id, caps));
        }
        let (id, caps) = self.up.clone().unwrap();
        Ok(UploadPack::resume(self.sess.channel(id), caps))
    }

    /// `ls-refs` in a fresh upload-pack process. A long-lived git process
    /// caches loose refs, so the persistent channel would report stale heads
    /// after a push; objects (immutable) are still fetched on that channel.
    /// The request is pipelined behind `exec` on a pre-opened channel, so this
    /// costs about one round trip.
    async fn ls_refs_fresh(&mut self, path: &str, prefixes: &[&str]) -> Result<Vec<RefEntry>> {
        let req = self.upload(path).await?.ls_refs_request(prefixes)?;
        let id = match self.spare.take() {
            Some(id) if self.sess.is_open(id) => id,
            _ => self.sess.open_channel().await?,
        };
        self.sess
            .exec_pipelined(
                id,
                &format!("git-upload-pack '{path}'"),
                &[("GIT_PROTOCOL", "version=2")],
                &req,
            )
            .await?;
        self.spare = Some(self.sess.open_channel().await?);
        let r = async {
            let mut up = UploadPack::handshake(self.sess.channel(id)).await?;
            up.read_ls_refs().await
        }
        .await;
        self.sess.close_nowait(id).await?;
        r
    }
}

/// Errors after which a connection must not be reused.
fn poisons_connection(e: &Error) -> bool {
    !matches!(e.kind, ErrorKind::RepoNotFound | ErrorKind::Auth)
}

/// Errors worth one retry on a fresh connection (e.g. an idle connection the
/// server already closed).
fn retryable(e: &Error) -> bool {
    matches!(e.kind, ErrorKind::Io | ErrorKind::Protocol)
}

// ------------------------------------------------------------------ writes

/// Object content held by a pending write.
#[derive(Clone)]
pub enum Content {
    Bytes(Rc<Vec<u8>>),
    /// Concatenated parts (multipart uploads).
    Parts(Vec<Rc<Vec<u8>>>),
}

impl Content {
    pub fn slices(&self) -> Vec<&[u8]> {
        match self {
            Content::Bytes(b) => vec![&b[..]],
            Content::Parts(p) => p.iter().map(|b| &b[..]).collect(),
        }
    }
    pub fn len(&self) -> usize {
        match self {
            Content::Bytes(b) => b.len(),
            Content::Parts(p) => p.iter().map(|b| b.len()).sum(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub enum Op {
    Put {
        key: String,
        content: Content,
        oid: Oid,
        meta: BlobMeta,
    },
    /// Point `key` at a blob the server already has.
    PutExisting {
        key: String,
        oid: Oid,
    },
    /// Copy within the ref, resolved against the tree being committed on.
    Copy {
        key: String,
        src: String,
    },
    Delete {
        key: String,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Special {
    None,
    /// Create the ref with an empty commit if it does not exist (CreateBucket).
    EnsureRef,
    /// Delete the ref if its tree is empty (DeleteBucket).
    DeleteRefIfEmpty,
}

pub struct WriteReq {
    pub ops: Vec<Op>,
    /// Fail Puts whose key already exists (`If-None-Match: *`).
    pub if_none_match: bool,
    /// Commit message line for this request.
    pub label: String,
    pub special: Special,
}

impl WriteReq {
    pub fn new(ops: Vec<Op>, label: impl Into<String>) -> Self {
        Self {
            ops,
            if_none_match: false,
            label: label.into(),
            special: Special::None,
        }
    }
    pub fn special(s: Special, label: impl Into<String>) -> Self {
        Self {
            ops: vec![],
            if_none_match: false,
            label: label.into(),
            special: s,
        }
    }
    fn bytes(&self) -> usize {
        self.ops
            .iter()
            .map(|o| {
                if let Op::Put { content, .. } = o {
                    content.len()
                } else {
                    0
                }
            })
            .sum()
    }
}

#[derive(Clone, Debug, Default)]
pub struct WriteResult {
    pub commit: Option<Oid>,
    pub changed: bool,
    /// Whether the ref existed (DeleteBucket).
    pub found: bool,
    /// Blob ids resolved for `Op::Copy`, in order.
    pub resolved: Vec<Oid>,
}

enum Msg {
    Done(Result<WriteResult>),
    /// You are now the leader: run the next batch (your request is first).
    Lead,
}

struct Pending {
    id: u64,
    req: Option<WriteReq>,
    tx: Option<oneshot::Sender<Msg>>,
}

#[derive(Default)]
struct Queue {
    pending: VecDeque<Pending>,
    running: bool,
}

struct Planned {
    root: Option<Oid>,
    statuses: Vec<Result<Vec<Oid>>>,
    produced: HashSet<Oid>,
}

enum PushOutcome {
    Accepted,
    /// The advertisement showed the ref at another commit; nothing was sent.
    Moved(Option<Oid>),
    Rejected(String),
}

// ------------------------------------------------------------------ views

#[derive(Clone, Debug)]
pub struct View {
    pub ref_name: String,
    pub commit: Option<Oid>,
    pub root: Option<Oid>,
    /// Committer time (Unix seconds), 0 when the ref does not exist.
    pub time: i64,
}

#[derive(Clone, Copy)]
struct CommitMeta {
    tree: Oid,
    time: i64,
}

#[derive(Clone, Copy)]
struct Head {
    commit: Option<Oid>,
    at: u64,
}

#[derive(Default)]
pub struct Stats {
    pub connects: Cell<u64>,
    pub ls_refs: Cell<u64>,
    pub fetches: Cell<u64>,
    pub fetched_objects: Cell<u64>,
    pub pushes: Cell<u64>,
    pub commits: Cell<u64>,
    pub writes: Cell<u64>,
    /// Git requests over smart HTTP.
    pub http: Cell<u64>,
    /// Blob sizes read with HEAD requests to the raw file host.
    pub raw_heads: Cell<u64>,
    /// Blobs uploaded / tree listings read with the GitHub REST API.
    pub api_blobs: Cell<u64>,
    pub api_trees: Cell<u64>,
}

fn bump(c: &Cell<u64>, n: u64) {
    c.set(c.get() + n);
}

#[derive(Default)]
struct BlobCache {
    map: HashMap<Oid, Rc<Vec<u8>>>,
    order: VecDeque<Oid>,
    bytes: usize,
}

// ------------------------------------------------------------------ service

pub struct RepoService<P: Platform> {
    pub p: P,
    pub cfg: Rc<Config>,
    pub owner: String,
    pub repo: String,
    pub path: String,
    key: Option<PrivateKey>,
    token: Option<String>,
    pub stats: Stats,
    /// Time of the last client request (keepalive decides when to stop).
    pub last_request: Cell<u64>,

    /// upload-pack v2 capabilities of the smart HTTP endpoint.
    http_caps: RefCell<Option<Vec<String>>>,
    /// Smart HTTP reads were refused: use SSH until then.
    http_read_off_until: Cell<u64>,
    /// The raw file host refused this repository: skip it until then.
    raw_off_until: Cell<u64>,
    /// The REST API failed: skip it until then.
    api_off_until: Cell<u64>,
    /// Blobs uploaded with the REST API that no pushed commit references
    /// yet: the server has them, but a push may still have to carry them.
    api_blobs: RefCell<HashSet<Oid>>,

    idle: RefCell<Vec<Conn<P::Stream>>>,
    open: Cell<usize>,
    waiters: RefCell<VecDeque<oneshot::Sender<()>>>,

    heads: RefCell<HashMap<String, Head>>,
    default_ref: RefCell<Option<(String, u64)>>,
    inflight: RefCell<HashMap<String, Vec<HeadWaiter>>>,
    commits: RefCell<HashMap<Oid, CommitMeta>>,
    trees: RefCell<ObjectStore>,
    tree_bytes: Cell<usize>,
    blobs: RefCell<BlobCache>,
    metas: RefCell<HashMap<Oid, BlobMeta>>,
    known: RefCell<HashSet<Oid>>,

    queues: RefCell<HashMap<String, Queue>>,
    next_write: Cell<u64>,
}

impl<P: Platform> RepoService<P> {
    /// `key` (SSH) and `token` (HTTPS) are both optional: without either,
    /// only public repositories can be read, over HTTPS.
    pub fn new(
        p: P,
        cfg: Rc<Config>,
        owner: &str,
        repo: &str,
        key: Option<PrivateKey>,
        token: Option<String>,
    ) -> Self {
        let path = cfg.repo_path(owner, repo);
        Self {
            p,
            cfg,
            owner: owner.to_string(),
            repo: repo.to_string(),
            path,
            key,
            token,
            stats: Stats::default(),
            last_request: Cell::new(0),
            http_caps: RefCell::default(),
            http_read_off_until: Cell::new(0),
            raw_off_until: Cell::new(0),
            api_off_until: Cell::new(0),
            api_blobs: RefCell::default(),
            idle: RefCell::default(),
            open: Cell::new(0),
            waiters: RefCell::default(),
            heads: RefCell::default(),
            default_ref: RefCell::default(),
            inflight: RefCell::default(),
            commits: RefCell::default(),
            trees: RefCell::default(),
            tree_bytes: Cell::new(0),
            blobs: RefCell::default(),
            metas: RefCell::default(),
            known: RefCell::default(),
            queues: RefCell::default(),
            next_write: Cell::new(0),
        }
    }

    pub fn stats_line(&self) -> String {
        let s = &self.stats;
        format!(
            "build={} connects={} ls-refs={} fetches={} fetched-objects={} pushes={} commits={} writes={} http={} raw-heads={} api-blobs={} api-trees={}",
            option_env!("GITHUB2S3_BUILD").unwrap_or("dev"),
            s.connects.get(),
            s.ls_refs.get(),
            s.fetches.get(),
            s.fetched_objects.get(),
            s.pushes.get(),
            s.commits.get(),
            s.writes.get(),
            s.http.get(),
            s.raw_heads.get(),
            s.api_blobs.get(),
            s.api_trees.get()
        )
    }

    fn now_ms(&self) -> u64 {
        self.p.now_ms()
    }

    // -------------------------------------------------------------- pool

    async fn acquire(&self) -> Result<Conn<P::Stream>> {
        loop {
            let max_idle = self.cfg.ssh_idle_secs * 1000;
            let candidate = self.idle.borrow_mut().pop();
            if let Some(c) = candidate {
                if self.now_ms().saturating_sub(c.last_used) <= max_idle {
                    return Ok(c);
                }
                // Too old: the server may have dropped it. Replace it.
                self.open.set(self.open.get() - 1);
                continue;
            }
            if self.open.get() < self.cfg.ssh_pool_size {
                let key = self.key.as_ref().ok_or_else(|| {
                    err!(
                        Auth,
                        "no SSH key is configured for '{}' (needed for this operation)",
                        self.owner
                    )
                })?;
                self.open.set(self.open.get() + 1);
                match crate::repo::connect(&self.p, &self.cfg, key).await {
                    Ok(sess) => {
                        bump(&self.stats.connects, 1);
                        return Ok(Conn {
                            sess,
                            up: None,
                            spare: None,
                            last_used: self.now_ms(),
                        });
                    }
                    Err(e) => {
                        self.open.set(self.open.get() - 1);
                        self.wake_one();
                        return Err(e);
                    }
                }
            }
            let (tx, rx) = oneshot::channel();
            self.waiters.borrow_mut().push_back(tx);
            let _ = rx.await;
        }
    }

    fn release(&self, conn: Option<Conn<P::Stream>>) {
        match conn {
            Some(mut c) => {
                c.last_used = self.now_ms();
                self.idle.borrow_mut().push(c);
            }
            None => self.open.set(self.open.get() - 1),
        }
        self.wake_one();
    }

    /// SSH connections currently open (idle or in use).
    pub fn ssh_open(&self) -> usize {
        self.open.get()
    }

    fn wake_one(&self) {
        loop {
            let next = self.waiters.borrow_mut().pop_front();
            match next {
                Some(w) => {
                    if w.send(()).is_ok() {
                        break;
                    }
                }
                None => break,
            }
        }
    }

    fn finish<T>(&self, conn: Conn<P::Stream>, r: &Result<T>) {
        match r {
            Err(e) if poisons_connection(e) => self.release(None),
            _ => self.release(Some(conn)),
        }
    }

    // -------------------------------------------------------------- primitive git reads

    pub async fn ls_refs(&self, prefixes: &[&str]) -> Result<Vec<RefEntry>> {
        if self.http_reads() {
            match self.http_ls_refs(prefixes).await {
                Ok(r) => {
                    bump(&self.stats.ls_refs, 1);
                    return Ok(r);
                }
                Err(e) if self.ssh_fallback(&e) => {}
                Err(e) => return Err(e),
            }
        }
        let mut attempt = 0;
        loop {
            attempt += 1;
            let mut conn = self.acquire().await?;
            let r = conn.ls_refs_fresh(&self.path, prefixes).await;
            self.finish(conn, &r);
            bump(&self.stats.ls_refs, 1);
            match r {
                Err(e) if attempt == 1 && retryable(&e) => continue,
                r => return r,
            }
        }
    }

    pub async fn fetch(
        &self,
        wants: &[Oid],
        haves: &[Oid],
        deepen: Option<u32>,
        filter: Option<&str>,
    ) -> Result<ObjectStore> {
        if self.http_reads() {
            match self.http_fetch(wants, haves, deepen, filter).await {
                Ok(store) => {
                    bump(&self.stats.fetches, 1);
                    bump(&self.stats.fetched_objects, store.objects.len() as u64);
                    return Ok(store);
                }
                Err(e) if self.ssh_fallback(&e) => {}
                Err(e) => return Err(e),
            }
        }
        let mut attempt = 0;
        loop {
            attempt += 1;
            let mut conn = self.acquire().await?;
            let r = async {
                let mut up = conn.upload(&self.path).await?;
                let mut parser = PackParser::new(self.cfg.max_fetch_bytes).without_checksum();
                up.fetch_with_haves(wants, haves, deepen, filter, &mut parser)
                    .await?;
                parser.finish()
            }
            .await;
            self.finish(conn, &r);
            bump(&self.stats.fetches, 1);
            match r {
                Err(e) if attempt == 1 && retryable(&e) => continue,
                Ok(store) => {
                    bump(&self.stats.fetched_objects, store.objects.len() as u64);
                    return Ok(store);
                }
                Err(e) => return Err(e),
            }
        }
    }

    // -------------------------------------------------------------- smart HTTP

    fn endpoint(&self, repo: &str) -> Option<Endpoint> {
        let base = self.cfg.http_base.as_ref()?;
        Some(Endpoint {
            base: format!("{base}/{}.git", self.cfg.http_repo(&self.owner, repo)),
            auth: self.token.as_deref().map(basic_token),
        })
    }

    /// Whether reads go over smart HTTP (public repositories need no token).
    fn http_reads(&self) -> bool {
        match self.cfg.transport {
            Transport::Ssh => false,
            Transport::Https => self.cfg.http_base.is_some(),
            Transport::Auto => {
                self.cfg.http_base.is_some()
                    && (self.key.is_none() || self.now_ms() >= self.http_read_off_until.get())
            }
        }
    }

    /// Whether pushes go over smart HTTP (needs a token, except with
    /// `GIT_TRANSPORT=https` where the host decides).
    fn http_writes(&self) -> bool {
        match self.cfg.transport {
            Transport::Ssh => false,
            Transport::Https => self.cfg.http_base.is_some(),
            Transport::Auto => {
                self.cfg.http_base.is_some() && (self.token.is_some() || self.key.is_none())
            }
        }
    }

    /// After a failed HTTP read: retry it over SSH? A refusal (private
    /// repository without a token) keeps reads on SSH for a while.
    fn ssh_fallback(&self, e: &Error) -> bool {
        if self.cfg.transport != Transport::Auto || self.key.is_none() {
            return false;
        }
        match e.kind {
            ErrorKind::Auth | ErrorKind::RepoNotFound => {
                self.http_read_off_until.set(self.now_ms() + OFF_MS);
                true
            }
            ErrorKind::Io | ErrorKind::Protocol => true,
            _ => false,
        }
    }

    /// An upload-pack client on the HTTP endpoint of `repo`. The
    /// capabilities of our own repository are fetched once.
    async fn http_upload(&self, repo: &str) -> Result<UploadPack<HttpIo<'_, P>>> {
        let ep = self
            .endpoint(repo)
            .ok_or_else(|| err!(Config, "GIT_HTTP_BASE is not configured"))?;
        let own = repo == self.repo;
        if own {
            if let Some(caps) = self.http_caps.borrow().clone() {
                return Ok(UploadPack::resume(
                    ep.rpc(&self.p, "git-upload-pack", Vec::new()),
                    caps,
                ));
            }
        }
        bump(&self.stats.http, 1);
        let adv = ep.advertisement(&self.p, "git-upload-pack").await?;
        let up = UploadPack::handshake(ep.rpc(&self.p, "git-upload-pack", adv)).await?;
        if own {
            *self.http_caps.borrow_mut() = Some(up.caps.clone());
        }
        Ok(up)
    }

    async fn http_ls_refs(&self, prefixes: &[&str]) -> Result<Vec<RefEntry>> {
        let mut up = self.http_upload(&self.repo).await?;
        bump(&self.stats.http, 1);
        up.ls_refs(prefixes).await
    }

    async fn http_fetch(
        &self,
        wants: &[Oid],
        haves: &[Oid],
        deepen: Option<u32>,
        filter: Option<&str>,
    ) -> Result<ObjectStore> {
        let mut up = self.http_upload(&self.repo).await?;
        bump(&self.stats.http, 1);
        let mut parser = PackParser::new(self.cfg.max_fetch_bytes).without_checksum();
        up.fetch_with_haves(wants, haves, deepen, filter, &mut parser)
            .await?;
        parser.finish()
    }

    // -------------------------------------------------------------- raw files

    /// URL of `key` at `commit` on the raw file host, unless it is off.
    /// Content is addressed by commit, so it can be served from anywhere.
    pub fn raw_url(&self, commit: Oid, key: &str) -> Option<String> {
        let base = self.cfg.raw_base.as_ref()?;
        if self.now_ms() < self.raw_off_until.get() {
            return None;
        }
        Some(format!(
            "{base}/{}/{commit}/{}",
            self.cfg.http_repo(&self.owner, &self.repo),
            crate::util::aws_uri_encode(key.as_bytes(), true)
        ))
    }

    /// `Authorization` value for the raw file host (private repositories).
    pub fn raw_auth(&self) -> Option<String> {
        self.token.as_ref().map(|t| format!("token {t}"))
    }

    /// The raw host answered `status` for a file we know exists: refusals
    /// (private repository, no token) turn raw downloads off for a while.
    pub fn raw_failed(&self, status: u16) {
        if matches!(status, 401 | 403 | 404) {
            self.raw_off_until.set(self.now_ms() + OFF_MS);
        }
    }

    /// Size of a file from a HEAD request to the raw host.
    async fn raw_size(&self, url: &str) -> Option<u64> {
        bump(&self.stats.raw_heads, 1);
        let mut headers = vec![
            ("user-agent".to_string(), USER_AGENT.to_string()),
            // Content-Length must be the size of the content, not of a gzip.
            ("accept-encoding".to_string(), "identity".to_string()),
        ];
        if let Some(a) = self.raw_auth() {
            headers.push(("authorization".into(), a));
        }
        let mut ex = self.p.http("HEAD", url, &headers, false).await.ok()?;
        let head = ex.response().await.ok()?;
        if head.status != 200 {
            self.raw_failed(head.status);
            return None;
        }
        if head
            .header("content-encoding")
            .is_some_and(|e| !e.eq_ignore_ascii_case("identity"))
        {
            return None;
        }
        head.header("content-length")?.parse().ok()
    }

    // -------------------------------------------------------------- REST API

    /// The REST API of this repository, if configured, authorized and not
    /// switched off after a failure.
    fn api(&self) -> Option<crate::github::Api<'_>> {
        let base = self.cfg.api_base.as_ref()?;
        let token = self.token.as_deref()?;
        if self.now_ms() < self.api_off_until.get() {
            return None;
        }
        Some(crate::github::Api {
            repo_url: format!(
                "{base}/repos/{}",
                self.cfg.http_repo(&self.owner, &self.repo)
            ),
            token,
        })
    }

    fn api_failed(&self) {
        self.api_off_until.set(self.now_ms() + API_OFF_MS);
    }

    /// Upload a large blob with the REST API and return its id (computed by
    /// GitHub), so it is neither hashed nor packed here. `None` when the
    /// blob is small, the API is unavailable or the upload failed: the
    /// caller then hashes the blob and pushes it as usual.
    pub async fn upload_blob(&self, slices: &[&[u8]]) -> Option<Oid> {
        let min = self.cfg.api_blob_min?;
        if slices.iter().map(|s| s.len()).sum::<usize>() < min {
            return None;
        }
        let api = self.api()?;
        bump(&self.stats.api_blobs, 1);
        match api.create_blob(&self.p, slices).await {
            Ok(oid) => {
                self.known.borrow_mut().insert(oid);
                self.api_blobs.borrow_mut().insert(oid);
                Some(oid)
            }
            Err(_) => {
                self.api_failed();
                None
            }
        }
    }

    /// The blob was uploaded with the REST API but a push could not use it:
    /// send it in the pack from now on.
    fn forget_api_blobs(&self, oids: &[Oid]) {
        let mut known = self.known.borrow_mut();
        let mut api = self.api_blobs.borrow_mut();
        for o in oids {
            known.remove(o);
            api.remove(o);
        }
    }

    /// Sizes of blobs of `view` from one REST tree listing: the deepest
    /// directory holding all of `files` (recursively only when needed).
    /// Every size of the listing is kept in memory for later pages.
    async fn api_sizes(&self, view: &View, files: &[(Oid, &str)]) -> HashMap<Oid, BlobMeta> {
        let mut out = HashMap::new();
        let (Some(api), Some(root)) = (self.api(), view.root) else {
            return out;
        };
        let dirs: Vec<Vec<&str>> = files
            .iter()
            .map(|(_, k)| {
                let mut c: Vec<&str> = k.split('/').collect();
                c.pop();
                c
            })
            .collect();
        let mut common: Vec<&str> = dirs.first().cloned().unwrap_or_default();
        for d in &dirs[1..] {
            let n = common.iter().zip(d).take_while(|(a, b)| a == b).count();
            common.truncate(n);
        }
        let recursive = dirs.iter().any(|d| d.len() > common.len());
        let dir = common.join("/");
        let tree = if dir.is_empty() {
            Some(root)
        } else {
            self.with_trees(false, |t| t.lookup(&root, &dir))
                .await
                .ok()
                .flatten()
                .filter(|e| e.is_tree())
                .map(|e| e.oid)
        };
        let Some(tree) = tree else {
            return out;
        };
        bump(&self.stats.api_trees, 1);
        let listed = match api.tree_sizes(&self.p, tree, recursive).await {
            Ok((sizes, _truncated)) => sizes,
            Err(_) => {
                self.api_failed();
                return out;
            }
        };
        let wanted: HashSet<Oid> = files.iter().map(|(o, _)| *o).collect();
        {
            let mut metas = self.metas.borrow_mut();
            for (oid, size) in &listed {
                let m = BlobMeta { size: *size };
                metas.insert(*oid, m);
                if wanted.contains(oid) {
                    out.insert(*oid, m);
                }
            }
        }
        // Persist only what was asked for (KV writes are limited).
        for (oid, m) in &out {
            crate::repo::cache_meta(&self.p, oid, m).await;
        }
        out
    }

    // -------------------------------------------------------------- keepalive

    /// Ping idle SSH connections so the next request does not pay for a new
    /// handshake. Connections that fail are dropped.
    pub async fn keepalive(&self) {
        let conns: Vec<Conn<P::Stream>> = self.idle.borrow_mut().drain(..).collect();
        for mut c in conns {
            match c.sess.keepalive().await {
                Ok(()) => self.release(Some(c)),
                Err(_) => self.release(None),
            }
        }
    }

    // -------------------------------------------------------------- refs

    fn set_head(&self, name: &str, commit: Option<Oid>) {
        let at = self.now_ms();
        let mut heads = self.heads.borrow_mut();
        if heads.len() > 10_000 {
            heads.clear();
        }
        heads.insert(name.to_string(), Head { commit, at });
    }

    /// Resolve the ref name a spec refers to (the default branch is cached for a minute).
    pub async fn ref_name(&self, spec: &RefSpec) -> Result<String> {
        match spec {
            RefSpec::Ref(r) => Ok(r.clone()),
            RefSpec::Default => {
                if let Some((n, at)) = self.default_ref.borrow().clone() {
                    if self.now_ms().saturating_sub(at) < 60_000 {
                        return Ok(n);
                    }
                }
                let refs = self.ls_refs(&["HEAD"]).await?;
                let head = refs.iter().find(|r| r.name == "HEAD");
                let name = match head {
                    Some(h) => h.symref_target.clone().ok_or_else(|| {
                        err!(
                            Invalid,
                            "the repository HEAD is detached; specify a branch as the region"
                        )
                    })?,
                    None => "refs/heads/main".to_string(),
                };
                if let Some(h) = head {
                    self.set_head(&name, h.oid);
                }
                *self.default_ref.borrow_mut() = Some((name.clone(), self.now_ms()));
                Ok(name)
            }
        }
    }

    /// Current commit of `name`, at most `max_age_ms` old. Concurrent lookups
    /// share one in-flight `ls-refs`.
    pub async fn head(&self, name: &str, max_age_ms: u64) -> Result<Option<Oid>> {
        if let Some(h) = self.heads.borrow().get(name).copied() {
            if self.now_ms().saturating_sub(h.at) <= max_age_ms {
                return Ok(h.commit);
            }
        }
        let waiter = {
            let mut inflight = self.inflight.borrow_mut();
            match inflight.get_mut(name) {
                Some(v) => {
                    let (tx, rx) = oneshot::channel();
                    v.push(tx);
                    Some(rx)
                }
                None => {
                    inflight.insert(name.to_string(), Vec::new());
                    None
                }
            }
        };
        if let Some(rx) = waiter {
            return rx
                .await
                .map_err(|_| err!(Internal, "ref lookup was cancelled"))?;
        }
        let res = match self.ls_refs(&[name]).await {
            Ok(refs) => Ok(refs.iter().find(|r| r.name == name).and_then(|r| r.oid)),
            Err(e) => Err(e),
        };
        if let Ok(c) = &res {
            self.set_head(name, *c);
        }
        let waiters = self.inflight.borrow_mut().remove(name).unwrap_or_default();
        for w in waiters {
            let _ = w.send(res.clone());
        }
        res
    }

    // -------------------------------------------------------------- commits and trees

    async fn commit_meta(&self, c: Oid) -> Result<CommitMeta> {
        if let Some(m) = self.commits.borrow().get(&c).copied() {
            return Ok(m);
        }
        // 1. The commit alone (`deepen 1` + `tree:0`): no history, no trees.
        let store = self.fetch(&[c], &[], Some(1), Some("tree:0")).await?;
        let obj = store
            .get(&c)
            .ok_or_else(|| err!(NotFound, "commit {c} not found"))?;
        if obj.kind != Kind::Commit {
            bail!(Invalid, "{c} is not a commit");
        }
        let info = parse_commit(&obj.data)?;
        let meta = CommitMeta {
            tree: info.tree,
            time: info.committer_time,
        };
        // 2. If we hold every parent's trees (typically: the ref moved by one
        //    external commit on top of a state we know), fetch exactly the
        //    trees that changed. Every parent is a `have`, so no history can
        //    come along even without `deepen`. Otherwise trees load lazily,
        //    one path at a time, as requests need them.
        let parents_cached = !info.parents.is_empty() && {
            let trees = self.trees.borrow();
            let commits = self.commits.borrow();
            info.parents
                .iter()
                .all(|p| commits.get(p).is_some_and(|m| trees.contains(&m.tree)))
        };
        if parents_cached && !self.trees.borrow().contains(&info.tree) {
            let delta = self
                .fetch(&[c], &info.parents, None, Some("blob:none"))
                .await?;
            self.add_trees(delta);
        }
        let mut commits = self.commits.borrow_mut();
        if commits.len() > 10_000 {
            commits.clear();
        }
        commits.insert(c, meta);
        Ok(meta)
    }

    fn add_trees(&self, store: ObjectStore) {
        let mut trees = self.trees.borrow_mut();
        let mut added = 0;
        for (oid, o) in store.objects {
            if o.kind == Kind::Tree && !trees.objects.contains_key(&oid) {
                added += o.data.len() + 64;
                trees.objects.insert(oid, o);
            }
        }
        self.tree_bytes.set(self.tree_bytes.get() + added);
    }

    async fn load_tree(&self, oid: Oid, recursive: bool) -> Result<()> {
        // `tree:0` returns exactly the requested tree; `blob:none` its whole subtree.
        let filter = if recursive { "blob:none" } else { "tree:0" };
        let store = self.fetch(&[oid], &[], None, Some(filter)).await?;
        if !store.contains(&oid) {
            bail!(Protocol, "server did not send tree {oid}");
        }
        self.add_trees(store);
        Ok(())
    }

    fn trim_caches(&self) {
        if self.tree_bytes.get() > self.cfg.tree_cache_bytes {
            self.trees.borrow_mut().objects.clear();
            self.tree_bytes.set(0);
        }
        let mut metas = self.metas.borrow_mut();
        if metas.len() > 200_000 {
            metas.clear();
        }
        let mut known = self.known.borrow_mut();
        if known.len() > 200_000 {
            known.clear();
        }
    }

    /// Run a synchronous tree computation, fetching missing trees on demand.
    /// `recursive` fetches whole subtrees (listings) instead of single trees.
    pub async fn with_trees<T>(
        &self,
        recursive: bool,
        mut f: impl FnMut(&mut ObjectStore) -> Result<T>,
    ) -> Result<T> {
        self.trim_caches();
        let mut loads = 0;
        loop {
            let r = {
                let mut trees = self.trees.borrow_mut();
                f(&mut trees)
            };
            match r {
                Err(e) if e.kind == ErrorKind::MissingObject => {
                    loads += 1;
                    if loads > 5000 {
                        bail!(Internal, "too many tree fetches for one request");
                    }
                    let oid = Oid::from_hex(&e.msg)
                        .ok_or_else(|| err!(Internal, "bad missing object id"))?;
                    self.load_tree(oid, recursive).await?;
                }
                r => return r,
            }
        }
    }

    async fn view_of(&self, ref_name: String, commit: Option<Oid>) -> Result<View> {
        let Some(c) = commit else {
            return Ok(View {
                ref_name,
                commit: None,
                root: None,
                time: 0,
            });
        };
        let m = self.commit_meta(c).await?;
        Ok(View {
            ref_name,
            commit: Some(c),
            root: Some(m.tree),
            time: m.time,
        })
    }

    /// The current state of a ref (validated against `HEAD_CACHE_MS`).
    pub async fn view(&self, spec: &RefSpec) -> Result<View> {
        let name = self.ref_name(spec).await?;
        let commit = self.head(&name, self.cfg.head_cache_ms).await?;
        self.view_of(name, commit).await
    }

    /// A historical commit (S3 `versionId`).
    pub async fn view_at(&self, commit: Oid) -> Result<View> {
        self.view_of(String::new(), Some(commit)).await
    }

    pub async fn lookup(&self, view: &View, key: &str) -> Result<Option<TreeEntry>> {
        let Some(root) = view.root else {
            return Ok(None);
        };
        if key.is_empty() || key.ends_with('/') {
            return Ok(None);
        }
        let e = self
            .with_trees(false, |t| Ok(t.lookup(&root, key)?.filter(|e| e.is_blob())))
            .await?;
        if let Some(e) = &e {
            self.known.borrow_mut().insert(e.oid);
        }
        Ok(e)
    }

    // -------------------------------------------------------------- blobs

    pub fn cached_meta(&self, oid: &Oid) -> Option<BlobMeta> {
        self.metas.borrow().get(oid).copied()
    }

    async fn remember_meta(&self, oid: Oid, meta: BlobMeta, persist: bool) {
        self.metas.borrow_mut().insert(oid, meta);
        if persist {
            crate::repo::cache_meta(&self.p, &oid, &meta).await;
        }
    }

    fn cache_blob(&self, oid: Oid, data: Rc<Vec<u8>>) {
        if data.len() > self.cfg.blob_cache_item_bytes {
            return;
        }
        let mut c = self.blobs.borrow_mut();
        if c.map.contains_key(&oid) {
            return;
        }
        c.bytes += data.len();
        c.map.insert(oid, data);
        c.order.push_back(oid);
        while c.bytes > self.cfg.blob_cache_bytes {
            let Some(old) = c.order.pop_front() else {
                break;
            };
            if let Some(d) = c.map.remove(&old) {
                c.bytes -= d.len();
            }
        }
    }

    pub async fn blob(&self, oid: Oid) -> Result<Rc<Vec<u8>>> {
        if let Some(b) = self.blobs.borrow().map.get(&oid).cloned() {
            return Ok(b);
        }
        let mut store = self.fetch(&[oid], &[], None, None).await?;
        let data = Rc::new(
            store
                .objects
                .remove(&oid)
                .ok_or_else(|| err!(Protocol, "server did not send blob {oid}"))?
                .data,
        );
        if self.cached_meta(&oid).is_none() {
            self.remember_meta(oid, BlobMeta::of(&data), true).await;
        }
        self.known.borrow_mut().insert(oid);
        self.cache_blob(oid, data.clone());
        Ok(data)
    }

    /// Sizes known without asking git: memory, then the platform cache (KV).
    async fn cached_metas(&self, oids: &[Oid]) -> (HashMap<Oid, BlobMeta>, Vec<Oid>) {
        let mut out = HashMap::new();
        let mut unknown = Vec::new();
        for o in oids.iter().copied().collect::<HashSet<_>>() {
            match self.cached_meta(&o) {
                Some(m) => {
                    out.insert(o, m);
                }
                None => unknown.push(o),
            }
        }
        if unknown.is_empty() {
            return (out, unknown);
        }
        let keys: Vec<String> = unknown.iter().map(|o| format!("blob-meta:{o}")).collect();
        let cached = futures_util::future::join_all(keys.iter().map(|k| self.p.cache_get(k))).await;
        let mut missing = Vec::new();
        for (o, c) in unknown.into_iter().zip(cached) {
            match c.as_deref().and_then(BlobMeta::decode) {
                Some(m) => {
                    self.metas.borrow_mut().insert(o, m);
                    out.insert(o, m);
                }
                None => missing.push(o),
            }
        }
        (out, missing)
    }

    /// Blob sizes: memory, then the platform cache (KV), then fetch the blobs.
    pub async fn metas(&self, oids: &[Oid]) -> Result<HashMap<Oid, BlobMeta>> {
        let (mut out, missing) = self.cached_metas(oids).await;
        out.extend(self.fetch_metas(&missing).await?);
        Ok(out)
    }

    /// Like [`metas`](Self::metas) for files of `view`, trying cheaper
    /// sources before downloading blobs: with a token, one REST tree listing
    /// for several files; otherwise (or for what is left) HEAD requests to
    /// the raw file host for a few files. Symbolic links are never asked
    /// from the raw host (it may follow them).
    pub async fn metas_at(
        &self,
        view: &View,
        files: &[(Oid, &str, u32)],
    ) -> Result<HashMap<Oid, BlobMeta>> {
        let oids: Vec<Oid> = files.iter().map(|f| f.0).collect();
        let (mut out, mut missing) = self.cached_metas(&oids).await;
        let path_of = |o: &Oid| files.iter().find(|f| f.0 == *o);
        if missing.len() > 1 {
            let wanted: Vec<(Oid, &str)> = missing
                .iter()
                .filter_map(|o| path_of(o).map(|f| (f.0, f.1)))
                .collect();
            out.extend(self.api_sizes(view, &wanted).await);
            missing.retain(|o| !out.contains_key(o));
        }
        if let Some(c) = view
            .commit
            .filter(|_| !missing.is_empty() && missing.len() <= self.cfg.raw_head_max)
        {
            let probes: Vec<(Oid, String)> = missing
                .iter()
                .filter_map(|o| {
                    let (_, key, mode) = path_of(o)?;
                    if *mode == crate::git::object::MODE_LINK {
                        return None;
                    }
                    Some((*o, self.raw_url(c, key)?))
                })
                .collect();
            let sizes =
                futures_util::future::join_all(probes.iter().map(|(_, url)| self.raw_size(url)))
                    .await;
            for ((oid, _), size) in probes.into_iter().zip(sizes) {
                if let Some(size) = size {
                    let m = BlobMeta { size };
                    self.remember_meta(oid, m, true).await;
                    out.insert(oid, m);
                }
            }
            missing.retain(|o| !out.contains_key(o));
        }
        out.extend(self.fetch_metas(&missing).await?);
        Ok(out)
    }

    /// Download blobs to learn their sizes (and keep the small ones).
    async fn fetch_metas(&self, missing: &[Oid]) -> Result<HashMap<Oid, BlobMeta>> {
        let mut out = HashMap::new();
        for batch in missing.chunks(100) {
            let store = self.fetch(batch, &[], None, None).await?;
            let mut fresh = Vec::new();
            for oid in batch {
                let obj = store
                    .get(oid)
                    .ok_or_else(|| err!(Protocol, "server did not send blob {oid}"))?;
                let m = BlobMeta::of(&obj.data);
                out.insert(*oid, m);
                fresh.push((*oid, m));
            }
            for (oid, obj) in store.objects {
                if obj.kind == Kind::Blob {
                    self.known.borrow_mut().insert(oid);
                    self.cache_blob(oid, Rc::new(obj.data));
                }
            }
            futures_util::future::join_all(
                fresh
                    .into_iter()
                    .map(|(o, m)| self.remember_meta(o, m, true)),
            )
            .await;
        }
        Ok(out)
    }

    /// Read an object from another repository of the same account (cross-bucket copy).
    pub async fn read_foreign(
        &self,
        repo: &str,
        spec: &RefSpec,
        version: Option<Oid>,
        key: &str,
    ) -> Result<(Oid, Vec<u8>)> {
        let max = self.cfg.max_fetch_bytes;
        if self.http_reads() {
            let r = async {
                let mut up = self.http_upload(repo).await?;
                bump(&self.stats.http, 3);
                foreign_read(&mut up, spec, version, key, max).await
            }
            .await;
            match r {
                Err(e) if self.ssh_fallback(&e) => {}
                r => return r,
            }
        }
        let path = self.cfg.repo_path(&self.owner, repo);
        let mut conn = self.acquire().await?;
        let r = async {
            let id = conn
                .sess
                .exec_id(
                    &format!("git-upload-pack '{path}'"),
                    &[("GIT_PROTOCOL", "version=2")],
                )
                .await?;
            let mut up = UploadPack::handshake(conn.sess.channel(id)).await?;
            let r = foreign_read(&mut up, spec, version, key, max).await?;
            up.io.close().await?;
            Ok(r)
        }
        .await;
        self.finish(conn, &r);
        r
    }

    // -------------------------------------------------------------- writes

    /// Queue a write on a ref. Concurrent writes are merged into one commit.
    pub async fn write(&self, spec: &RefSpec, req: WriteReq) -> Result<WriteResult> {
        bump(&self.stats.writes, 1);
        let name = self.ref_name(spec).await?;
        let id = self.next_write.get();
        self.next_write.set(id + 1);
        let (tx, rx) = oneshot::channel();
        let lead = {
            let mut qs = self.queues.borrow_mut();
            let q = qs.entry(name.clone()).or_default();
            q.pending.push_back(Pending {
                id,
                req: Some(req),
                tx: Some(tx),
            });
            if q.running {
                false
            } else {
                q.running = true;
                true
            }
        };
        if !lead {
            match rx.await {
                Ok(Msg::Done(r)) => return r,
                Ok(Msg::Lead) => {}
                Err(_) => bail!(Internal, "write was dropped"),
            }
        }
        // We lead: our request is at the front of the queue.
        let batch: Vec<Pending> = {
            let mut qs = self.queues.borrow_mut();
            let q = qs.get_mut(&name).unwrap();
            let mut batch = vec![q.pending.pop_front().unwrap()];
            let mut bytes = batch[0].req.as_ref().unwrap().bytes();
            if batch[0].req.as_ref().unwrap().special == Special::None {
                while let Some(next) = q.pending.front() {
                    let r = next.req.as_ref().unwrap();
                    if r.special != Special::None
                        || batch.len() >= BATCH_MAX_WRITES
                        || bytes + r.bytes() > self.cfg.max_fetch_bytes
                    {
                        break;
                    }
                    bytes += r.bytes();
                    batch.push(q.pending.pop_front().unwrap());
                }
            }
            batch
        };
        let mut batch = batch;
        let reqs: Vec<WriteReq> = batch.iter_mut().map(|p| p.req.take().unwrap()).collect();
        let results = match self.commit_batch(&name, &reqs).await {
            Ok(v) => v,
            Err(e) => reqs.iter().map(|_| Err(e.clone())).collect(),
        };
        drop(reqs);
        let mut mine = None;
        for (p, r) in batch.into_iter().zip(results) {
            if p.id == id {
                mine = Some(r);
            } else if let Some(tx) = p.tx {
                let _ = tx.send(Msg::Done(r));
            }
        }
        // Hand leadership to the next waiting writer.
        loop {
            let next = {
                let mut qs = self.queues.borrow_mut();
                let q = qs.get_mut(&name).unwrap();
                match q.pending.front_mut() {
                    Some(p) => p.tx.take(),
                    None => {
                        q.running = false;
                        break;
                    }
                }
            };
            if next.is_some_and(|tx| tx.send(Msg::Lead).is_ok()) {
                break;
            }
            // That writer went away; drop its request and try the next one.
            self.queues
                .borrow_mut()
                .get_mut(&name)
                .unwrap()
                .pending
                .pop_front();
        }
        mine.unwrap_or_else(|| Err(err!(Internal, "missing write result")))
    }

    async fn commit_batch(
        &self,
        name: &str,
        reqs: &[WriteReq],
    ) -> Result<Vec<Result<WriteResult>>> {
        let ident = Ident {
            name: &self.cfg.commit_name,
            email: &self.cfg.commit_email,
        };
        let special = reqs[0].special;
        let mut fresh = false;
        let mut last = String::new();
        for _ in 0..MAX_ATTEMPTS {
            // Writes start from the last known head; the receive-pack
            // advertisement tells us (for free) if it is stale.
            let commit = self.head(name, if fresh { 0 } else { u64::MAX }).await?;
            let view = self.view_of(name.to_string(), commit).await?;
            let now = (self.now_ms() / 1000) as i64;

            let mut updates = Vec::new();
            let mut objects: Vec<PackObject<'_>> = Vec::new();
            let mut new_commit = None;
            let mut new_root = None;
            let mut statuses: Vec<Result<Vec<Oid>>> = reqs.iter().map(|_| Ok(vec![])).collect();
            let mut sent_blobs = Vec::new();
            // Blobs left out because they were uploaded with the REST API.
            let mut api_skipped: Vec<Oid> = Vec::new();
            match special {
                Special::EnsureRef => {
                    if view.commit.is_some() {
                        return Ok(vec![Ok(WriteResult {
                            commit: view.commit,
                            changed: false,
                            found: true,
                            resolved: vec![],
                        })]);
                    }
                    let root = empty_tree();
                    objects.push(PackObject {
                        kind: Kind::Tree,
                        data: PackData::Owned(Vec::new()),
                    });
                    let data = encode_commit(root, &[], &ident, now, &reqs[0].label);
                    let oid = hash_object(Kind::Commit, &data);
                    objects.push(PackObject {
                        kind: Kind::Commit,
                        data: PackData::Owned(data),
                    });
                    updates.push(RefUpdate {
                        name: name.to_string(),
                        old: Oid::ZERO,
                        new: oid,
                    });
                    new_commit = Some(oid);
                    new_root = Some(root);
                }
                Special::DeleteRefIfEmpty => {
                    let Some(c) = view.commit else {
                        return Ok(vec![Ok(WriteResult {
                            found: false,
                            ..Default::default()
                        })]);
                    };
                    if view.root.is_some_and(|r| r != empty_tree()) {
                        return Ok(vec![Err(err!(
                            NotEmpty,
                            "The bucket you tried to delete is not empty"
                        ))]);
                    }
                    updates.push(RefUpdate {
                        name: name.to_string(),
                        old: c,
                        new: Oid::ZERO,
                    });
                }
                Special::None => {
                    let plan = self
                        .with_trees(false, |trees| plan_batch(trees, &view, reqs))
                        .await?;
                    statuses = plan.statuses;
                    let root = plan.root.unwrap_or_else(empty_tree);
                    let changed = match view.root {
                        Some(r) => r != root,
                        None => plan.root.is_some(),
                    };
                    if !changed {
                        return Ok(statuses
                            .into_iter()
                            .map(|s| {
                                s.map(|resolved| WriteResult {
                                    commit: view.commit,
                                    changed: false,
                                    found: true,
                                    resolved,
                                })
                            })
                            .collect());
                    }
                    // Only send blobs the server does not have and trees we created.
                    let known = self.known.borrow();
                    let uploaded = self.api_blobs.borrow();
                    let mut sent = HashSet::new();
                    for (req, st) in reqs.iter().zip(&statuses) {
                        if st.is_err() {
                            continue;
                        }
                        for op in &req.ops {
                            if let Op::Put { content, oid, .. } = op {
                                if !sent.insert(*oid) {
                                    continue;
                                }
                                if !known.contains(oid) {
                                    objects.push(PackObject {
                                        kind: Kind::Blob,
                                        data: PackData::Chunks(content.slices()),
                                    });
                                    sent_blobs.push(*oid);
                                } else if uploaded.contains(oid) {
                                    api_skipped.push(*oid);
                                }
                            }
                        }
                    }
                    drop(uploaded);
                    drop(known);
                    if plan.root.is_none() {
                        objects.push(PackObject {
                            kind: Kind::Tree,
                            data: PackData::Owned(Vec::new()),
                        });
                    }
                    {
                        let trees = self.trees.borrow();
                        let mut stack = vec![root];
                        let mut seen = HashSet::new();
                        while let Some(t) = stack.pop() {
                            if !plan.produced.contains(&t) || !seen.insert(t) {
                                continue;
                            }
                            let obj = trees
                                .get(&t)
                                .ok_or_else(|| err!(Internal, "planned tree evicted"))?;
                            objects.push(PackObject {
                                kind: Kind::Tree,
                                data: PackData::Owned(obj.data.clone()),
                            });
                            for e in crate::git::object::parse_tree(&obj.data)? {
                                if e.is_tree() {
                                    stack.push(e.oid);
                                }
                            }
                        }
                    }
                    let labels: Vec<&str> = reqs
                        .iter()
                        .zip(&statuses)
                        .filter(|(_, s)| s.is_ok())
                        .map(|(r, _)| r.label.as_str())
                        .collect();
                    let message = if labels.len() == 1 {
                        labels[0].to_string()
                    } else {
                        format!("{} changes\n\n{}", labels.len(), labels.join("\n"))
                    };
                    let parents: Vec<Oid> = view.commit.into_iter().collect();
                    let data = encode_commit(root, &parents, &ident, now, &message);
                    let oid = hash_object(Kind::Commit, &data);
                    objects.push(PackObject {
                        kind: Kind::Commit,
                        data: PackData::Owned(data),
                    });
                    updates.push(RefUpdate {
                        name: name.to_string(),
                        old: view.commit.unwrap_or(Oid::ZERO),
                        new: oid,
                    });
                    new_commit = Some(oid);
                    new_root = Some(root);
                }
            }

            let outcome = self
                .push(&updates, &objects, Some((name, view.commit)))
                .await;
            drop(objects);
            match outcome {
                Ok(PushOutcome::Accepted) => {
                    bump(&self.stats.commits, 1);
                    {
                        // Now referenced by a commit: like any other blob.
                        let mut uploaded = self.api_blobs.borrow_mut();
                        for o in &api_skipped {
                            uploaded.remove(o);
                        }
                    }
                    self.set_head(name, new_commit);
                    if let (Some(c), Some(root)) = (new_commit, new_root) {
                        self.commits.borrow_mut().insert(
                            c,
                            CommitMeta {
                                tree: root,
                                time: now,
                            },
                        );
                    }
                    self.known.borrow_mut().extend(sent_blobs.iter().copied());
                    for req in reqs {
                        for op in &req.ops {
                            if let Op::Put { oid, meta, .. } = op {
                                self.remember_meta(*oid, *meta, true).await;
                            }
                        }
                    }
                    let found = special != Special::DeleteRefIfEmpty || view.commit.is_some();
                    return Ok(statuses
                        .into_iter()
                        .map(|s| {
                            s.map(|resolved| WriteResult {
                                commit: new_commit,
                                changed: true,
                                found,
                                resolved,
                            })
                        })
                        .collect());
                }
                Ok(PushOutcome::Moved(actual)) => {
                    self.set_head(name, actual);
                    fresh = false;
                    last = "ref moved".into();
                }
                Ok(PushOutcome::Rejected(reason)) if is_race(&reason) => {
                    fresh = true;
                    last = reason;
                }
                // The server did not accept a reference to a blob uploaded
                // with the REST API (not yet reachable): send it this time.
                Ok(PushOutcome::Rejected(reason)) if !api_skipped.is_empty() => {
                    self.forget_api_blobs(&api_skipped);
                    last = reason;
                }
                Err(e) if e.kind == ErrorKind::Rejected && !api_skipped.is_empty() => {
                    self.forget_api_blobs(&api_skipped);
                    last = e.msg;
                }
                Ok(PushOutcome::Rejected(reason)) => {
                    bail!(Rejected, "push to {name} was rejected: {reason}")
                }
                Err(e) if retryable(&e) => {
                    // The outcome is unknown: check whether our commit landed.
                    let now_head = self.head(name, 0).await?;
                    if now_head.is_some() && now_head == new_commit {
                        self.set_head(name, new_commit);
                        bump(&self.stats.commits, 1);
                        return Ok(statuses
                            .into_iter()
                            .map(|s| {
                                s.map(|resolved| WriteResult {
                                    commit: new_commit,
                                    changed: true,
                                    found: true,
                                    resolved,
                                })
                            })
                            .collect());
                    }
                    last = e.msg;
                    fresh = false;
                }
                Err(e) => return Err(e),
            }
        }
        Err(Error::new(
            ErrorKind::Conflict,
            format!("too many concurrent updates ({last})"),
        ))
    }

    async fn push(
        &self,
        updates: &[RefUpdate],
        objects: &[PackObject<'_>],
        check: Option<(&str, Option<Oid>)>,
    ) -> Result<PushOutcome> {
        if self.http_writes() {
            let ep = self
                .endpoint(&self.repo)
                .ok_or_else(|| err!(Config, "GIT_HTTP_BASE is not configured"))?;
            bump(&self.stats.http, 1);
            let adv = ep.advertisement(&self.p, "git-receive-pack").await?;
            let rp = ReceivePack::handshake(ep.rpc(&self.p, "git-receive-pack", adv)).await?;
            if let Some(moved) = self.check_advertisement(&rp.refs, check) {
                // Nothing was sent; a stateless endpoint needs no abort.
                return Ok(moved);
            }
            bump(&self.stats.pushes, 1);
            bump(&self.stats.http, 1);
            let (_, report) = rp.push(updates, objects, self.cfg.pack_compress).await?;
            return push_outcome(updates, report);
        }
        let mut conn = self.acquire().await?;
        let r = async {
            let ch = conn
                .sess
                .exec(&format!("git-receive-pack '{}'", self.path), &[])
                .await?;
            let rp = ReceivePack::handshake(ch).await?;
            if let Some(moved) = self.check_advertisement(&rp.refs, check) {
                rp.abort().await?.close().await?;
                return Ok(moved);
            }
            bump(&self.stats.pushes, 1);
            let (io, report) = rp.push(updates, objects, self.cfg.pack_compress).await?;
            io.close().await?;
            push_outcome(updates, report)
        }
        .await;
        self.finish(conn, &r);
        r
    }

    /// Learn every tracked head from a receive-pack advertisement (an
    /// authoritative, free snapshot), and report whether the pushed ref has
    /// moved since the commit was planned.
    fn check_advertisement(
        &self,
        refs: &HashMap<String, Oid>,
        check: Option<(&str, Option<Oid>)>,
    ) -> Option<PushOutcome> {
        let tracked: Vec<String> = self.heads.borrow().keys().cloned().collect();
        for name in tracked {
            self.set_head(&name, refs.get(&name).copied());
        }
        let (name, expected) = check?;
        let actual = refs.get(name).copied();
        // A missing ref may just be hidden from the advertisement; let the push decide.
        (actual.is_some() && actual != expected).then_some(PushOutcome::Moved(actual))
    }
}

fn push_outcome(updates: &[RefUpdate], report: PushReport) -> Result<PushOutcome> {
    if let Some(e) = report.unpack_error {
        bail!(Rejected, "git server failed to unpack objects: {e}");
    }
    Ok(match report.rejection(&updates[0].name) {
        None => PushOutcome::Accepted,
        Some(reason) => PushOutcome::Rejected(reason),
    })
}

/// Resolve `key` at a ref or commit of another repository and fetch its blob.
async fn foreign_read<I: GitIo>(
    up: &mut UploadPack<I>,
    spec: &RefSpec,
    version: Option<Oid>,
    key: &str,
    max: usize,
) -> Result<(Oid, Vec<u8>)> {
    let commit = match version {
        Some(v) => v,
        None => {
            let target = match spec {
                RefSpec::Default => "HEAD".to_string(),
                RefSpec::Ref(r) => r.clone(),
            };
            let refs = up.ls_refs(&[&target]).await?;
            refs.iter()
                .find(|r| r.name == target)
                .and_then(|r| r.oid)
                .ok_or_else(|| err!(NotFound, "The specified key does not exist."))?
        }
    };
    let mut parser = PackParser::new(max).without_checksum();
    up.fetch(&[commit], Some(1), Some("blob:none"), &mut parser)
        .await?;
    let store = parser.finish()?;
    let info = parse_commit(
        &store
            .get(&commit)
            .ok_or_else(|| err!(NotFound, "version not found"))?
            .data,
    )?;
    let e = store
        .lookup(&info.tree, key)?
        .filter(|e| e.is_blob())
        .ok_or_else(|| err!(NotFound, "The specified key does not exist."))?;
    let mut parser = PackParser::new(max).without_checksum();
    up.fetch(&[e.oid], None, None, &mut parser).await?;
    let mut store = parser.finish()?;
    let data = store
        .objects
        .remove(&e.oid)
        .ok_or_else(|| err!(Protocol, "blob missing"))?
        .data;
    Ok((e.oid, data))
}

fn is_race(reason: &str) -> bool {
    let r = reason.to_ascii_lowercase();
    [
        "stale info",
        "fetch first",
        "non-fast-forward",
        "failed to update ref",
        "lock",
        "already exists",
        "incorrect old value",
        "expected",
    ]
    .iter()
    .any(|p| r.contains(p))
}

fn lookup_blob(trees: &ObjectStore, root: Option<Oid>, key: &str) -> Result<Option<TreeEntry>> {
    match root {
        Some(r) => Ok(trees.lookup(&r, key)?.filter(|e| e.is_blob())),
        None => Ok(None),
    }
}

/// Apply each request on top of the previous one. A request that fails (a
/// precondition, a file/directory conflict) is rejected on its own; the rest
/// of the batch still commits.
fn plan_batch(trees: &mut ObjectStore, view: &View, reqs: &[WriteReq]) -> Result<Planned> {
    let mut root = view.root;
    let mut produced = HashSet::new();
    let mut statuses = Vec::with_capacity(reqs.len());
    for req in reqs {
        match plan_one(trees, root, req, &mut produced) {
            Ok((r, resolved)) => {
                root = r;
                statuses.push(Ok(resolved));
            }
            Err(e) if e.kind == ErrorKind::MissingObject => return Err(e),
            Err(e) => statuses.push(Err(e)),
        }
    }
    Ok(Planned {
        root,
        statuses,
        produced,
    })
}

fn plan_one(
    trees: &mut ObjectStore,
    root: Option<Oid>,
    req: &WriteReq,
    produced: &mut HashSet<Oid>,
) -> Result<(Option<Oid>, Vec<Oid>)> {
    let mut edits = Vec::new();
    let mut resolved = Vec::new();
    for op in &req.ops {
        match op {
            Op::Put { key, oid, .. } => {
                if req.if_none_match && lookup_blob(trees, root, key)?.is_some() {
                    bail!(
                        Precondition,
                        "At least one of the pre-conditions you specified did not hold"
                    );
                }
                edits.push(Edit {
                    path: split_key(key),
                    blob: Some(*oid),
                });
            }
            Op::PutExisting { key, oid } => edits.push(Edit {
                path: split_key(key),
                blob: Some(*oid),
            }),
            Op::Copy { key, src } => {
                let e = lookup_blob(trees, root, src)?
                    .ok_or_else(|| err!(NotFound, "The specified key does not exist."))?;
                resolved.push(e.oid);
                edits.push(Edit {
                    path: split_key(key),
                    blob: Some(e.oid),
                });
            }
            Op::Delete { key } => edits.push(Edit {
                path: split_key(key),
                blob: None,
            }),
        }
    }
    let mut out = Vec::new();
    let new_root = apply_edits(trees, root, &edits, &mut out)?;
    for (oid, data) in out {
        produced.insert(oid);
        trees.objects.insert(
            oid,
            Object {
                kind: Kind::Tree,
                data,
            },
        );
    }
    Ok((new_root, resolved))
}
