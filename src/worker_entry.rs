//! Cloudflare Workers glue.
//!
//! * The front worker (`fetch`) reads the (unverified) access key and bucket,
//!   and forwards the request to that repository's Durable Object, placed near
//!   GitHub. Unsigned GET/HEAD requests for a bucket listed in
//!   `PUBLIC_BUCKETS` are forwarded too, as anonymous reads.
//! * For GetObject the Durable Object answers with metadata only, and the
//!   front worker streams the body from, in order: the edge cache, the raw
//!   file host (`raw.githubusercontent.com`, addressed by commit), or the
//!   Durable Object. Blobs are content-addressed, so cached copies never go
//!   stale, and bodies from the cache or the raw host never pass through wasm.
//! * The Durable Object (`RepoObject`) verifies the signature and runs the S3
//!   operation on its long-lived `RepoService` (git over HTTPS or persistent
//!   SSH connections, caches, write coalescing). Multipart parts are staged
//!   in its SQLite storage.
//! * The admin panel's API (`/__admin/*`) is served by one more object of
//!   the same class, named [`admin::OBJECT_NAME`], which also stores the
//!   configuration the panel manages. Workers cache it for
//!   `ADMIN_CONFIG_TTL_SECS`; the front worker tells repository objects
//!   which version it used, so they reload when it changes.

use crate::admin::{self, AdminStore, StoredConfig};
use crate::config::{Config, PublicBucket};
use crate::err;
use crate::platform::{HttpExchange, HttpHead, PartInfo, Platform, UploadInfo};
use crate::s3::{
    admit, bucket_and_key, handle, parse_range, public_target, route_target, HttpRequest,
    HttpResponse, H_BLOB, H_BODY, H_RAW, H_SIZE,
};
use crate::service::RepoService;
use futures_channel::{mpsc, oneshot};
use futures_util::{SinkExt, StreamExt};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;
use wasm_bindgen::JsValue;
use worker::{
    durable_object, event, kv::KvStore, ByteStream, Cache, Context, Date, Delay, DurableObject,
    Env, Fetch, Headers, Method, Request, RequestInit, Response, ResponseBuilder, Socket,
    SqlStorage, SqlStorageValue, State, Stub,
};

const H_OWNER: &str = "x-github2s3-owner";
const H_REPO: &str = "x-github2s3-repo";
const H_HOST: &str = "x-github2s3-host";
const H_EDGE: &str = "x-github2s3-edge";
const H_INTERNAL: &str = "x-github2s3-internal";
/// Name of the public bucket an anonymous request reads.
const H_PUBLIC: &str = "x-github2s3-public";
/// Status the raw file host answered before the body was asked from the repository.
const H_RAW_FAILED: &str = "x-github2s3-raw-failed";
/// Where a GetObject body came from (debug headers only).
const H_SOURCE: &str = "x-github2s3-source";
/// Version of the stored configuration the front worker used.
const H_CONFIG: &str = "x-github2s3-config";
const INTERNAL_PREFIX: &str = "x-github2s3-";
/// Part data is stored in rows of at most this size (SQLite row limit is 2 MB).
const CHUNK: usize = 1024 * 1024;
/// Keepalive pings stop when the repository has seen no request for this long.
const KEEPALIVE_WINDOW_MS: u64 = 10 * 60 * 1000;

pub struct WorkerPlatform {
    kv: Option<KvStore>,
    sql: Option<SqlStorage>,
}

/// An outgoing `fetch`, started at once so its request body can be streamed
/// through a channel while the runtime sends it.
pub struct WorkerHttp {
    tx: Option<mpsc::Sender<std::result::Result<JsValue, JsValue>>>,
    rx: Option<oneshot::Receiver<worker::Result<Response>>>,
    body: Option<ByteStream>,
}

impl HttpExchange for WorkerHttp {
    async fn send(&mut self, data: &[u8]) -> crate::Result<()> {
        let tx = self
            .tx
            .as_mut()
            .ok_or_else(|| err!(Internal, "HTTP request has no body"))?;
        let chunk = worker::js_sys::Uint8Array::from(data);
        if tx.send(Ok(chunk.into())).await.is_err() {
            // The request has already ended (e.g. an early error response):
            // `response` reports what happened.
            self.tx = None;
        }
        Ok(())
    }

    async fn response(&mut self) -> crate::Result<HttpHead> {
        self.tx = None; // ends the request body
        let rx = self
            .rx
            .take()
            .ok_or_else(|| err!(Internal, "HTTP response already read"))?;
        let mut resp = rx
            .await
            .map_err(|_| err!(Io, "HTTP request was dropped"))?
            .map_err(|e| err!(Io, "HTTP request failed: {e}"))?;
        let head = HttpHead {
            status: resp.status_code(),
            headers: resp
                .headers()
                .entries()
                .map(|(k, v)| (k.to_ascii_lowercase(), v))
                .collect(),
        };
        self.body = resp.stream().ok();
        Ok(head)
    }

    async fn chunk(&mut self) -> crate::Result<Option<Vec<u8>>> {
        let Some(b) = self.body.as_mut() else {
            return Ok(None);
        };
        match b.next().await {
            None => Ok(None),
            Some(Ok(c)) => Ok(Some(c)),
            Some(Err(e)) => Err(err!(Io, "reading HTTP response: {e}")),
        }
    }
}

fn cache_url(key: &str) -> String {
    format!("https://github2s3.internal/{key}")
}

fn sql_int(v: &SqlStorageValue) -> i64 {
    match v {
        SqlStorageValue::Integer(i) => *i,
        SqlStorageValue::Float(f) => *f as i64,
        SqlStorageValue::String(s) => s.parse().unwrap_or(0),
        _ => 0,
    }
}

fn sql_str(v: &SqlStorageValue) -> String {
    match v {
        SqlStorageValue::String(s) => s.clone(),
        _ => String::new(),
    }
}

fn sql_rows(
    sql: &SqlStorage,
    q: &str,
    args: Vec<SqlStorageValue>,
) -> crate::Result<Vec<Vec<SqlStorageValue>>> {
    let cursor = sql
        .exec(q, args)
        .map_err(|e| err!(Internal, "storage: {e}"))?;
    cursor
        .raw()
        .collect::<worker::Result<Vec<_>>>()
        .map_err(|e| err!(Internal, "storage: {e}"))
}

impl WorkerPlatform {
    fn rows(
        &self,
        q: &str,
        args: Vec<SqlStorageValue>,
    ) -> crate::Result<Vec<Vec<SqlStorageValue>>> {
        let sql = self
            .sql
            .as_ref()
            .ok_or_else(|| err!(Internal, "durable storage unavailable"))?;
        sql_rows(sql, q, args)
    }
}

/// The admin object's key/value table.
struct SqlStore(SqlStorage);

const ADMIN_SCHEMA: &str =
    "CREATE TABLE IF NOT EXISTS admin_kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);";

impl SqlStore {
    fn open(state: &State) -> Self {
        let sql = state.storage().sql();
        let _ = sql.exec(ADMIN_SCHEMA, None);
        SqlStore(sql)
    }
}

impl AdminStore for SqlStore {
    fn get(&self, key: &str) -> crate::Result<Option<String>> {
        let rows = sql_rows(
            &self.0,
            "SELECT v FROM admin_kv WHERE k = ?",
            vec![key.into()],
        )?;
        Ok(rows.first().map(|r| sql_str(&r[0])))
    }

    fn put(&self, key: &str, value: &str) -> crate::Result<()> {
        sql_rows(
            &self.0,
            "INSERT OR REPLACE INTO admin_kv (k, v) VALUES (?, ?)",
            vec![key.into(), value.into()],
        )?;
        Ok(())
    }
}

impl Platform for WorkerPlatform {
    type Stream = Socket;
    type Http = WorkerHttp;

    async fn connect(&self, host: &str, port: u16) -> crate::Result<Socket> {
        let s = Socket::builder()
            .connect(host, port)
            .map_err(|e| err!(Io, "connect {host}:{port}: {e}"))?;
        s.opened()
            .await
            .map_err(|e| err!(Io, "connect {host}:{port}: {e}"))?;
        Ok(s)
    }

    async fn http(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: bool,
    ) -> crate::Result<WorkerHttp> {
        let bad = |e: worker::Error| err!(Internal, "HTTP request to {url}: {e}");
        let h = Headers::new();
        for (k, v) in headers {
            h.set(k, v).map_err(bad)?;
        }
        let mut init = RequestInit::new();
        init.with_method(Method::from(method.to_string()))
            .with_headers(h);
        let tx = if body {
            let (tx, rx) = mpsc::channel::<std::result::Result<JsValue, JsValue>>(4);
            let stream = wasm_streams::ReadableStream::from_stream(rx).into_raw();
            init.with_body(Some(stream.into()));
            Some(tx)
        } else {
            None
        };
        let req = Request::new_with_init(url, &init).map_err(bad)?;
        let (done, rx) = oneshot::channel();
        worker::wasm_bindgen_futures::spawn_local(async move {
            let _ = done.send(Fetch::Request(req).send().await);
        });
        Ok(WorkerHttp {
            tx,
            rx: Some(rx),
            body: None,
        })
    }

    fn now_ms(&self) -> u64 {
        Date::now().as_millis()
    }

    async fn cache_get(&self, key: &str) -> Option<String> {
        if let Some(kv) = &self.kv {
            return kv.get(key).text().await.ok().flatten();
        }
        let mut r = Cache::default()
            .get(cache_url(key), false)
            .await
            .ok()
            .flatten()?;
        r.text().await.ok()
    }

    async fn cache_put(&self, key: &str, value: String) {
        if let Some(kv) = &self.kv {
            if let Ok(b) = kv.put(key, value) {
                let _ = b.execute().await;
            }
            return;
        }
        if let Ok(mut r) = Response::ok(value) {
            let _ = r
                .headers_mut()
                .set("cache-control", "public, max-age=31536000, immutable");
            let _ = Cache::default().put(cache_url(key), r).await;
        }
    }

    async fn mp_create(&self, id: &str, info: &UploadInfo) -> crate::Result<()> {
        self.rows(
            "INSERT INTO mp_uploads (id, key, region, created) VALUES (?, ?, ?, ?)",
            vec![
                id.into(),
                info.key.as_str().into(),
                info.region.as_str().into(),
                SqlStorageValue::Integer(info.created),
            ],
        )?;
        Ok(())
    }

    async fn mp_get(&self, id: &str) -> crate::Result<Option<UploadInfo>> {
        let rows = self.rows(
            "SELECT key, region, created FROM mp_uploads WHERE id = ?",
            vec![id.into()],
        )?;
        Ok(rows.first().map(|r| UploadInfo {
            key: sql_str(&r[0]),
            region: sql_str(&r[1]),
            created: sql_int(&r[2]),
        }))
    }

    async fn mp_list(&self) -> crate::Result<Vec<(String, UploadInfo)>> {
        let rows = self.rows("SELECT id, key, region, created FROM mp_uploads", vec![])?;
        Ok(rows
            .iter()
            .map(|r| {
                (
                    sql_str(&r[0]),
                    UploadInfo {
                        key: sql_str(&r[1]),
                        region: sql_str(&r[2]),
                        created: sql_int(&r[3]),
                    },
                )
            })
            .collect())
    }

    async fn mp_put_part(&self, id: &str, part: &PartInfo, data: &[u8]) -> crate::Result<()> {
        let p = SqlStorageValue::Integer(part.part as i64);
        self.rows(
            "DELETE FROM mp_chunks WHERE id = ? AND part = ?",
            vec![id.into(), p.clone()],
        )?;
        for (seq, chunk) in data.chunks(CHUNK).enumerate() {
            self.rows(
                "INSERT INTO mp_chunks (id, part, seq, data) VALUES (?, ?, ?, ?)",
                vec![
                    id.into(),
                    p.clone(),
                    SqlStorageValue::Integer(seq as i64),
                    chunk.to_vec().into(),
                ],
            )?;
        }
        self.rows(
            "INSERT OR REPLACE INTO mp_parts (id, part, size, md5, time) VALUES (?, ?, ?, ?, ?)",
            vec![
                id.into(),
                p,
                SqlStorageValue::Integer(part.size as i64),
                part.etag.as_str().into(),
                SqlStorageValue::Integer(part.time),
            ],
        )?;
        Ok(())
    }

    async fn mp_parts(&self, id: &str) -> crate::Result<Vec<PartInfo>> {
        let rows = self.rows(
            "SELECT part, size, md5, time FROM mp_parts WHERE id = ? ORDER BY part",
            vec![id.into()],
        )?;
        Ok(rows
            .iter()
            .map(|r| PartInfo {
                part: sql_int(&r[0]) as u32,
                size: sql_int(&r[1]) as u64,
                etag: sql_str(&r[2]),
                time: sql_int(&r[3]),
            })
            .collect())
    }

    async fn mp_part_data(&self, id: &str, part: u32) -> crate::Result<Vec<u8>> {
        let rows = self.rows(
            "SELECT data FROM mp_chunks WHERE id = ? AND part = ? ORDER BY seq",
            vec![id.into(), SqlStorageValue::Integer(part as i64)],
        )?;
        let mut out = Vec::new();
        for r in rows {
            if let SqlStorageValue::Blob(b) = &r[0] {
                out.extend_from_slice(b);
            }
        }
        Ok(out)
    }

    async fn mp_delete(&self, id: &str) -> crate::Result<()> {
        for t in ["mp_chunks", "mp_parts", "mp_uploads"] {
            self.rows(&format!("DELETE FROM {t} WHERE id = ?"), vec![id.into()])?;
        }
        Ok(())
    }
}

fn lookup(env: &Env, key: &str) -> Option<String> {
    env.secret(key)
        .ok()
        .map(|s| s.to_string())
        .or_else(|| env.var(key).ok().map(|v| v.to_string()))
}

fn load_config(env: &Env) -> std::result::Result<Config, String> {
    Config::from_lookup(|k| lookup(env, k))
        .map_err(|e| format!("worker configuration error: {}", e.msg))
}

fn admin_enabled(env: &Env) -> bool {
    admin::enabled(&|k: &str| lookup(env, k))
}

fn admin_stub(env: &Env) -> worker::Result<Stub> {
    env.durable_object("REPO")?.get_by_name(admin::OBJECT_NAME)
}

/// The configuration stored by the admin panel.
async fn fetch_stored(env: &Env) -> std::result::Result<StoredConfig, String> {
    let fail = |e: String| format!("loading the stored configuration: {e}");
    let go = async {
        let h = Headers::new();
        h.set(H_INTERNAL, "config")?;
        let mut init = RequestInit::new();
        init.with_method(Method::Get).with_headers(h);
        let req = Request::new_with_init("https://admin.internal/config", &init)?;
        let mut resp = admin_stub(env)?.fetch_with_request(req).await?;
        let status = resp.status_code();
        Ok::<_, worker::Error>((status, resp.text().await?))
    };
    let (status, text) = go.await.map_err(|e| fail(e.to_string()))?;
    if status != 200 {
        return Err(fail(format!("status {status}: {text}")));
    }
    serde_json::from_str(&text).map_err(|e| fail(e.to_string()))
}

/// The environment with the stored configuration laid over it.
fn build_config(env: &Env, stored: &StoredConfig) -> std::result::Result<Config, String> {
    stored
        .build(|k| lookup(env, k))
        .map_err(|e| format!("worker configuration error: {}", e.msg))
}

/// The front worker's copy of the configuration (per isolate).
struct FrontConfig {
    cfg: Rc<Config>,
    version: u64,
    loaded: u64,
}

thread_local! {
    static FRONT: RefCell<Option<FrontConfig>> = const { RefCell::new(None) };
    /// When a background reload started (0 = none running).
    static RELOADING: Cell<u64> = const { Cell::new(0) };
}

async fn reload_front(env: &Env) -> std::result::Result<(Rc<Config>, u64), String> {
    let stored = fetch_stored(env).await?;
    let cfg = Rc::new(build_config(env, &stored)?);
    FRONT.with(|f| {
        let mut slot = f.borrow_mut();
        // A slower reload that started earlier never replaces a newer copy.
        if slot.as_ref().is_some_and(|c| c.version > stored.version) {
            return;
        }
        *slot = Some(FrontConfig {
            cfg: cfg.clone(),
            version: stored.version,
            loaded: Date::now().as_millis(),
        })
    });
    Ok((cfg, stored.version))
}

/// The configuration for a front worker request, and the stored version it
/// includes (`None` with the admin panel off: environment only). A copy
/// older than `ADMIN_CONFIG_TTL_SECS` still serves the request while a
/// fresh one loads in the background.
async fn front_config(
    env: &Env,
    ctx: &Context,
) -> std::result::Result<(Rc<Config>, Option<u64>), String> {
    if !admin_enabled(env) {
        return load_config(env).map(|c| (Rc::new(c), None));
    }
    let now = Date::now().as_millis();
    let cached = FRONT.with(|f| {
        f.borrow()
            .as_ref()
            .map(|c| (c.cfg.clone(), c.version, c.loaded))
    });
    let Some((cfg, version, loaded)) = cached else {
        return reload_front(env).await.map(|(c, v)| (c, Some(v)));
    };
    let ttl = admin::config_ttl_ms(&|k: &str| lookup(env, k));
    let running = RELOADING.with(Cell::get);
    // A reload that never finished (its isolate task was cut off) does not
    // block the next one forever.
    if now.saturating_sub(loaded) >= ttl && now.saturating_sub(running) > 30_000 {
        RELOADING.with(|r| r.set(now));
        let env = env.clone();
        ctx.wait_until(async move {
            let _ = reload_front(&env).await;
            RELOADING.with(|r| r.set(0));
        });
    }
    Ok((cfg, Some(version)))
}

/// `/__admin/*`: CORS preflights are answered here, everything else by the
/// admin object.
async fn admin_front(req: Request, env: &Env, http: &HttpRequest) -> worker::Result<Response> {
    let cors = admin::cors_headers(&|k: &str| lookup(env, k), http);
    let resp = if http.method == "OPTIONS" {
        Response::empty()?.with_status(204)
    } else {
        let h = Headers::new();
        for (k, v) in &http.headers {
            if k == "authorization" || k == "content-type" {
                h.set(k, v)?;
            }
        }
        h.set(H_INTERNAL, "admin")?;
        let mut init = RequestInit::new();
        init.with_method(req.method()).with_headers(h);
        if http.method != "GET" && http.method != "HEAD" {
            init.with_body(req.inner().body().map(JsValue::from));
        }
        let url = format!("https://admin.internal{}", http.path);
        let resp = admin_stub(env)?
            .fetch_with_request(Request::new_with_init(&url, &init)?)
            .await?;
        if resp.headers().get(admin::H_VERSION)?.is_some() {
            // The configuration changed: this isolate reloads it at once.
            FRONT.with(|f| *f.borrow_mut() = None);
        }
        resp
    };
    let h = public_headers(resp.headers())?;
    for (k, v) in cors {
        h.set(&k, &v)?;
    }
    Ok(resp.with_headers(h))
}

fn to_response(r: HttpResponse) -> worker::Result<Response> {
    let mut resp = if r.body.is_empty() {
        Response::empty()?
    } else {
        Response::from_bytes(r.body)?
    };
    resp = resp.with_status(r.status);
    let h = resp.headers_mut();
    for (k, v) in r.headers {
        h.set(&k, &v)?;
    }
    Ok(resp)
}

fn plain_error(status: u16, code: &str, msg: &str) -> worker::Result<Response> {
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{code}</Code><Message>{}</Message></Error>",
        crate::s3::xml::escape(msg)
    );
    to_response(HttpResponse::xml(status, body.into_bytes()))
}

/// (method, raw path, raw query, lowercase headers)
type Parts = (String, String, String, Vec<(String, String)>);

fn request_parts(req: &Request) -> worker::Result<Parts> {
    let url = req.url()?;
    let method = req.method().to_string().to_ascii_uppercase();
    let headers: Vec<(String, String)> = req
        .headers()
        .entries()
        .map(|(k, v)| (k.to_ascii_lowercase(), v))
        .collect();
    Ok((
        method,
        url.path().to_string(),
        url.query().unwrap_or("").to_string(),
        headers,
    ))
}

/// Copy response headers, dropping the internal ones (except debug stats).
fn public_headers(h: &Headers) -> worker::Result<Headers> {
    let out = Headers::new();
    for (k, v) in h.entries() {
        if !k.starts_with(INTERNAL_PREFIX) || k == "x-github2s3-stats" {
            out.set(&k, &v)?;
        }
    }
    Ok(out)
}

/// The same response without internal headers.
fn strip_internal(resp: Response) -> worker::Result<Response> {
    let h = public_headers(resp.headers())?;
    Ok(resp.with_headers(h))
}

// ------------------------------------------------------------------ front worker

#[event(fetch)]
pub async fn fetch(mut req: Request, env: Env, ctx: Context) -> worker::Result<Response> {
    let (method, path, query, mut headers) = request_parts(&req)?;
    // Clients must never be able to speak the internal protocol.
    headers.retain(|(k, _)| !k.starts_with(INTERNAL_PREFIX));
    let host = headers
        .iter()
        .find(|(k, _)| k == "host")
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| {
            req.url()
                .ok()
                .and_then(|u| u.host_str().map(String::from))
                .unwrap_or_default()
        });
    let http = HttpRequest {
        method: method.clone(),
        path,
        query: query.clone(),
        host: host.clone(),
        headers: headers.clone(),
    };
    // The admin API works even while the configuration is invalid, so the
    // panel can fix it.
    if admin::is_admin_request(&http) && admin_enabled(&env) {
        return admin_front(req, &env, &http).await;
    }
    let (cfg, config_version) = match front_config(&env, &ctx).await {
        Ok(c) => c,
        Err(e) => return plain_error(500, "InternalError", &e),
    };

    // Reject oversized bodies before buffering them (allow framing overhead for aws-chunked).
    let limit = cfg.max_object_size + cfg.max_object_size / 16 + 64 * 1024;
    let declared = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > limit) {
        return plain_error(
            400,
            "EntityTooLarge",
            "Your proposed upload exceeds the maximum allowed object size.",
        );
    }
    if cfg.bench && method == "GET" && http.path == "/__bench" {
        return bench(&query).await;
    }

    // Signed requests go to the repository of their access key; unsigned
    // reads of a public bucket to the repository it maps to.
    let target = match route_target(&cfg, &http) {
        Some((owner, repo)) => {
            // Verify before involving the repository's Durable Object, so
            // unsigned or forged requests cannot create objects at will.
            if let Err(resp) = admit(&cfg, &http, (Date::now().as_millis() / 1000) as i64) {
                return to_response(resp);
            }
            Some((owner, repo, None))
        }
        None => public_target(&cfg, &http)
            .map(|pb| (pb.owner.clone(), pb.repo.clone(), Some(pb.name.clone()))),
    };
    let Some((owner, repo, public)) = target else {
        // Not addressed to a repository (ListBuckets) or unsigned: answer here.
        let body = if method == "GET" || method == "HEAD" {
            Vec::new()
        } else {
            req.bytes().await?
        };
        let p = WorkerPlatform {
            kv: None,
            sql: None,
        };
        return to_response(handle(&p, &cfg, None, &http, body, false, None).await);
    };

    let is_get_object = method == "GET"
        && matches!(bucket_and_key(&cfg, &http), Ok((Some(_), Some(_))))
        && !["uploadId", "tagging", "acl", "attributes"]
            .iter()
            .any(|q| query.split('&').any(|p| p.split('=').next() == Some(q)));

    let fwd_headers = Headers::new();
    for (k, v) in &headers {
        fwd_headers.append(k, v)?;
    }
    fwd_headers.set(H_OWNER, &owner)?;
    fwd_headers.set(H_REPO, &repo)?;
    fwd_headers.set(H_HOST, &host)?;
    if let Some(v) = config_version {
        fwd_headers.set(H_CONFIG, &v.to_string())?;
    }
    if let Some(name) = &public {
        fwd_headers.set(H_PUBLIC, name)?;
    }
    if is_get_object {
        fwd_headers.set(H_EDGE, "1")?;
    }
    let mut init = RequestInit::new();
    init.with_method(req.method()).with_headers(fwd_headers);
    if method != "GET" && method != "HEAD" {
        init.with_body(req.inner().body().map(JsValue::from));
    }
    let fwd = Request::new_with_init(req.url()?.as_ref(), &init)?;
    let stub = env
        .durable_object("REPO")?
        .get_by_name_with_location_hint(&format!("{owner}/{repo}"), &cfg.location_hint)?;
    let resp = stub.fetch_with_request(fwd).await?;
    if !is_get_object {
        return strip_internal(resp);
    }

    // GetObject: the Durable Object answered with metadata; fetch the body here.
    let edge_body = resp.headers().get(H_BODY)?.as_deref() == Some("edge");
    let oid = resp
        .headers()
        .get(H_BLOB)?
        .filter(|b| b.len() == 40 && b.bytes().all(|c| c.is_ascii_hexdigit()));
    let (true, 200, Some(oid)) = (edge_body, resp.status_code(), oid) else {
        return strip_internal(resp);
    };
    let blob = EdgeBlob {
        oid,
        size: resp
            .headers()
            .get(H_SIZE)?
            .and_then(|s| s.parse::<u64>().ok()),
        raw_url: resp.headers().get(H_RAW)?,
        raw_token: cfg.account(&owner).and_then(|a| a.token.clone()),
        range: headers
            .iter()
            .find(|(k, _)| k == "range")
            .map(|(_, v)| v.clone()),
    };
    let out_headers = public_headers(resp.headers())?;
    out_headers.delete("content-length")?;
    out_headers.delete("content-range")?;
    serve_blob(&ctx, &cfg, &stub, &owner, &repo, &blob, out_headers).await
}

/// Current time in ms. The Workers clock only moves on I/O, so a timer is
/// awaited first: the reading then includes the CPU time spent since the
/// previous one.
async fn tick() -> u64 {
    Delay::from(Duration::from_millis(0)).await;
    Date::now().as_millis()
}

/// `GET /__bench?mb=1&reps=3&op=<name>&budget_ms=10`: time the per-byte
/// operations in this runtime (see `bench::OPS`). With `op`, the request does
/// a single operation, so the CPU time Workers Observability reports for it
/// is exact.
async fn bench(query: &str) -> worker::Result<Response> {
    use crate::bench::{estimates, round, Inputs, OPS};
    let q = crate::util::parse_query(query);
    let get = |k: &str| q.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let num = |k: &str, d: f64| get(k).and_then(|v| v.parse::<f64>().ok()).unwrap_or(d);
    let mb = num("mb", 1.0).clamp(1.0 / 16.0, 32.0);
    let reps = num("reps", 3.0).clamp(1.0, 10.0) as usize;
    let budget = num("budget_ms", 10.0).max(0.1);
    let ops: Vec<(&str, &str)> = OPS
        .iter()
        .filter(|(n, _)| get("op").is_none_or(|o| o == *n))
        .copied()
        .collect();
    if ops.is_empty() {
        return plain_error(400, "InvalidArgument", "unknown op");
    }
    let inputs = Inputs::new((mb * 1048576.0) as usize);
    let mut overhead = u64::MAX;
    for _ in 0..reps {
        let t0 = tick().await;
        overhead = overhead.min(tick().await.saturating_sub(t0));
    }
    let mut results = serde_json::Map::new();
    let mut per_mb = std::collections::HashMap::new();
    for (op, what) in ops {
        let mut best = u64::MAX;
        for _ in 0..reps {
            let t0 = tick().await;
            inputs.run(op);
            best = best.min(tick().await.saturating_sub(t0));
        }
        let ms = best.saturating_sub(overhead) as f64;
        per_mb.insert(op, ms / mb);
        results.insert(
            op.into(),
            serde_json::json!({
                "what": what,
                "ms": ms,
                "ms_per_mb": round(ms / mb),
                "mb_per_s": if ms > 0.0 { Some(round(mb * 1000.0 / ms)) } else { None },
            }),
        );
    }
    let body = serde_json::json!({
        "mb": mb,
        "reps": reps,
        "timer_overhead_ms": overhead,
        "budget_ms": budget,
        "results": results,
        "estimates": estimates(&|o| per_mb.get(o).copied(), budget),
        "note": "Best of `reps` runs, timer overhead subtracted, 1 ms resolution. \
                 Use a larger `mb` for precision, or `op=<name>` and read the request's \
                 CPU time in Workers Observability. On the Free plan a request over \
                 10 ms of CPU is cut off.",
    });
    Response::from_json(&body)
}

/// What the front worker needs to serve a GetObject body.
struct EdgeBlob {
    oid: String,
    size: Option<u64>,
    raw_url: Option<String>,
    raw_token: Option<String>,
    /// The client's Range header.
    range: Option<String>,
}

/// A body ready to be served: the whole blob, or the requested range.
struct Body {
    resp: Response,
    /// `Content-Range` when the source already applied the range.
    partial: Option<String>,
    /// Length of `resp`'s body, when known.
    len: Option<u64>,
}

fn blob_url(oid: &str) -> String {
    format!("https://github2s3.internal/blob/{oid}")
}

fn get_with(url: &str, headers: &[(&str, &str)]) -> worker::Result<Request> {
    let h = Headers::new();
    for (k, v) in headers {
        h.set(k, v)?;
    }
    let mut init = RequestInit::new();
    init.with_method(Method::Get).with_headers(h);
    Request::new_with_init(url, &init)
}

fn invalid_range() -> worker::Result<Response> {
    plain_error(
        416,
        "InvalidRange",
        "The requested range is not satisfiable",
    )
}

/// Content-Length of a response whose body the runtime did not decode.
fn plain_length(r: &Response) -> Option<u64> {
    let encoded = r
        .headers()
        .get("content-encoding")
        .ok()
        .flatten()
        .is_some_and(|e| !e.eq_ignore_ascii_case("identity"));
    if encoded {
        return None;
    }
    r.headers()
        .get("content-length")
        .ok()
        .flatten()?
        .parse()
        .ok()
}

/// Keep a whole blob in the edge cache (its body is teed, not read here).
fn cache_copy(ctx: &Context, oid: &str, resp: &mut Response) -> worker::Result<()> {
    let (_, body) = resp.cloned()?.into_parts();
    let h = Headers::new();
    h.set("cache-control", "public, max-age=31536000, immutable")?;
    let copy = ResponseBuilder::new().with_headers(h).body(body);
    let url = blob_url(oid);
    ctx.wait_until(async move {
        let _ = Cache::default().put(url, copy).await;
    });
    Ok(())
}

/// Serve a GetObject body from the edge cache, the raw file host or the
/// repository's Durable Object, applying the client's Range.
async fn serve_blob(
    ctx: &Context,
    cfg: &Config,
    stub: &Stub,
    owner: &str,
    repo: &str,
    b: &EdgeBlob,
    headers: Headers,
) -> worker::Result<Response> {
    let range = b.range.as_deref();

    // 1. Edge cache (a ranged match lets the cache cut the range itself).
    let cached = match range {
        Some(r) => {
            Cache::default()
                .get(&get_with(&blob_url(&b.oid), &[("range", r)])?, false)
                .await?
        }
        None => Cache::default().get(blob_url(&b.oid), false).await?,
    };
    if let Some(resp) = cached {
        match resp.status_code() {
            416 => return invalid_range(),
            206 | 200 => {
                let partial = resp.headers().get("content-range")?;
                let len = plain_length(&resp);
                let body = Body { resp, partial, len };
                return finish(ctx, cfg, b, body, headers, "cache", false).await;
            }
            _ => {}
        }
    }

    // 2. The raw file host, by commit: no git, no wasm on the body path.
    let mut raw_failed = None;
    if let Some(url) = &b.raw_url {
        let mut h = vec![
            ("user-agent", crate::git::http::USER_AGENT),
            ("accept-encoding", "identity"),
        ];
        let auth = b.raw_token.as_ref().map(|t| format!("token {t}"));
        if let Some(a) = &auth {
            h.push(("authorization", a));
        }
        if let Some(r) = range {
            h.push(("range", r));
        }
        match Fetch::Request(get_with(url, &h)?).send().await {
            Ok(resp) => {
                let status = resp.status_code();
                let partial = resp.headers().get("content-range")?;
                let len = plain_length(&resp);
                let total = partial
                    .as_deref()
                    .and_then(|c| c.rsplit('/').next())
                    .and_then(|t| t.parse::<u64>().ok());
                let consistent = match (status, b.size) {
                    (200, Some(size)) => len.is_none_or(|l| l == size),
                    (206, Some(size)) => total == Some(size),
                    (206, None) => partial.is_some(),
                    _ => true,
                };
                match status {
                    416 => return invalid_range(),
                    200 | 206 if consistent => {
                        let body = Body { resp, partial, len };
                        return finish(ctx, cfg, b, body, headers, "raw", true).await;
                    }
                    s => raw_failed = Some(s),
                }
            }
            Err(_) => raw_failed = Some(0),
        }
    }

    // 3. The repository's Durable Object (reads the blob with git).
    let h = Headers::new();
    h.set(H_INTERNAL, "blob")?;
    h.set(H_OWNER, owner)?;
    h.set(H_REPO, repo)?;
    if let Some(s) = raw_failed {
        h.set(H_RAW_FAILED, &s.to_string())?;
    }
    let mut init = RequestInit::new();
    init.with_method(Method::Get).with_headers(h);
    let req = Request::new_with_init(&format!("https://repo.internal/__blob/{}", b.oid), &init)?;
    let resp = stub.fetch_with_request(req).await?;
    if resp.status_code() != 200 {
        return strip_internal(resp);
    }
    let len = plain_length(&resp);
    let body = Body {
        resp,
        partial: None,
        len,
    };
    finish(ctx, cfg, b, body, headers, "repo", true).await
}

/// Shape the final response: status, length, Range; `cache` keeps a copy of
/// a whole blob in the edge cache.
async fn finish(
    ctx: &Context,
    cfg: &Config,
    b: &EdgeBlob,
    mut body: Body,
    headers: Headers,
    source: &str,
    cache: bool,
) -> worker::Result<Response> {
    if cfg.debug_headers {
        headers.set(H_SOURCE, source)?;
    }
    if let Some(cr) = body.partial.take() {
        // The source applied the range already.
        headers.set("content-range", &cr)?;
        if let Some(l) = body.len {
            headers.set("content-length", &l.to_string())?;
        }
        let (_, rb) = body.resp.into_parts();
        return Ok(ResponseBuilder::new()
            .with_status(206)
            .with_headers(headers)
            .body(rb));
    }
    if let Some(r) = b.range.as_deref() {
        // A range of a whole body: cut it here (this reads the body).
        let data = body.resp.bytes().await?;
        if cache && data.len() <= cfg.max_object_size {
            let mut copy = Response::from_bytes(data.clone())?;
            cache_copy(ctx, &b.oid, &mut copy)?;
        }
        let size = data.len() as u64;
        return match parse_range(r, size) {
            Some(Err(())) => invalid_range(),
            Some(Ok((start, end))) => {
                headers.set("content-range", &format!("bytes {start}-{end}/{size}"))?;
                headers.set("content-length", &(end - start + 1).to_string())?;
                Ok(
                    Response::from_bytes(data[start as usize..=end as usize].to_vec())?
                        .with_status(206)
                        .with_headers(headers),
                )
            }
            None => {
                headers.set("content-length", &size.to_string())?;
                Ok(Response::from_bytes(data)?.with_headers(headers))
            }
        };
    }
    if cache {
        cache_copy(ctx, &b.oid, &mut body.resp)?;
    }
    if let Some(l) = body.len.or(b.size) {
        headers.set("content-length", &l.to_string())?;
    }
    let (_, rb) = body.resp.into_parts();
    Ok(ResponseBuilder::new().with_headers(headers).body(rb))
}

// ------------------------------------------------------------------ durable object

#[durable_object(alarm)]
pub struct RepoObject {
    state: State,
    env: Env,
    /// The configuration and the stored version it includes (0 with the
    /// admin panel off).
    cfg: RefCell<Option<(Rc<Config>, u64)>>,
    svc: RefCell<Option<Rc<RepoService<WorkerPlatform>>>>,
    alarm_set: Cell<bool>,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS mp_uploads (id TEXT PRIMARY KEY, key TEXT NOT NULL, region TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS mp_parts (id TEXT NOT NULL, part INTEGER NOT NULL, size INTEGER NOT NULL, md5 TEXT NOT NULL, time INTEGER NOT NULL, PRIMARY KEY (id, part));
CREATE TABLE IF NOT EXISTS mp_chunks (id TEXT NOT NULL, part INTEGER NOT NULL, seq INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY (id, part, seq));
";

impl RepoObject {
    /// The configuration, reloaded when the front worker used a newer
    /// stored version (`want`) than this object has.
    async fn config(&self, want: Option<u64>) -> std::result::Result<Rc<Config>, String> {
        let cached = self.cfg.borrow().clone();
        if let Some((c, v)) = &cached {
            if want.is_none_or(|w| w <= *v) {
                return Ok(c.clone());
            }
        }
        let (cfg, version) = if admin_enabled(&self.env) {
            let stored = fetch_stored(&self.env).await?;
            let cfg = build_config(&self.env, &stored)?;
            (cfg, stored.version)
        } else {
            (load_config(&self.env)?, 0)
        };
        let mut slot = self.cfg.borrow_mut();
        match slot.as_ref() {
            // A concurrent request loaded a newer one meanwhile.
            Some((c, v)) if *v > version => return Ok(c.clone()),
            // Credentials or settings changed: the next request builds a new
            // service (in-flight ones finish on the old one; pushes are
            // compare-and-swap, so they cannot clobber each other).
            Some((_, v)) if *v != version => *self.svc.borrow_mut() = None,
            _ => {}
        }
        let cfg = Rc::new(cfg);
        *slot = Some((cfg.clone(), version));
        Ok(cfg)
    }

    /// The admin object: the stored configuration, for Workers.
    fn admin_config(&self) -> worker::Result<Response> {
        match admin::stored_config(&SqlStore::open(&self.state)) {
            Ok(c) => Response::from_json(&c),
            Err(e) => plain_error(500, "InternalError", &e.msg),
        }
    }

    /// The admin object: the admin panel's API.
    async fn admin_api(&self, mut req: Request) -> worker::Result<Response> {
        let (method, path, query, headers) = request_parts(&req)?;
        let body = if method == "GET" || method == "HEAD" {
            Vec::new()
        } else {
            req.bytes().await?
        };
        let http = HttpRequest {
            method,
            path,
            query,
            host: String::new(),
            headers,
        };
        let store = SqlStore::open(&self.state);
        let env = |k: &str| lookup(&self.env, k);
        to_response(admin::handle(
            &store,
            &env,
            Date::now().as_millis(),
            &http,
            &body,
        ))
    }

    /// The repository service, created on first use. `None` if the account
    /// is unknown (the signature check will reject the request) and the
    /// request is not an anonymous read of a public bucket.
    fn service(
        &self,
        cfg: &Rc<Config>,
        owner: &str,
        repo: &str,
        public: bool,
    ) -> std::result::Result<Option<Rc<RepoService<WorkerPlatform>>>, String> {
        if let Some(s) = self.svc.borrow().clone() {
            return Ok(Some(s));
        }
        let (name, key, token) = match cfg.account(owner) {
            Some(account) => {
                let key = match &account.key_text {
                    Some(k) => Some(
                        crate::ssh::keys::parse_private_key(k)
                            .map_err(|e| format!("SSH key for '{owner}': {}", e.msg))?,
                    ),
                    None => None,
                };
                (account.name.clone(), key, account.token.clone())
            }
            // A public bucket of an unconfigured owner: anonymous HTTPS reads only.
            None if public => (owner.to_string(), None, None),
            None => return Ok(None),
        };
        let p = WorkerPlatform {
            kv: self.env.kv("BLOB_META").ok(),
            sql: Some(self.state.storage().sql()),
        };
        let svc = Rc::new(RepoService::new(p, cfg.clone(), &name, repo, key, token));
        *self.svc.borrow_mut() = Some(svc.clone());
        Ok(Some(svc))
    }

    /// Schedule the keepalive alarm while SSH connections are open.
    async fn schedule_keepalive(&self, cfg: &Config, svc: &RepoService<WorkerPlatform>) {
        if cfg.ssh_keepalive_secs == 0 || self.alarm_set.get() || svc.ssh_open() == 0 {
            return;
        }
        let at = Duration::from_secs(cfg.ssh_keepalive_secs);
        if self.state.storage().set_alarm(at).await.is_ok() {
            self.alarm_set.set(true);
        }
    }
}

impl DurableObject for RepoObject {
    fn new(state: State, env: Env) -> Self {
        let _ = state.storage().sql().exec(SCHEMA, None);
        Self {
            state,
            env,
            cfg: RefCell::new(None),
            svc: RefCell::new(None),
            alarm_set: Cell::new(false),
        }
    }

    async fn fetch(&self, mut req: Request) -> worker::Result<Response> {
        // Only the front worker sets internal headers (it strips client copies).
        match req.headers().get(H_INTERNAL)?.as_deref() {
            Some("config") => return self.admin_config(),
            Some("admin") => return self.admin_api(req).await,
            _ => {}
        }
        let want = req
            .headers()
            .get(H_CONFIG)?
            .and_then(|v| v.parse::<u64>().ok());
        let cfg = match self.config(want).await {
            Ok(c) => c,
            Err(e) => return plain_error(500, "InternalError", &e),
        };
        let owner = req.headers().get(H_OWNER)?.unwrap_or_default();
        let repo = req.headers().get(H_REPO)?.unwrap_or_default();
        // Only the front worker sets this header (it strips client copies).
        let public: Option<PublicBucket> = match req.headers().get(H_PUBLIC)? {
            Some(name) => match cfg.public_bucket(&name) {
                Some(pb)
                    if pb.owner.eq_ignore_ascii_case(&owner)
                        && pb.repo.eq_ignore_ascii_case(&repo) =>
                {
                    Some(pb.clone())
                }
                _ => return plain_error(403, "AccessDenied", "Access Denied"),
            },
            None => None,
        };
        let svc = match self.service(&cfg, &owner, &repo, public.is_some()) {
            Ok(s) => s,
            Err(e) => return plain_error(500, "InternalError", &e),
        };

        if req.headers().get(H_INTERNAL)?.as_deref() == Some("blob") {
            let path = req.path();
            let oid = path
                .rsplit('/')
                .next()
                .and_then(crate::git::object::Oid::from_hex);
            let raw_failed = req
                .headers()
                .get(H_RAW_FAILED)?
                .and_then(|s| s.parse::<u16>().ok());
            return match (svc, oid) {
                (Some(s), Some(oid)) => {
                    if let Some(status) = raw_failed {
                        s.raw_failed(status);
                    }
                    match s.blob(oid).await {
                        Ok(data) => Response::from_bytes(
                            Rc::try_unwrap(data).unwrap_or_else(|rc| (*rc).clone()),
                        ),
                        Err(e) => {
                            let e = crate::s3::S3Error::from(e);
                            plain_error(e.status, e.code, &e.message)
                        }
                    }
                }
                _ => plain_error(400, "InvalidRequest", "bad internal blob request"),
            };
        }

        let (method, path, query, headers) = request_parts(&req)?;
        let host = req.headers().get(H_HOST)?.unwrap_or_default();
        let edge = req.headers().get(H_EDGE)?.as_deref() == Some("1");
        let headers: Vec<(String, String)> = headers
            .into_iter()
            .filter(|(k, _)| !k.starts_with(INTERNAL_PREFIX))
            .collect();
        let body = if method == "GET" || method == "HEAD" {
            Vec::new()
        } else {
            req.bytes().await?
        };
        let http = HttpRequest {
            method,
            path,
            query,
            host,
            headers,
        };
        let resp = match &svc {
            Some(s) => {
                s.last_request.set(Date::now().as_millis());
                let r = handle(&s.p, &cfg, Some(s), &http, body, edge, public.as_ref()).await;
                self.schedule_keepalive(&cfg, s).await;
                r
            }
            None => {
                handle(
                    &WorkerPlatform {
                        kv: None,
                        sql: None,
                    },
                    &cfg,
                    None,
                    &http,
                    body,
                    edge,
                    public.as_ref(),
                )
                .await
            }
        };
        to_response(resp)
    }

    /// Keepalive: ping idle SSH connections, so the next request does not
    /// pay for a handshake, while the repository is in use.
    async fn alarm(&self) -> worker::Result<Response> {
        self.alarm_set.set(false);
        let (Ok(cfg), Some(svc)) = (self.config(None).await, self.svc.borrow().clone()) else {
            return Response::empty();
        };
        let idle = Date::now()
            .as_millis()
            .saturating_sub(svc.last_request.get());
        if idle > KEEPALIVE_WINDOW_MS {
            return Response::empty(); // let the object go to sleep
        }
        svc.keepalive().await;
        self.schedule_keepalive(&cfg, &svc).await;
        Response::empty()
    }
}
