//! Cloudflare Workers glue.
//!
//! * The front worker (`fetch`) reads the (unverified) access key and bucket,
//!   and forwards the request to that repository's Durable Object, placed near
//!   GitHub. For GetObject it serves the body from the edge cache when the
//!   Durable Object answers with metadata only: blobs are content-addressed,
//!   so cached copies never go stale.
//! * The Durable Object (`RepoObject`) verifies the signature and runs the S3
//!   operation on its long-lived `RepoService` (persistent SSH connections,
//!   caches, write coalescing). Multipart parts are staged in its SQLite storage.

use crate::config::Config;
use crate::err;
use crate::platform::{PartInfo, Platform, UploadInfo};
use crate::s3::{
    bucket_and_key, handle, route_target, HttpRequest, HttpResponse, H_BLOB, H_BODY, H_RANGE,
};
use crate::service::RepoService;
use std::cell::RefCell;
use std::rc::Rc;
use wasm_bindgen::JsValue;
use worker::{
    durable_object, event, kv::KvStore, Cache, Context, Date, DurableObject, Env, Headers, Method,
    Request, RequestInit, Response, Socket, SqlStorage, SqlStorageValue, State, Stub,
};

const H_OWNER: &str = "x-github2s3-owner";
const H_REPO: &str = "x-github2s3-repo";
const H_HOST: &str = "x-github2s3-host";
const H_EDGE: &str = "x-github2s3-edge";
const H_INTERNAL: &str = "x-github2s3-internal";
const INTERNAL_PREFIX: &str = "x-github2s3-";
/// Part data is stored in rows of at most this size (SQLite row limit is 2 MB).
const CHUNK: usize = 1024 * 1024;

pub struct WorkerPlatform {
    kv: Option<KvStore>,
    sql: Option<SqlStorage>,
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
        let cursor = sql
            .exec(q, args)
            .map_err(|e| err!(Internal, "storage: {e}"))?;
        cursor
            .raw()
            .collect::<worker::Result<Vec<_>>>()
            .map_err(|e| err!(Internal, "storage: {e}"))
    }
}

impl Platform for WorkerPlatform {
    type Stream = Socket;

    async fn connect(&self, host: &str, port: u16) -> crate::Result<Socket> {
        let s = Socket::builder()
            .connect(host, port)
            .map_err(|e| err!(Io, "connect {host}:{port}: {e}"))?;
        s.opened()
            .await
            .map_err(|e| err!(Io, "connect {host}:{port}: {e}"))?;
        Ok(s)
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
                part.md5.as_str().into(),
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
                md5: sql_str(&r[2]),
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

// ------------------------------------------------------------------ front worker

#[event(fetch)]
pub async fn fetch(mut req: Request, env: Env, ctx: Context) -> worker::Result<Response> {
    let cfg = match load_config(&env) {
        Ok(c) => c,
        Err(e) => return plain_error(500, "InternalError", &e),
    };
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
    let http = HttpRequest {
        method: method.clone(),
        path,
        query: query.clone(),
        host: host.clone(),
        headers: headers.clone(),
    };

    let Some((owner, repo)) = route_target(&cfg, &http) else {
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
        return to_response(handle(&p, &cfg, None, &http, body, false).await);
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
    let mut resp = stub.fetch_with_request(fwd).await?;
    if !is_get_object {
        return Ok(resp);
    }

    // GetObject: fill or cache the body at the edge.
    let status = resp.status_code();
    let blob = resp.headers().get(H_BLOB)?;
    let edge_body = resp.headers().get(H_BODY)?.as_deref() == Some("edge");
    let range = resp.headers().get(H_RANGE)?;
    let out_headers = public_headers(resp.headers())?;
    let Some(oid) = blob.filter(|b| b.len() == 40 && b.bytes().all(|c| c.is_ascii_hexdigit()))
    else {
        return Ok(resp);
    };
    let body = if edge_body {
        let data = edge_blob(&ctx, &stub, &owner, &repo, &oid, cfg.max_object_size).await?;
        match range
            .as_deref()
            .and_then(|r| r.split_once('-'))
            .and_then(|(a, b)| Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?)))
        {
            Some((a, b)) if b < data.len() && a <= b => data[a..=b].to_vec(),
            _ => data,
        }
    } else {
        let data = resp.bytes().await?;
        if status == 200 && data.len() <= cfg.max_object_size {
            cache_blob(&ctx, &oid, data.clone());
        }
        data
    };
    let r = if body.is_empty() {
        Response::empty()?
    } else {
        Response::from_bytes(body)?
    };
    Ok(r.with_status(status).with_headers(out_headers))
}

fn blob_url(oid: &str) -> String {
    format!("https://github2s3.internal/blob/{oid}")
}

fn cache_blob(ctx: &Context, oid: &str, data: Vec<u8>) {
    let url = blob_url(oid);
    ctx.wait_until(async move {
        if let Ok(mut r) = Response::from_bytes(data) {
            let _ = r
                .headers_mut()
                .set("cache-control", "public, max-age=31536000, immutable");
            let _ = Cache::default().put(url, r).await;
        }
    });
}

/// A blob's bytes: from the edge cache, else from the repository's Durable Object.
async fn edge_blob(
    ctx: &Context,
    stub: &Stub,
    owner: &str,
    repo: &str,
    oid: &str,
    max: usize,
) -> worker::Result<Vec<u8>> {
    if let Some(mut r) = Cache::default().get(blob_url(oid), false).await? {
        return r.bytes().await;
    }
    let h = Headers::new();
    h.set(H_INTERNAL, "blob")?;
    h.set(H_OWNER, owner)?;
    h.set(H_REPO, repo)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Get).with_headers(h);
    let req = Request::new_with_init(&format!("https://repo.internal/__blob/{oid}"), &init)?;
    let mut r = stub.fetch_with_request(req).await?;
    if r.status_code() != 200 {
        return Err(worker::Error::RustError(format!(
            "blob fetch failed: {}",
            r.text().await.unwrap_or_default()
        )));
    }
    let data = r.bytes().await?;
    if data.len() <= max {
        cache_blob(ctx, oid, data.clone());
    }
    Ok(data)
}

// ------------------------------------------------------------------ durable object

#[durable_object(fetch)]
pub struct RepoObject {
    state: State,
    env: Env,
    cfg: RefCell<Option<Rc<Config>>>,
    svc: RefCell<Option<Rc<RepoService<WorkerPlatform>>>>,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS mp_uploads (id TEXT PRIMARY KEY, key TEXT NOT NULL, region TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS mp_parts (id TEXT NOT NULL, part INTEGER NOT NULL, size INTEGER NOT NULL, md5 TEXT NOT NULL, time INTEGER NOT NULL, PRIMARY KEY (id, part));
CREATE TABLE IF NOT EXISTS mp_chunks (id TEXT NOT NULL, part INTEGER NOT NULL, seq INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY (id, part, seq));
";

impl RepoObject {
    fn config(&self) -> std::result::Result<Rc<Config>, String> {
        if let Some(c) = self.cfg.borrow().clone() {
            return Ok(c);
        }
        let c = Rc::new(load_config(&self.env)?);
        *self.cfg.borrow_mut() = Some(c.clone());
        Ok(c)
    }

    /// The repository service, created on first use. `None` if the account
    /// is unknown (the signature check will reject the request).
    fn service(
        &self,
        cfg: &Rc<Config>,
        owner: &str,
        repo: &str,
    ) -> std::result::Result<Option<Rc<RepoService<WorkerPlatform>>>, String> {
        if let Some(s) = self.svc.borrow().clone() {
            return Ok(Some(s));
        }
        let Some(account) = cfg.account(owner) else {
            return Ok(None);
        };
        let key = crate::ssh::keys::parse_private_key(&account.key_text)
            .map_err(|e| format!("SSH key for '{owner}': {}", e.msg))?;
        let p = WorkerPlatform {
            kv: self.env.kv("BLOB_META").ok(),
            sql: Some(self.state.storage().sql()),
        };
        let svc = Rc::new(RepoService::new(p, cfg.clone(), &account.name, repo, key));
        *self.svc.borrow_mut() = Some(svc.clone());
        Ok(Some(svc))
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
        }
    }

    async fn fetch(&self, mut req: Request) -> worker::Result<Response> {
        let cfg = match self.config() {
            Ok(c) => c,
            Err(e) => return plain_error(500, "InternalError", &e),
        };
        let owner = req.headers().get(H_OWNER)?.unwrap_or_default();
        let repo = req.headers().get(H_REPO)?.unwrap_or_default();
        let svc = match self.service(&cfg, &owner, &repo) {
            Ok(s) => s,
            Err(e) => return plain_error(500, "InternalError", &e),
        };

        if req.headers().get(H_INTERNAL)?.as_deref() == Some("blob") {
            let path = req.path();
            let oid = path
                .rsplit('/')
                .next()
                .and_then(crate::git::object::Oid::from_hex);
            return match (svc, oid) {
                (Some(s), Some(oid)) => match s.blob(oid).await {
                    Ok(data) => Response::from_bytes(
                        Rc::try_unwrap(data).unwrap_or_else(|rc| (*rc).clone()),
                    ),
                    Err(e) => plain_error(500, "InternalError", &e.msg),
                },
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
            Some(s) => handle(&s.p, &cfg, Some(s), &http, body, edge).await,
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
                )
                .await
            }
        };
        to_response(resp)
    }
}
