//! S3-compatible HTTP API.

pub mod auth;
mod ops;
pub use ops::{parse_range, H_BLOB, H_BODY, H_RANGE, H_RAW, H_SIZE};
pub mod xml;

use crate::config::{Config, PublicBucket};
use crate::error::{Error, ErrorKind};
use crate::platform::Platform;
use crate::repo::RefSpec;
use crate::service::RepoService;
use crate::util::{parse_query, percent_decode_utf8, random_hex};
use std::rc::Rc;

pub struct HttpRequest {
    pub method: String,
    /// Raw (percent-encoded) path, starting with '/'.
    pub path: String,
    /// Raw query string without the leading '?'.
    pub query: String,
    pub host: String,
    /// Header names are lowercase.
    pub headers: Vec<(String, String)>,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn new(status: u16) -> Self {
        Self {
            status,
            headers: vec![],
            body: vec![],
        }
    }
    pub fn xml(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            headers: vec![("content-type".into(), "application/xml".into())],
            body,
        }
    }
    pub fn header(mut self, k: &str, v: impl Into<String>) -> Self {
        self.headers.push((k.to_string(), v.into()));
        self
    }
}

#[derive(Debug)]
pub struct S3Error {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

impl S3Error {
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
    pub fn no_such_key() -> Self {
        Self::new(404, "NoSuchKey", "The specified key does not exist.")
    }
    pub fn invalid(msg: impl Into<String>) -> Self {
        Self::new(400, "InvalidArgument", msg)
    }

    fn into_response(self, resource: &str, request_id: &str, head: bool) -> HttpResponse {
        let mut r = HttpResponse::new(self.status);
        if !head {
            let mut x = xml::Xml::new("Error");
            x.elem("Code", self.code)
                .elem("Message", &self.message)
                .elem("Resource", resource)
                .elem("RequestId", request_id);
            let mut body = x.finish();
            // S3 error documents are not namespaced.
            body = String::from_utf8(body)
                .unwrap()
                .replace(&format!(" xmlns=\"{}\"", xml::NS), "")
                .into_bytes();
            r = HttpResponse::xml(self.status, body);
        }
        if self.status == 503 {
            r = r.header("retry-after", "1");
        }
        r
    }
}

impl From<Error> for S3Error {
    fn from(e: Error) -> Self {
        let (status, code) = match e.kind {
            ErrorKind::Io => (503, "ServiceUnavailable"),
            ErrorKind::Protocol
            | ErrorKind::HostKey
            | ErrorKind::Internal
            | ErrorKind::Config
            | ErrorKind::MissingObject => (500, "InternalError"),
            ErrorKind::Auth => (403, "AccessDenied"),
            ErrorKind::RepoNotFound => (404, "NoSuchBucket"),
            ErrorKind::Rejected => (403, "AccessDenied"),
            ErrorKind::Conflict => (503, "SlowDown"),
            ErrorKind::Invalid => (400, "InvalidArgument"),
            ErrorKind::TooLarge => (400, "EntityTooLarge"),
            ErrorKind::NotFound => (404, "NoSuchKey"),
            ErrorKind::Precondition => (412, "PreconditionFailed"),
            ErrorKind::NotEmpty => (409, "BucketNotEmpty"),
        };
        S3Error::new(status, code, e.msg)
    }
}

pub type S3Result = Result<HttpResponse, S3Error>;

/// Everything an operation needs about the authenticated request.
pub struct Ctx<'a, P: Platform> {
    svc: Option<&'a RepoService<P>>,
    pub cfg: &'a Config,
    pub req: &'a HttpRequest,
    pub query: Vec<(String, String)>,
    pub account: String,
    pub buckets: Vec<String>,
    pub bucket: String,
    pub region: String,
    pub spec: RefSpec,
    pub now: i64,
    pub body: Rc<Vec<u8>>,
    /// The front worker serves object bodies from the edge cache: GetObject
    /// may answer with metadata only (see `worker_entry`).
    pub edge: bool,
}

impl<'a, P: Platform> Ctx<'a, P> {
    pub fn svc(&self) -> Result<&'a RepoService<P>, S3Error> {
        self.svc
            .ok_or_else(|| S3Error::new(500, "InternalError", "repository service unavailable"))
    }
    pub fn q(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    pub fn has_q(&self, name: &str) -> bool {
        self.query.iter().any(|(k, _)| k == name)
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.req.header(name)
    }
}

fn valid_name(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// Split the request into (bucket, key) using virtual-host or path style.
pub fn bucket_and_key(
    cfg: &Config,
    req: &HttpRequest,
) -> Result<(Option<String>, Option<String>), S3Error> {
    let host = req
        .host
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let path = req.path.strip_prefix('/').unwrap_or(&req.path);
    let decode = |s: &str| {
        percent_decode_utf8(s).ok_or_else(|| S3Error::invalid("object keys must be valid UTF-8"))
    };
    if let Some(domain) = &cfg.vhost_domain {
        if let Some(b) = host.strip_suffix(&format!(".{domain}")) {
            let key = if path.is_empty() {
                None
            } else {
                Some(decode(path)?)
            };
            return Ok((Some(b.to_string()), key));
        }
    }
    if path.is_empty() {
        return Ok((None, None));
    }
    let (b, k) = match path.split_once('/') {
        Some((b, k)) => (b, Some(k)),
        None => (path, None),
    };
    let key = match k {
        Some(k) if !k.is_empty() => Some(decode(k)?),
        _ => None,
    };
    Ok((Some(decode(b)?), key))
}

/// Which repository a request is for, read from its (not yet verified)
/// credential and path. Used by the front worker to pick the Durable Object;
/// the Durable Object verifies the signature itself.
pub fn route_target(cfg: &Config, req: &HttpRequest) -> Option<(String, String)> {
    let cred = match req
        .header("authorization")
        .and_then(|a| a.split("Credential=").nth(1))
    {
        Some(c) => c.to_string(),
        None => parse_query(&req.query)
            .into_iter()
            .find(|(k, _)| k == "X-Amz-Credential")
            .map(|(_, v)| v)?,
    };
    let account = cred.split('/').next()?.trim().to_string();
    let (bucket, _) = bucket_and_key(cfg, req).ok()?;
    let bucket = bucket?;
    if !valid_name(&account, 39) || !valid_name(&bucket, 100) {
        return None;
    }
    Some((account.to_ascii_lowercase(), bucket.to_ascii_lowercase()))
}

/// Whether the request carries SigV4 credentials (header or presigned URL).
fn is_signed(req: &HttpRequest) -> bool {
    req.header("authorization").is_some()
        || parse_query(&req.query)
            .iter()
            .any(|(k, _)| k == "X-Amz-Credential" || k == "X-Amz-Signature")
}

/// The public bucket an unsigned GET/HEAD request reads, if any.
pub fn public_target<'c>(cfg: &'c Config, req: &HttpRequest) -> Option<&'c PublicBucket> {
    if is_signed(req) || !(req.method == "GET" || req.method == "HEAD") {
        return None;
    }
    let (bucket, _) = bucket_and_key(cfg, req).ok()?;
    cfg.public_bucket(&bucket?)
}

fn cors_headers(cfg: &Config, req: &HttpRequest, r: &mut HttpResponse) {
    if let Some(origin) = &cfg.cors_origin {
        let allow = if origin == "*" {
            "*".to_string()
        } else {
            match req.header("origin") {
                Some(o) if origin.split(',').any(|x| x.trim() == o) => o.to_string(),
                _ => return,
            }
        };
        r.headers
            .push(("access-control-allow-origin".into(), allow));
        r.headers.push((
            "access-control-expose-headers".into(),
            "ETag, Last-Modified, Content-Type, Content-Length, Content-Range, Accept-Ranges, x-amz-version-id, x-amz-request-id, x-amz-bucket-region".into(),
        ));
    }
}

pub(crate) fn bucket_denied() -> S3Error {
    S3Error::new(
        403,
        "AccessDenied",
        "This access key may not use this bucket (RESTRICT_BUCKETS)",
    )
}

/// The final error response: request id, server and CORS headers.
fn error_response(cfg: &Config, req: &HttpRequest, e: S3Error) -> HttpResponse {
    let request_id = random_hex(8).to_uppercase();
    let mut resp = e.into_response(&req.path, &request_id, req.method == "HEAD");
    resp.headers.push(("x-amz-request-id".into(), request_id));
    resp.headers.push(("server".into(), "github2s3".into()));
    cors_headers(cfg, req, &mut resp);
    resp
}

/// Admission check for a signed request, done by the front worker before
/// a repository's Durable Object is involved: the signature must be valid
/// (unknown keys, bad signatures and expired requests stop here), and the
/// bucket allowed for the key. The body is checked later, where it is read.
pub fn admit(cfg: &Config, req: &HttpRequest, now: i64) -> Result<(), HttpResponse> {
    let query = parse_query(&req.query);
    let bucket = bucket_and_key(cfg, req).ok().and_then(|(b, _)| b);
    let checked = auth::verify(req, &query, now, |ak| {
        cfg.account(ak)
            .map(|a| a.secret_candidates(bucket.as_deref()))
    })
    .and_then(|a| match bucket_and_key(cfg, req)? {
        (Some(b), _) if !cfg.bucket_allowed(&a.access_key, &b) => Err(bucket_denied()),
        _ => Ok(()),
    });
    checked.map_err(|e| error_response(cfg, req, e))
}

/// Entry point: handle one S3 request. `svc` is the repository service
/// (present inside the repository's Durable Object); requests that do not
/// address a repository (ListBuckets, errors) work without it. `public` is
/// set for anonymous reads of a public bucket (no signature).
pub async fn handle<P: Platform>(
    p: &P,
    cfg: &Config,
    svc: Option<&RepoService<P>>,
    req: &HttpRequest,
    body: Vec<u8>,
    edge: bool,
    public: Option<&PublicBucket>,
) -> HttpResponse {
    let request_id = random_hex(8).to_uppercase();
    let head = req.method == "HEAD";
    let routed = match public {
        Some(pb) => route_public(p, cfg, svc, req, pb, edge).await,
        None => route(p, cfg, svc, req, body, edge).await,
    };
    let mut resp = match routed {
        Ok(r) => r,
        Err(e) => e.into_response(&req.path, &request_id, head),
    };
    resp.headers.push(("x-amz-request-id".into(), request_id));
    resp.headers.push(("server".into(), "github2s3".into()));
    if let (true, Some(s)) = (cfg.debug_headers, svc) {
        resp.headers
            .push(("x-github2s3-stats".into(), s.stats_line()));
    }
    cors_headers(cfg, req, &mut resp);
    resp
}

/// Anonymous reads of a public bucket: GetObject / HeadObject (any
/// version), HeadBucket, and ListObjects when the bucket allows it.
async fn route_public<P: Platform>(
    p: &P,
    cfg: &Config,
    svc: Option<&RepoService<P>>,
    req: &HttpRequest,
    pb: &PublicBucket,
    edge: bool,
) -> S3Result {
    if req.method == "OPTIONS" && cfg.cors_origin.is_some() {
        return Ok(HttpResponse::new(204)
            .header("access-control-allow-methods", "GET, HEAD")
            .header(
                "access-control-allow-headers",
                req.header("access-control-request-headers").unwrap_or("*"),
            )
            .header("access-control-max-age", "86400"));
    }
    let denied = || Err(S3Error::new(403, "AccessDenied", "Access Denied"));
    if let Some(s) = svc {
        if !s.owner.eq_ignore_ascii_case(&pb.owner) || !s.repo.eq_ignore_ascii_case(&pb.repo) {
            return Err(S3Error::new(
                500,
                "InternalError",
                "request routed to the wrong repository",
            ));
        }
    }
    let (_, object) = bucket_and_key(cfg, req)?;
    let ctx = Ctx {
        svc,
        cfg,
        req,
        query: parse_query(&req.query),
        account: pb.owner.clone(),
        buckets: vec![],
        bucket: pb.name.clone(),
        region: "us-east-1".into(),
        spec: pb.spec.clone(),
        now: (p.now_ms() / 1000) as i64,
        body: Rc::new(Vec::new()),
        edge,
    };
    // Subresources (ACLs, uploads, tagging, ...) are never public.
    let plain = ctx.query.iter().all(|(k, _)| {
        [
            "versionId",
            "list-type",
            "prefix",
            "delimiter",
            "max-keys",
            "encoding-type",
            "continuation-token",
            "start-after",
            "marker",
            "fetch-owner",
            "x-id",
        ]
        .contains(&k.as_str())
            || k.starts_with("response-")
    });
    if !plain {
        return denied();
    }
    match (req.method.as_str(), object) {
        ("GET", Some(key)) => ops::get_object(&ctx, &key, false).await,
        ("HEAD", Some(key)) => ops::get_object(&ctx, &key, true).await,
        ("HEAD", None) => ops::head_bucket(&ctx).await,
        ("GET", None) if pb.list => ops::list_objects(&ctx, ctx.q("list-type") == Some("2")).await,
        _ => denied(),
    }
}

async fn route<P: Platform>(
    p: &P,
    cfg: &Config,
    svc: Option<&RepoService<P>>,
    req: &HttpRequest,
    body: Vec<u8>,
    edge: bool,
) -> S3Result {
    if req.method == "OPTIONS" && cfg.cors_origin.is_some() {
        return Ok(HttpResponse::new(204)
            .header(
                "access-control-allow-methods",
                "GET, HEAD, PUT, POST, DELETE",
            )
            .header(
                "access-control-allow-headers",
                req.header("access-control-request-headers").unwrap_or("*"),
            )
            .header("access-control-max-age", "86400"));
    }
    let query = parse_query(&req.query);
    let now = (p.now_ms() / 1000) as i64;
    // A deploy key is only accepted for its own bucket.
    let addressed = bucket_and_key(cfg, req).ok().and_then(|(b, _)| b);
    let auth = auth::verify(req, &query, now, |ak| {
        cfg.account(ak)
            .map(|a| a.secret_candidates(addressed.as_deref()))
    })?;
    let account = cfg
        .account(&auth.access_key)
        .ok_or_else(|| S3Error::new(403, "InvalidAccessKeyId", "unknown access key"))?
        .clone();
    if !valid_name(&account.name, 39) {
        return Err(S3Error::new(
            403,
            "InvalidAccessKeyId",
            "the access key id must be a GitHub user or organization name",
        ));
    }
    let body = auth::decode_body(&auth, req, body)?;
    if let Some(md5) = req.header("content-md5") {
        use base64::Engine;
        use md5::{Digest, Md5};
        let actual = base64::engine::general_purpose::STANDARD.encode(Md5::digest(&body));
        if actual != md5.trim() {
            return Err(S3Error::new(
                400,
                "BadDigest",
                "The Content-MD5 you specified did not match what we received.",
            ));
        }
    }
    let (bucket, object) = bucket_and_key(cfg, req)?;
    let spec = crate::refname::region_to_ref(&auth.region, &cfg.default_regions)?;
    let ctx = |bucket: String| Ctx {
        svc,
        cfg,
        req,
        query: query.clone(),
        account: account.name.clone(),
        buckets: account.bucket_names(),
        bucket,
        region: auth.region.clone(),
        spec: spec.clone(),
        now,
        body: Rc::new(Vec::new()),
        edge,
    };

    let Some(bucket) = bucket else {
        return match req.method.as_str() {
            "GET" => ops::list_buckets(&ctx(String::new())).await,
            _ => Err(S3Error::new(
                405,
                "MethodNotAllowed",
                "The specified method is not allowed against this resource.",
            )),
        };
    };
    if !valid_name(&bucket, 100) {
        return Err(S3Error::new(
            400,
            "InvalidBucketName",
            "bucket names must be GitHub repository names ([A-Za-z0-9._-])",
        ));
    }
    if !cfg.bucket_allowed(&account.name, &bucket) {
        return Err(bucket_denied());
    }
    if let Some(s) = svc {
        if !s.owner.eq_ignore_ascii_case(&account.name) || !s.repo.eq_ignore_ascii_case(&bucket) {
            return Err(S3Error::new(
                500,
                "InternalError",
                "request routed to the wrong repository",
            ));
        }
    }
    let mut ctx = ctx(bucket);
    ctx.body = Rc::new(body);
    let ctx = ctx;
    let not_impl = |what: &str| {
        Err(S3Error::new(
            501,
            "NotImplemented",
            format!("{what} is not implemented"),
        ))
    };
    match object {
        None => match req.method.as_str() {
            "GET" if ctx.has_q("location") => ops::get_bucket_location(&ctx).await,
            "GET" if ctx.has_q("versioning") => ops::get_bucket_versioning(&ctx).await,
            "GET" if ctx.has_q("uploads") => ops::list_multipart_uploads(&ctx).await,
            "GET"
                if [
                    "acl",
                    "policy",
                    "cors",
                    "lifecycle",
                    "tagging",
                    "encryption",
                    "website",
                    "logging",
                    "object-lock",
                    "versions",
                    "replication",
                    "notification",
                ]
                .iter()
                .any(|q| ctx.has_q(q)) =>
            {
                not_impl("this bucket subresource")
            }
            "GET" => ops::list_objects(&ctx, ctx.q("list-type") == Some("2")).await,
            "HEAD" => ops::head_bucket(&ctx).await,
            "PUT" if ctx.query.is_empty() => ops::create_bucket(&ctx).await,
            "PUT" => not_impl("this bucket subresource"),
            "DELETE" if ctx.query.is_empty() => ops::delete_bucket(&ctx).await,
            "POST" if ctx.has_q("delete") => ops::delete_objects(&ctx).await,
            _ => Err(S3Error::new(
                405,
                "MethodNotAllowed",
                "The specified method is not allowed against this resource.",
            )),
        },
        Some(key) => match req.method.as_str() {
            "GET" if ctx.has_q("uploadId") => ops::list_parts(&ctx, &key).await,
            "GET" | "HEAD"
                if ctx.has_q("tagging") || ctx.has_q("acl") || ctx.has_q("attributes") =>
            {
                not_impl("this object subresource")
            }
            "GET" => ops::get_object(&ctx, &key, false).await,
            "HEAD" => ops::get_object(&ctx, &key, true).await,
            "PUT" if ctx.has_q("uploadId") && ctx.header("x-amz-copy-source").is_some() => {
                not_impl("UploadPartCopy")
            }
            "PUT" if ctx.has_q("uploadId") => ops::upload_part(&ctx, &key).await,
            "PUT" if ctx.has_q("tagging") || ctx.has_q("acl") => {
                not_impl("this object subresource")
            }
            "PUT" if ctx.header("x-amz-copy-source").is_some() => {
                ops::copy_object(&ctx, &key).await
            }
            "PUT" => ops::put_object(&ctx, &key).await,
            "DELETE" if ctx.has_q("uploadId") => ops::abort_multipart(&ctx, &key).await,
            "DELETE" => ops::delete_object(&ctx, &key).await,
            "POST" if ctx.has_q("uploads") => ops::create_multipart(&ctx, &key).await,
            "POST" if ctx.has_q("uploadId") => ops::complete_multipart(&ctx, &key).await,
            _ => Err(S3Error::new(
                405,
                "MethodNotAllowed",
                "The specified method is not allowed against this resource.",
            )),
        },
    }
}
