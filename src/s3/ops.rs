//! S3 operations on top of the per-repository service.

use super::xml::{parse_records, Xml};
use super::{Ctx, HttpResponse, S3Error, S3Result};
use crate::err;
use crate::git::object::{hash_chunks, hash_object, Kind, Oid, MODE_LINK};
use crate::git::tree::{list, Item, ListParams};
use crate::platform::{PartInfo, Platform, UploadInfo};
use crate::repo::{etag as blob_etag, BlobMeta};
use crate::service::{Content, Op, Special, View, WriteReq};
use crate::util::{
    fmt_http_date, fmt_iso8601, parse_http_date, percent_decode_utf8, random_hex, s3_url_encode,
};
use base64::Engine;
use std::rc::Rc;

const B64URL: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Headers used between the Durable Object and the front worker.
pub const H_BLOB: &str = "x-github2s3-blob";
pub const H_BODY: &str = "x-github2s3-body";
pub const H_RANGE: &str = "x-github2s3-range";
/// Blob size, when the Durable Object knows it.
pub const H_SIZE: &str = "x-github2s3-size";
/// URL of the blob on the raw file host.
pub const H_RAW: &str = "x-github2s3-raw";

/// Validate that an S3 key can be stored as a git path.
fn check_key(key: &str) -> Result<(), S3Error> {
    if key.len() > 1024 {
        return Err(S3Error::new(400, "KeyTooLongError", "Your key is too long"));
    }
    for c in key.split('/') {
        let why = if c.is_empty() {
            Some("empty path segment ('//', or a leading or trailing '/')")
        } else if c == "." || c == ".." {
            Some("'.' or '..' path segment")
        } else if c.eq_ignore_ascii_case(".git") {
            Some("'.git' path segment")
        } else if c.contains('\0') {
            Some("NUL byte")
        } else {
            None
        };
        if let Some(why) = why {
            return Err(S3Error::invalid(format!(
                "key '{key}' cannot be stored in git: {why}"
            )));
        }
    }
    Ok(())
}

fn check_size<P: Platform>(ctx: &Ctx<'_, P>, size: usize) -> Result<(), S3Error> {
    if size > ctx.cfg.max_object_size {
        return Err(S3Error::new(
            400,
            "EntityTooLarge",
            format!(
                "object of {size} bytes exceeds the limit of {} bytes",
                ctx.cfg.max_object_size
            ),
        ));
    }
    Ok(())
}

/// Content-Type from the key's extension. Text types say `charset=utf-8`:
/// without it browsers decode text with a legacy charset, which garbles
/// anything outside ASCII (repositories hold UTF-8 text almost always).
fn content_type_of(key: &str) -> String {
    let m = mime_guess::from_path(key).first_or_octet_stream();
    let essence = m.essence_str();
    let sub = m.subtype().as_str();
    let text = m.type_() == mime_guess::mime::TEXT
        || m.suffix().is_some_and(|s| s == "xml" || s == "json")
        || (m.type_() == mime_guess::mime::APPLICATION
            && matches!(
                sub,
                "json"
                    | "javascript"
                    | "ecmascript"
                    | "xml"
                    | "x-sh"
                    | "x-csh"
                    | "x-yaml"
                    | "yaml"
                    | "toml"
                    | "x-httpd-php"
                    | "sql"
                    | "graphql"
            ));
    if text {
        format!("{essence}; charset=utf-8")
    } else {
        essence.to_string()
    }
}

fn etag_matches(header: &str, etag: &str) -> bool {
    let bare = etag.trim_matches('"');
    header
        .split(',')
        .map(|v| v.trim().trim_start_matches("W/").trim_matches('"'))
        .any(|v| v == "*" || v == bare)
}

fn owner(x: &mut Xml, account: &str) {
    x.open("Owner")
        .elem("ID", account)
        .elem("DisplayName", account)
        .close();
}

fn with_version(mut r: HttpResponse, commit: Option<Oid>) -> HttpResponse {
    if let Some(c) = commit {
        r = r.header("x-amz-version-id", c.hex());
    }
    r
}

// ------------------------------------------------------------------ buckets

pub async fn list_buckets<P: Platform>(ctx: &Ctx<'_, P>) -> S3Result {
    let mut x = Xml::new("ListAllMyBucketsResult");
    owner(&mut x, &ctx.account);
    x.open("Buckets");
    for b in &ctx.buckets {
        x.open("Bucket")
            .elem("Name", b)
            .elem("CreationDate", &fmt_iso8601(0))
            .close();
    }
    x.close();
    Ok(HttpResponse::xml(200, x.finish()))
}

pub async fn head_bucket<P: Platform>(ctx: &Ctx<'_, P>) -> S3Result {
    ctx.svc()?.view(&ctx.spec).await?;
    Ok(HttpResponse::new(200).header("x-amz-bucket-region", ctx.region.clone()))
}

pub async fn get_bucket_location<P: Platform>(ctx: &Ctx<'_, P>) -> S3Result {
    let region = if ctx.region == "us-east-1" {
        ""
    } else {
        ctx.region.as_str()
    };
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<LocationConstraint xmlns=\"{}\">{}</LocationConstraint>",
        super::xml::NS,
        super::xml::escape(region)
    );
    Ok(HttpResponse::xml(200, body.into_bytes()))
}

pub async fn get_bucket_versioning<P: Platform>(_ctx: &Ctx<'_, P>) -> S3Result {
    Ok(HttpResponse::xml(
        200,
        Xml::new("VersioningConfiguration").finish(),
    ))
}

/// CreateBucket creates the ref (with an empty root commit) if it does not exist.
pub async fn create_bucket<P: Platform>(ctx: &Ctx<'_, P>) -> S3Result {
    ctx.svc()?
        .write(
            &ctx.spec,
            WriteReq::special(Special::EnsureRef, "Create bucket"),
        )
        .await?;
    Ok(HttpResponse::new(200).header("location", format!("/{}", ctx.bucket)))
}

/// DeleteBucket deletes the ref, but only when its tree is empty.
pub async fn delete_bucket<P: Platform>(ctx: &Ctx<'_, P>) -> S3Result {
    let r = ctx
        .svc()?
        .write(
            &ctx.spec,
            WriteReq::special(Special::DeleteRefIfEmpty, "Delete bucket"),
        )
        .await?;
    if !r.found {
        return Err(S3Error::new(
            404,
            "NoSuchBucket",
            "The specified bucket (ref) does not exist",
        ));
    }
    Ok(HttpResponse::new(204))
}

// ------------------------------------------------------------------ listing

pub async fn list_objects<P: Platform>(ctx: &Ctx<'_, P>, v2: bool) -> S3Result {
    let svc = ctx.svc()?;
    let prefix = ctx.q("prefix").unwrap_or("");
    let delimiter = ctx.q("delimiter").filter(|d| !d.is_empty());
    let max_keys = match ctx.q("max-keys") {
        Some(v) => v
            .parse::<usize>()
            .map_err(|_| S3Error::invalid("max-keys must be a non-negative integer"))?
            .min(1000),
        None => 1000,
    };
    let url_enc = ctx.q("encoding-type") == Some("url");
    let token = ctx.q("continuation-token");
    let after: String = if v2 {
        match token {
            Some(t) => B64URL
                .decode(t)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .ok_or_else(|| S3Error::invalid("The continuation token provided is incorrect"))?,
            None => ctx.q("start-after").unwrap_or("").to_string(),
        }
    } else {
        ctx.q("marker").unwrap_or("").to_string()
    };

    let view = svc.view(&ctx.spec).await?;
    let params = ListParams {
        prefix,
        delimiter,
        after: &after,
        max: max_keys,
    };
    // With '/' as delimiter only the trees along the prefix are needed;
    // recursive listings fetch whole subtrees in one round trip.
    let recursive = delimiter != Some("/");
    let listing = svc
        .with_trees(recursive, |t| list(t, view.root, &params))
        .await?;
    let files: Vec<(Oid, &str, u32)> = listing
        .items
        .iter()
        .filter_map(|i| {
            if let Item::Object { key, oid, mode } = i {
                Some((*oid, key.as_str(), *mode))
            } else {
                None
            }
        })
        .collect();
    let metas = svc.metas_at(&view, &files).await?;

    let enc = |s: &str| {
        if url_enc {
            s3_url_encode(s)
        } else {
            s.to_string()
        }
    };
    let last_modified = fmt_iso8601(view.time);
    let mut x = Xml::new("ListBucketResult");
    x.elem("Name", &ctx.bucket).elem("Prefix", &enc(prefix));
    let next = listing.items.last().map(|i| match i {
        Item::Object { key, .. } => key.clone(),
        Item::Prefix(p) => p.clone(),
    });
    if v2 {
        if let Some(t) = token {
            x.elem("ContinuationToken", t);
        }
        if let Some(sa) = ctx.q("start-after") {
            x.elem("StartAfter", &enc(sa));
        }
        x.elem("KeyCount", &listing.items.len().to_string());
    } else {
        x.elem("Marker", &enc(&after));
    }
    x.elem("MaxKeys", &max_keys.to_string());
    if let Some(d) = delimiter {
        x.elem("Delimiter", &enc(d));
    }
    x.elem(
        "IsTruncated",
        if listing.truncated { "true" } else { "false" },
    );
    if listing.truncated {
        if let Some(n) = &next {
            if v2 {
                x.elem("NextContinuationToken", &B64URL.encode(n));
            } else {
                x.elem("NextMarker", &enc(n));
            }
        }
    }
    if url_enc {
        x.elem("EncodingType", "url");
    }
    let fetch_owner = !v2 || ctx.q("fetch-owner") == Some("true");
    for item in &listing.items {
        if let Item::Object { key, oid, .. } = item {
            let m = metas[oid];
            x.open("Contents")
                .elem("Key", &enc(key))
                .elem("LastModified", &last_modified)
                .elem("ETag", &blob_etag(oid))
                .elem("Size", &m.size.to_string())
                .elem("StorageClass", "STANDARD");
            if fetch_owner {
                owner(&mut x, &ctx.account);
            }
            x.close();
        }
    }
    for item in &listing.items {
        if let Item::Prefix(p) = item {
            x.open("CommonPrefixes").elem("Prefix", &enc(p)).close();
        }
    }
    Ok(HttpResponse::xml(200, x.finish()))
}

// ------------------------------------------------------------------ objects

/// A single `bytes=` range against `size`: `None` to serve the whole object
/// (absent, malformed or multiple ranges), `Err` if unsatisfiable.
pub fn parse_range(h: &str, size: u64) -> Option<Result<(u64, u64), ()>> {
    let spec = h.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None; // multiple ranges: serve the whole object
    }
    let (a, b) = spec.split_once('-')?;
    let (a, b) = (a.trim(), b.trim());
    let r = if a.is_empty() {
        let n: u64 = b.parse().ok()?;
        if n == 0 || size == 0 {
            Err(())
        } else {
            Ok((size.saturating_sub(n), size - 1))
        }
    } else {
        let start: u64 = a.parse().ok()?;
        let end: u64 = if b.is_empty() {
            size.saturating_sub(1)
        } else {
            b.parse::<u64>().ok()?.min(size.saturating_sub(1))
        };
        if start >= size || end < start {
            Err(())
        } else {
            Ok((start, end))
        }
    };
    Some(r)
}

async fn version_view<P: Platform>(ctx: &Ctx<'_, P>, version: &str) -> Result<View, S3Error> {
    let oid = Oid::from_hex(version)
        .ok_or_else(|| S3Error::invalid("versionId must be a 40 character commit id"))?;
    ctx.svc()?.view_at(oid).await.map_err(|e| match e.kind {
        crate::error::ErrorKind::Protocol
        | crate::error::ErrorKind::NotFound
        | crate::error::ErrorKind::Invalid => S3Error::new(
            404,
            "NoSuchVersion",
            "The specified version does not exist.",
        ),
        _ => e.into(),
    })
}

pub async fn get_object<P: Platform>(ctx: &Ctx<'_, P>, key: &str, head: bool) -> S3Result {
    let svc = ctx.svc()?;
    let view = match ctx.q("versionId").filter(|v| !v.is_empty() && *v != "null") {
        Some(v) => version_view(ctx, v).await?,
        None => svc.view(&ctx.spec).await?,
    };
    let entry = svc
        .lookup(&view, key)
        .await?
        .ok_or_else(S3Error::no_such_key)?;

    let etag = blob_etag(&entry.oid);
    let last_modified = view.time;
    let not_modified = || {
        HttpResponse::new(304)
            .header("etag", etag.clone())
            .header("last-modified", fmt_http_date(last_modified))
    };
    if let Some(im) = ctx.header("if-match") {
        if !etag_matches(im, &etag) {
            return Err(S3Error::new(
                412,
                "PreconditionFailed",
                "At least one of the pre-conditions you specified did not hold",
            ));
        }
    } else if let Some(t) = ctx.header("if-unmodified-since").and_then(parse_http_date) {
        if last_modified > t {
            return Err(S3Error::new(
                412,
                "PreconditionFailed",
                "At least one of the pre-conditions you specified did not hold",
            ));
        }
    }
    if let Some(inm) = ctx.header("if-none-match") {
        if etag_matches(inm, &etag) {
            return Ok(not_modified());
        }
    } else if let Some(t) = ctx.header("if-modified-since").and_then(parse_http_date) {
        if last_modified <= t {
            return Ok(not_modified());
        }
    }

    let content_type = if entry.mode == MODE_LINK {
        "text/plain; charset=utf-8".to_string()
    } else {
        content_type_of(key)
    };
    let mut r = HttpResponse::new(200)
        .header("etag", etag)
        .header("last-modified", fmt_http_date(last_modified))
        .header("content-type", content_type)
        .header("accept-ranges", "bytes")
        .header(H_BLOB, entry.oid.hex());
    r = with_version(r, view.commit);
    for (q, h) in [
        ("response-content-type", "content-type"),
        ("response-content-language", "content-language"),
        ("response-expires", "expires"),
        ("response-cache-control", "cache-control"),
        ("response-content-disposition", "content-disposition"),
        ("response-content-encoding", "content-encoding"),
    ] {
        if let Some(v) = ctx.q(q) {
            r.headers.retain(|(k, _)| k != h);
            r = r.header(h, v);
        }
    }

    if !head && ctx.edge {
        // The front worker gets the body (edge cache, raw file host, or this
        // Durable Object) and applies Range: no blob is read here.
        r = r.header(H_BODY, "edge");
        if let Some(m) = svc.cached_meta(&entry.oid) {
            r = r.header(H_SIZE, m.size.to_string());
        }
        // The raw host may follow symbolic links; their blob is the target path.
        if entry.mode != MODE_LINK {
            if let Some(url) = view.commit.and_then(|c| svc.raw_url(c, key)) {
                r = r.header(H_RAW, url);
            }
        }
        return Ok(r);
    }

    let (size, data) = if head {
        let files = [(entry.oid, key, entry.mode)];
        let size = svc.metas_at(&view, &files).await?[&entry.oid].size;
        (size, None)
    } else {
        let d = svc.blob(entry.oid).await?;
        (d.len() as u64, Some(d))
    };
    if let Some(range) = ctx.header("range").and_then(|h| parse_range(h, size)) {
        let (start, end) = range.map_err(|_| {
            S3Error::new(
                416,
                "InvalidRange",
                "The requested range is not satisfiable",
            )
        })?;
        r.status = 206;
        r = r
            .header("content-range", format!("bytes {start}-{end}/{size}"))
            .header("content-length", (end - start + 1).to_string())
            .header(H_RANGE, format!("{start}-{end}"));
        if let Some(d) = data {
            r.body = d[start as usize..=end as usize].to_vec();
        }
        return Ok(r);
    }
    r = r.header("content-length", size.to_string());
    if let Some(d) = data {
        r.body = Rc::try_unwrap(d).unwrap_or_else(|rc| (*rc).clone());
    }
    Ok(r)
}

pub async fn put_object<P: Platform>(ctx: &Ctx<'_, P>, key: &str) -> S3Result {
    let body = ctx.body.clone();
    if key.ends_with('/') {
        // "Directory marker" objects cannot exist in git; accept empty ones as no-ops.
        if body.is_empty() {
            return Ok(
                HttpResponse::new(200).header("etag", blob_etag(&hash_object(Kind::Blob, b"")))
            );
        }
        return Err(S3Error::invalid(
            "keys ending in '/' can only be empty directory markers",
        ));
    }
    check_key(key)?;
    check_size(ctx, body.len())?;
    let svc = ctx.svc()?;
    let meta = BlobMeta::of(&body);
    // Large blobs: GitHub computes the id (no hashing or packing here).
    let oid = match svc.upload_blob(&[&body[..]]).await {
        Some(oid) => oid,
        None => hash_object(Kind::Blob, &body),
    };
    let mut req = WriteReq::new(
        vec![Op::Put {
            key: key.to_string(),
            content: Content::Bytes(body),
            oid,
            meta,
        }],
        format!("PutObject {key}"),
    );
    req.if_none_match = ctx
        .header("if-none-match")
        .map(|v| v.trim() == "*")
        .unwrap_or(false);
    let res = svc.write(&ctx.spec, req).await?;
    Ok(with_version(
        HttpResponse::new(200).header("etag", blob_etag(&oid)),
        res.commit,
    ))
}

pub async fn copy_object<P: Platform>(ctx: &Ctx<'_, P>, key: &str) -> S3Result {
    let svc = ctx.svc()?;
    check_key(key)?;
    let src = ctx.header("x-amz-copy-source").unwrap_or("");
    let (src_path, version) = match src.split_once("?versionId=") {
        Some((p, v)) => (p, Some(v.to_string())),
        None => (src, None),
    };
    let src_path = percent_decode_utf8(src_path.trim_start_matches('/'))
        .ok_or_else(|| S3Error::invalid("invalid x-amz-copy-source"))?;
    let (src_bucket, src_key) = src_path
        .split_once('/')
        .ok_or_else(|| S3Error::invalid("invalid x-amz-copy-source"))?;
    let label = format!("CopyObject {src_path} -> {key}");
    let same_repo = src_bucket.eq_ignore_ascii_case(&ctx.bucket);
    if !same_repo && !ctx.cfg.bucket_allowed(&ctx.account, src_bucket) {
        return Err(super::bucket_denied());
    }

    let op = match (&version, same_repo) {
        // Resolved against the very tree the copy commits on.
        (None, true) => Op::Copy {
            key: key.to_string(),
            src: src_key.to_string(),
        },
        (Some(v), true) => {
            let view = version_view(ctx, v).await?;
            let e = svc
                .lookup(&view, src_key)
                .await?
                .ok_or_else(S3Error::no_such_key)?;
            Op::PutExisting {
                key: key.to_string(),
                oid: e.oid,
            }
        }
        (_, false) => {
            let v = version
                .as_deref()
                .map(|v| {
                    Oid::from_hex(v)
                        .ok_or_else(|| S3Error::invalid("versionId must be a commit id"))
                })
                .transpose()?;
            let (oid, data) = svc.read_foreign(src_bucket, &ctx.spec, v, src_key).await?;
            let meta = BlobMeta::of(&data);
            Op::Put {
                key: key.to_string(),
                content: Content::Bytes(Rc::new(data)),
                oid,
                meta,
            }
        }
    };
    let fixed_oid = match &op {
        Op::PutExisting { oid, .. } | Op::Put { oid, .. } => Some(*oid),
        _ => None,
    };
    let res = svc.write(&ctx.spec, WriteReq::new(vec![op], label)).await?;
    let oid = fixed_oid
        .or_else(|| res.resolved.first().copied())
        .ok_or_else(|| err!(Internal, "copy source not resolved"))?;
    let mut x = Xml::new("CopyObjectResult");
    x.elem("LastModified", &fmt_iso8601(ctx.now))
        .elem("ETag", &blob_etag(&oid));
    Ok(with_version(HttpResponse::xml(200, x.finish()), res.commit))
}

pub async fn delete_object<P: Platform>(ctx: &Ctx<'_, P>, key: &str) -> S3Result {
    if check_key(key).is_err() {
        return Ok(HttpResponse::new(204)); // cannot exist, so it is already deleted
    }
    let req = WriteReq::new(
        vec![Op::Delete {
            key: key.to_string(),
        }],
        format!("DeleteObject {key}"),
    );
    ctx.svc()?.write(&ctx.spec, req).await?;
    Ok(HttpResponse::new(204))
}

pub async fn delete_objects<P: Platform>(ctx: &Ctx<'_, P>) -> S3Result {
    let (records, top) = parse_records(&ctx.body, "Object")?;
    if records.len() > 1000 {
        return Err(S3Error::new(
            400,
            "MalformedXML",
            "at most 1000 keys can be deleted per request",
        ));
    }
    let quiet = top
        .get("Quiet")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let keys: Vec<String> = records
        .iter()
        .filter_map(|r| r.get("Key").cloned())
        .collect();
    let ops: Vec<Op> = keys
        .iter()
        .filter(|k| check_key(k).is_ok())
        .map(|k| Op::Delete { key: k.clone() })
        .collect();
    if !ops.is_empty() {
        let label = if ops.len() == 1 {
            format!("DeleteObject {}", keys[0])
        } else {
            format!("DeleteObjects ({} keys)", ops.len())
        };
        ctx.svc()?
            .write(&ctx.spec, WriteReq::new(ops, label))
            .await?;
    }
    let mut x = Xml::new("DeleteResult");
    if !quiet {
        for k in &keys {
            x.open("Deleted").elem("Key", k).close();
        }
    }
    Ok(HttpResponse::xml(200, x.finish()))
}

// ------------------------------------------------------------------ multipart uploads
//
// Parts are staged in the repository's Durable Object storage. Completing an
// upload assembles them into a single blob and commits it like a PutObject,
// so the data is sent to GitHub exactly once. Part ETags are random tags (no
// hashing); the completed object's ETag is its blob id, like any object.

fn no_such_upload() -> S3Error {
    S3Error::new(
        404,
        "NoSuchUpload",
        "The specified upload does not exist. The upload ID may be invalid, or the upload may have been aborted or completed.",
    )
}

async fn upload_of<P: Platform>(
    ctx: &Ctx<'_, P>,
    key: &str,
) -> Result<(String, UploadInfo), S3Error> {
    let id = ctx.q("uploadId").unwrap_or("");
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(no_such_upload());
    }
    match ctx.svc()?.p.mp_get(id).await? {
        Some(info) if info.key == key => Ok((id.to_string(), info)),
        _ => Err(no_such_upload()),
    }
}

pub async fn create_multipart<P: Platform>(ctx: &Ctx<'_, P>, key: &str) -> S3Result {
    check_key(key)?;
    let id = random_hex(16);
    let info = UploadInfo {
        key: key.to_string(),
        region: ctx.region.clone(),
        created: ctx.now,
    };
    ctx.svc()?.p.mp_create(&id, &info).await?;
    let mut x = Xml::new("InitiateMultipartUploadResult");
    x.elem("Bucket", &ctx.bucket)
        .elem("Key", key)
        .elem("UploadId", &id);
    Ok(HttpResponse::xml(200, x.finish()))
}

pub async fn upload_part<P: Platform>(ctx: &Ctx<'_, P>, key: &str) -> S3Result {
    let (id, _) = upload_of(ctx, key).await?;
    let part: u32 = ctx
        .q("partNumber")
        .and_then(|v| v.parse().ok())
        .filter(|n| (1..=10000).contains(n))
        .ok_or_else(|| {
            S3Error::invalid("Part number must be an integer between 1 and 10000, inclusive")
        })?;
    check_size(ctx, ctx.body.len())?;
    let info = PartInfo {
        part,
        size: ctx.body.len() as u64,
        etag: random_hex(16),
        time: ctx.now,
    };
    ctx.svc()?.p.mp_put_part(&id, &info, &ctx.body).await?;
    Ok(HttpResponse::new(200).header("etag", format!("\"{}\"", info.etag)))
}

pub async fn complete_multipart<P: Platform>(ctx: &Ctx<'_, P>, key: &str) -> S3Result {
    let svc = ctx.svc()?;
    let (id, _) = upload_of(ctx, key).await?;
    let (records, _) = parse_records(&ctx.body, "Part")?;
    let mut requested: Vec<(u32, String)> = Vec::new();
    for r in &records {
        let n: u32 = r
            .get("PartNumber")
            .and_then(|v| v.trim().parse().ok())
            .ok_or_else(|| S3Error::new(400, "MalformedXML", "missing PartNumber"))?;
        let etag = r
            .get("ETag")
            .map(|e| e.trim().trim_matches('"').to_ascii_lowercase())
            .unwrap_or_default();
        requested.push((n, etag));
    }
    if requested.is_empty() {
        return Err(S3Error::new(
            400,
            "MalformedXML",
            "You must specify at least one part",
        ));
    }
    if requested.windows(2).any(|w| w[0].0 >= w[1].0) {
        return Err(S3Error::new(
            400,
            "InvalidPartOrder",
            "The list of parts was not in ascending order.",
        ));
    }
    let stored = svc.p.mp_parts(&id).await?;
    let mut total = 0u64;
    for (n, etag) in &requested {
        let p = stored.iter().find(|p| p.part == *n).ok_or_else(|| {
            S3Error::new(400, "InvalidPart", format!("part {n} was not uploaded"))
        })?;
        if !etag.is_empty() && *etag != p.etag {
            return Err(S3Error::new(
                400,
                "InvalidPart",
                format!("ETag mismatch for part {n}"),
            ));
        }
        total += p.size;
    }
    check_size(ctx, total as usize)?;
    let mut parts = Vec::with_capacity(requested.len());
    for (n, _) in &requested {
        parts.push(Rc::new(svc.p.mp_part_data(&id, *n).await?));
    }
    let content = Content::Parts(parts);
    let oid = match svc.upload_blob(&content.slices()).await {
        Some(oid) => oid,
        None => hash_chunks(Kind::Blob, &content.slices()),
    };
    let meta = BlobMeta {
        size: content.len() as u64,
    };
    let req = WriteReq::new(
        vec![Op::Put {
            key: key.to_string(),
            content,
            oid,
            meta,
        }],
        format!("CompleteMultipartUpload {key} ({} parts)", requested.len()),
    );
    let res = svc.write(&ctx.spec, req).await?;
    svc.p.mp_delete(&id).await?;

    let etag = blob_etag(&oid);
    let mut x = Xml::new("CompleteMultipartUploadResult");
    x.elem("Location", &format!("/{}/{}", ctx.bucket, key))
        .elem("Bucket", &ctx.bucket)
        .elem("Key", key)
        .elem("ETag", &etag);
    Ok(with_version(HttpResponse::xml(200, x.finish()), res.commit))
}

pub async fn abort_multipart<P: Platform>(ctx: &Ctx<'_, P>, key: &str) -> S3Result {
    let (id, _) = upload_of(ctx, key).await?;
    ctx.svc()?.p.mp_delete(&id).await?;
    Ok(HttpResponse::new(204))
}

pub async fn list_parts<P: Platform>(ctx: &Ctx<'_, P>, key: &str) -> S3Result {
    let (id, _) = upload_of(ctx, key).await?;
    let marker: u32 = ctx
        .q("part-number-marker")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let max: usize = ctx
        .q("max-parts")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000)
        .min(1000);
    let all: Vec<PartInfo> = ctx
        .svc()?
        .p
        .mp_parts(&id)
        .await?
        .into_iter()
        .filter(|p| p.part > marker)
        .collect();
    let truncated = all.len() > max;
    let page = &all[..all.len().min(max)];

    let mut x = Xml::new("ListPartsResult");
    x.elem("Bucket", &ctx.bucket)
        .elem("Key", key)
        .elem("UploadId", &id);
    x.elem("PartNumberMarker", &marker.to_string());
    if let Some(last) = page.last() {
        x.elem("NextPartNumberMarker", &last.part.to_string());
    }
    x.elem("MaxParts", &max.to_string())
        .elem("IsTruncated", if truncated { "true" } else { "false" });
    owner(&mut x, &ctx.account);
    x.elem("StorageClass", "STANDARD");
    for p in page {
        x.open("Part")
            .elem("PartNumber", &p.part.to_string())
            .elem("LastModified", &fmt_iso8601(p.time))
            .elem("ETag", &format!("\"{}\"", p.etag))
            .elem("Size", &p.size.to_string())
            .close();
    }
    Ok(HttpResponse::xml(200, x.finish()))
}

pub async fn list_multipart_uploads<P: Platform>(ctx: &Ctx<'_, P>) -> S3Result {
    let prefix = ctx.q("prefix").unwrap_or("");
    let mut uploads: Vec<(String, UploadInfo)> = ctx
        .svc()?
        .p
        .mp_list()
        .await?
        .into_iter()
        .filter(|(_, u)| u.region == ctx.region && u.key.starts_with(prefix))
        .collect();
    uploads.sort_by(|a, b| (&a.1.key, &a.0).cmp(&(&b.1.key, &b.0)));
    let mut x = Xml::new("ListMultipartUploadsResult");
    x.elem("Bucket", &ctx.bucket)
        .elem("KeyMarker", "")
        .elem("UploadIdMarker", "")
        .elem("Prefix", prefix)
        .elem("MaxUploads", "1000")
        .elem("IsTruncated", "false");
    for (id, u) in uploads {
        x.open("Upload").elem("Key", &u.key).elem("UploadId", &id);
        owner(&mut x, &ctx.account);
        x.elem("StorageClass", "STANDARD")
            .elem("Initiated", &fmt_iso8601(u.created))
            .close();
    }
    Ok(HttpResponse::xml(200, x.finish()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_types() {
        assert_eq!(content_type_of("README.md"), "text/markdown; charset=utf-8");
        assert_eq!(content_type_of("a/b.txt"), "text/plain; charset=utf-8");
        assert_eq!(content_type_of("x.json"), "application/json; charset=utf-8");
        assert_eq!(content_type_of("i.svg"), "image/svg+xml; charset=utf-8");
        assert_eq!(content_type_of("run.sh"), "application/x-sh; charset=utf-8");
        assert_eq!(content_type_of("p.png"), "image/png");
        assert_eq!(content_type_of("f.bin"), "application/octet-stream");
        assert_eq!(content_type_of("noext"), "application/octet-stream");
    }
}
