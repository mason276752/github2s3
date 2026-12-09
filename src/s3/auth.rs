//! AWS Signature Version 4 verification (header and presigned URL forms) and
//! `aws-chunked` payload decoding.

use super::{HttpRequest, S3Error};
use crate::util::{aws_uri_encode, fmt_amz_date, parse_amz_date, parse_http_date, percent_decode};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const MAX_SKEW: i64 = 15 * 60;

#[derive(Debug, Clone, PartialEq)]
pub enum Payload {
    Unsigned,
    Sha256(String),
    Streaming { signed: bool, trailer: bool },
}

#[derive(Debug, Clone)]
pub struct Auth {
    pub access_key: String,
    pub region: String,
    pub amz_date: String,
    pub scope: String,
    pub signing_key: Vec<u8>,
    pub signature: String,
    pub payload: Payload,
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = HmacSha256::new_from_slice(key).expect("hmac accepts any key length");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

pub fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> Vec<u8> {
    let k = hmac(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k = hmac(&k, region.as_bytes());
    let k = hmac(&k, service.as_bytes());
    hmac(&k, b"aws4_request")
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn canonical_query(pairs: &[(String, String)], skip_signature: bool) -> String {
    let mut enc: Vec<(String, String)> = pairs
        .iter()
        .filter(|(k, _)| !(skip_signature && k == "X-Amz-Signature"))
        .map(|(k, v)| {
            (
                aws_uri_encode(k.as_bytes(), false),
                aws_uri_encode(v.as_bytes(), false),
            )
        })
        .collect();
    enc.sort();
    enc.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn canonical_headers(req: &HttpRequest, signed: &[String]) -> String {
    let mut out = String::new();
    for name in signed {
        let values: Vec<String> = req
            .headers
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect();
        let value = if values.is_empty() && name == "host" {
            req.host.clone()
        } else {
            values.join(",")
        };
        out.push_str(&format!("{name}:{value}\n"));
    }
    out
}

/// Candidate canonical URIs: the path exactly as received, and the path
/// re-encoded the way AWS SDKs encode it.
fn canonical_uris(raw_path: &str) -> Vec<String> {
    let reencoded = aws_uri_encode(&percent_decode(raw_path), true);
    let raw = if raw_path.is_empty() {
        "/".to_string()
    } else {
        raw_path.to_string()
    };
    if reencoded == raw {
        vec![raw]
    } else {
        vec![reencoded, raw]
    }
}

struct Parsed {
    access_key: String,
    date: String,
    region: String,
    service: String,
    amz_date: String,
    signed_headers: Vec<String>,
    signature: String,
    payload_hash: String,
    presigned: bool,
}

fn parse_credential(cred: &str) -> Result<(String, String, String, String), S3Error> {
    // AKID/YYYYMMDD/region/s3/aws4_request -- the region may itself contain '/'.
    let parts: Vec<&str> = cred.split('/').collect();
    if parts.len() < 5 || parts[parts.len() - 1] != "aws4_request" {
        return Err(S3Error::new(
            400,
            "AuthorizationHeaderMalformed",
            "malformed credential scope",
        ));
    }
    let n = parts.len();
    Ok((
        parts[0].to_string(),
        parts[1].to_string(),
        parts[2..n - 2].join("/"),
        parts[n - 2].to_string(),
    ))
}

fn parse_request(
    req: &HttpRequest,
    query: &[(String, String)],
    now: i64,
) -> Result<Parsed, S3Error> {
    let q = |name: &str| {
        query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    if let Some(alg) = q("X-Amz-Algorithm") {
        if alg != "AWS4-HMAC-SHA256" {
            return Err(S3Error::new(
                400,
                "AuthorizationQueryParametersError",
                "only AWS4-HMAC-SHA256 is supported",
            ));
        }
        let missing = || {
            S3Error::new(
                400,
                "AuthorizationQueryParametersError",
                "missing presigned URL parameters",
            )
        };
        let (access_key, date, region, service) =
            parse_credential(q("X-Amz-Credential").ok_or_else(missing)?)?;
        let amz_date = q("X-Amz-Date").ok_or_else(missing)?.to_string();
        let expires: i64 = q("X-Amz-Expires")
            .and_then(|v| v.parse().ok())
            .ok_or_else(missing)?;
        let t = parse_amz_date(&amz_date).ok_or_else(missing)?;
        if !(1..=604800).contains(&expires) {
            return Err(S3Error::new(
                400,
                "AuthorizationQueryParametersError",
                "X-Amz-Expires must be between 1 and 604800",
            ));
        }
        if now > t + expires {
            return Err(S3Error::new(403, "AccessDenied", "Request has expired"));
        }
        if t > now + MAX_SKEW {
            return Err(S3Error::new(
                403,
                "RequestTimeTooSkewed",
                "The difference between the request time and the server's time is too large.",
            ));
        }
        return Ok(Parsed {
            access_key,
            date,
            region,
            service,
            amz_date,
            signed_headers: q("X-Amz-SignedHeaders")
                .ok_or_else(missing)?
                .split(';')
                .map(String::from)
                .collect(),
            signature: q("X-Amz-Signature").ok_or_else(missing)?.to_string(),
            payload_hash: q("X-Amz-Content-Sha256")
                .unwrap_or("UNSIGNED-PAYLOAD")
                .to_string(),
            presigned: true,
        });
    }

    let auth = req.header("authorization").ok_or_else(|| {
        S3Error::new(
            403,
            "AccessDenied",
            "Anonymous access is not allowed; sign requests with SigV4",
        )
    })?;
    let rest = auth.strip_prefix("AWS4-HMAC-SHA256").ok_or_else(|| {
        S3Error::new(
            400,
            "InvalidRequest",
            "Only AWS Signature Version 4 (AWS4-HMAC-SHA256) is supported",
        )
    })?;
    let mut cred = None;
    let mut signed = None;
    let mut sig = None;
    for part in rest.split(',') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("Credential=") {
            cred = Some(v);
        } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
            signed = Some(v);
        } else if let Some(v) = part.strip_prefix("Signature=") {
            sig = Some(v);
        }
    }
    let malformed = || {
        S3Error::new(
            400,
            "AuthorizationHeaderMalformed",
            "malformed Authorization header",
        )
    };
    let (access_key, date, region, service) = parse_credential(cred.ok_or_else(malformed)?)?;
    let amz_date =
        match req.header("x-amz-date") {
            Some(d) => d.to_string(),
            None => fmt_amz_date(req.header("date").and_then(parse_http_date).ok_or_else(
                || {
                    S3Error::new(
                        403,
                        "AccessDenied",
                        "AWS authentication requires a valid Date or x-amz-date header",
                    )
                },
            )?),
        };
    let t = parse_amz_date(&amz_date)
        .ok_or_else(|| S3Error::new(403, "AccessDenied", "invalid x-amz-date"))?;
    if (t - now).abs() > MAX_SKEW {
        return Err(S3Error::new(
            403,
            "RequestTimeTooSkewed",
            "The difference between the request time and the server's time is too large.",
        ));
    }
    Ok(Parsed {
        access_key,
        date,
        region,
        service,
        amz_date,
        signed_headers: signed
            .ok_or_else(malformed)?
            .split(';')
            .map(String::from)
            .collect(),
        signature: sig.ok_or_else(malformed)?.to_string(),
        payload_hash: req
            .header("x-amz-content-sha256")
            .unwrap_or("UNSIGNED-PAYLOAD")
            .to_string(),
        presigned: false,
    })
}

/// Verify the request signature. `secrets` maps an access key id to the
/// accepted secret keys.
pub fn verify(
    req: &HttpRequest,
    query: &[(String, String)],
    now: i64,
    secrets: impl Fn(&str) -> Option<Vec<String>>,
) -> Result<Auth, S3Error> {
    let p = parse_request(req, query, now)?;
    if p.date.len() != 8 || !p.amz_date.starts_with(&p.date) {
        return Err(S3Error::new(
            403,
            "SignatureDoesNotMatch",
            "credential date does not match request date",
        ));
    }
    let candidates = secrets(&p.access_key).ok_or_else(|| {
        S3Error::new(
            403,
            "InvalidAccessKeyId",
            "The AWS Access Key Id you provided does not exist in our records.",
        )
    })?;
    let scope = format!("{}/{}/{}/aws4_request", p.date, p.region, p.service);
    let headers = canonical_headers(req, &p.signed_headers);
    let signed = p.signed_headers.join(";");
    let cq = canonical_query(query, p.presigned);
    let sts_for = |uri: &str| {
        let creq = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            req.method, uri, cq, headers, signed, p.payload_hash
        );
        format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            p.amz_date,
            scope,
            sha256_hex(creq.as_bytes())
        )
    };
    let string_to_signs: Vec<String> = canonical_uris(&req.path)
        .iter()
        .map(|u| sts_for(u))
        .collect();
    let given = p.signature.to_ascii_lowercase();
    for secret in &candidates {
        let key = signing_key(secret, &p.date, &p.region, &p.service);
        for sts in &string_to_signs {
            let sig = hex::encode(hmac(&key, sts.as_bytes()));
            if bool::from(sig.as_bytes().ct_eq(given.as_bytes())) {
                let payload = match p.payload_hash.as_str() {
                    "UNSIGNED-PAYLOAD" => Payload::Unsigned,
                    "STREAMING-AWS4-HMAC-SHA256-PAYLOAD" => Payload::Streaming {
                        signed: true,
                        trailer: false,
                    },
                    "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER" => Payload::Streaming {
                        signed: true,
                        trailer: true,
                    },
                    "STREAMING-UNSIGNED-PAYLOAD-TRAILER" => Payload::Streaming {
                        signed: false,
                        trailer: true,
                    },
                    h if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) => {
                        Payload::Sha256(h.to_ascii_lowercase())
                    }
                    other => {
                        return Err(S3Error::new(
                            400,
                            "InvalidArgument",
                            format!("unsupported x-amz-content-sha256 value {other}"),
                        ));
                    }
                };
                return Ok(Auth {
                    access_key: p.access_key,
                    region: p.region,
                    amz_date: p.amz_date,
                    scope,
                    signing_key: key,
                    signature: given,
                    payload,
                });
            }
        }
    }
    Err(S3Error::new(
        403,
        "SignatureDoesNotMatch",
        "The request signature we calculated does not match the signature you provided. Check your key and signing method.",
    ))
}

fn find_crlf(b: &[u8], from: usize) -> Option<usize> {
    b[from..]
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|i| from + i)
}

/// Validate and decode the request payload according to the signing mode.
pub fn decode_body(auth: &Auth, req: &HttpRequest, body: Vec<u8>) -> Result<Vec<u8>, S3Error> {
    let body = match &auth.payload {
        Payload::Unsigned => body,
        Payload::Sha256(h) => {
            if &sha256_hex(&body) != h {
                return Err(S3Error::new(
                    400,
                    "XAmzContentSHA256Mismatch",
                    "The provided 'x-amz-content-sha256' header does not match what was computed.",
                ));
            }
            body
        }
        Payload::Streaming { signed, trailer } => decode_chunked(auth, body, *signed, *trailer)?,
    };
    if let Some(len) = req
        .header("x-amz-decoded-content-length")
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        if len != body.len() {
            return Err(S3Error::new(
                400,
                "IncompleteBody",
                "decoded body length does not match x-amz-decoded-content-length",
            ));
        }
    }
    Ok(body)
}

fn decode_chunked(
    auth: &Auth,
    mut body: Vec<u8>,
    signed: bool,
    trailer: bool,
) -> Result<Vec<u8>, S3Error> {
    let bad = |m: &str| {
        S3Error::new(
            400,
            "IncompleteBody",
            format!("malformed aws-chunked body: {m}"),
        )
    };
    let sig_mismatch = || S3Error::new(403, "SignatureDoesNotMatch", "chunk signature mismatch");
    let mut prev = auth.signature.clone();
    let mut r = 0;
    let mut w = 0;
    loop {
        let end = find_crlf(&body, r).ok_or_else(|| bad("missing chunk header"))?;
        let line = std::str::from_utf8(&body[r..end])
            .map_err(|_| bad("chunk header"))?
            .to_string();
        r = end + 2;
        let (size_hex, ext) = line.split_once(';').unwrap_or((&line, ""));
        let size = usize::from_str_radix(size_hex.trim(), 16).map_err(|_| bad("chunk size"))?;
        if r + size > body.len() {
            return Err(bad("truncated chunk"));
        }
        if signed {
            let chunk_sig = ext
                .trim()
                .strip_prefix("chunk-signature=")
                .ok_or_else(sig_mismatch)?;
            let sts = format!(
                "AWS4-HMAC-SHA256-PAYLOAD\n{}\n{}\n{}\n{}\n{}",
                auth.amz_date,
                auth.scope,
                prev,
                EMPTY_SHA256,
                sha256_hex(&body[r..r + size])
            );
            let expect = hex::encode(hmac(&auth.signing_key, sts.as_bytes()));
            if !bool::from(
                expect
                    .as_bytes()
                    .ct_eq(chunk_sig.to_ascii_lowercase().as_bytes()),
            ) {
                return Err(sig_mismatch());
            }
            prev = expect;
        }
        body.copy_within(r..r + size, w);
        w += size;
        r += size;
        if size == 0 {
            break;
        }
        if body.get(r..r + 2) != Some(b"\r\n") {
            return Err(bad("missing chunk terminator"));
        }
        r += 2;
    }
    if trailer {
        let mut canonical = String::new();
        let mut trailer_sig = None;
        while r < body.len() {
            let end = find_crlf(&body, r).unwrap_or(body.len());
            let line = String::from_utf8_lossy(&body[r..end]).to_string();
            r = end + 2;
            if line.is_empty() {
                break;
            }
            let (k, v) = line.split_once(':').ok_or_else(|| bad("trailer"))?;
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_string());
            if k == "x-amz-trailer-signature" {
                trailer_sig = Some(v);
            } else {
                canonical.push_str(&format!("{k}:{v}\n"));
            }
        }
        if signed {
            let given = trailer_sig.ok_or_else(sig_mismatch)?;
            let sts = format!(
                "AWS4-HMAC-SHA256-TRAILER\n{}\n{}\n{}\n{}",
                auth.amz_date,
                auth.scope,
                prev,
                sha256_hex(canonical.as_bytes())
            );
            let expect = hex::encode(hmac(&auth.signing_key, sts.as_bytes()));
            if !bool::from(
                expect
                    .as_bytes()
                    .ct_eq(given.to_ascii_lowercase().as_bytes()),
            ) {
                return Err(sig_mismatch());
            }
        }
    }
    body.truncate(w);
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(method: &str, path: &str, query: &str, headers: &[(&str, &str)]) -> HttpRequest {
        HttpRequest {
            method: method.into(),
            path: path.into(),
            query: query.into(),
            host: "examplebucket.s3.amazonaws.com".into(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    // 2013-05-24T00:00:00Z, the date used by the AWS documentation examples.
    const NOW: i64 = 1369353600;

    fn secrets(ak: &str) -> Option<Vec<String>> {
        (ak == "AKIAIOSFODNN7EXAMPLE").then(|| vec![SECRET.to_string()])
    }

    /// "GET Object" example from the AWS SigV4 S3 documentation.
    #[test]
    fn aws_doc_get_object() {
        let r = req(
            "GET",
            "/test.txt",
            "",
            &[
                ("host", "examplebucket.s3.amazonaws.com"),
                ("range", "bytes=0-9"),
                ("x-amz-content-sha256", EMPTY_SHA256),
                ("x-amz-date", "20130524T000000Z"),
                ("authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"),
            ],
        );
        let a = verify(&r, &crate::util::parse_query(&r.query), NOW, secrets).unwrap();
        assert_eq!(a.region, "us-east-1");
        assert_eq!(a.payload, Payload::Sha256(EMPTY_SHA256.into()));
    }

    /// "GET Bucket lifecycle" example (query parameter without value).
    #[test]
    fn aws_doc_get_lifecycle() {
        let r = req(
            "GET",
            "/",
            "lifecycle",
            &[
                ("host", "examplebucket.s3.amazonaws.com"),
                ("x-amz-content-sha256", EMPTY_SHA256),
                ("x-amz-date", "20130524T000000Z"),
                ("authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"),
            ],
        );
        verify(&r, &crate::util::parse_query(&r.query), NOW, secrets).unwrap();
        // Wrong secret fails.
        let e = verify(&r, &crate::util::parse_query(&r.query), NOW, |_| {
            Some(vec!["nope".into()])
        })
        .unwrap_err();
        assert_eq!(e.code, "SignatureDoesNotMatch");
        // Clock skew is enforced.
        let e = verify(&r, &crate::util::parse_query(&r.query), NOW + 3600, secrets).unwrap_err();
        assert_eq!(e.code, "RequestTimeTooSkewed");
    }

    /// Presigned URL example from the AWS documentation.
    #[test]
    fn aws_doc_presigned() {
        let q = "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404";
        let r = req(
            "GET",
            "/test.txt",
            q,
            &[("host", "examplebucket.s3.amazonaws.com")],
        );
        let a = verify(&r, &crate::util::parse_query(q), NOW + 10, secrets).unwrap();
        assert_eq!(a.payload, Payload::Unsigned);
        let e = verify(&r, &crate::util::parse_query(q), NOW + 86401, secrets).unwrap_err();
        assert_eq!(e.code, "AccessDenied");
    }

    /// Chunked upload example (STREAMING-AWS4-HMAC-SHA256-PAYLOAD) from the AWS documentation.
    #[test]
    fn aws_doc_chunked_upload() {
        let r = req(
            "PUT",
            "/examplebucket/chunkObject.txt",
            "",
            &[
                ("host", "s3.amazonaws.com"),
                ("x-amz-date", "20130524T000000Z"),
                ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
                ("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
                ("content-encoding", "aws-chunked"),
                ("x-amz-decoded-content-length", "66560"),
                ("content-length", "66824"),
                ("authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class,Signature=4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9"),
            ],
        );
        let mut r = r;
        r.host = "s3.amazonaws.com".into();
        let a = verify(&r, &[], NOW, secrets).unwrap();
        let mut body = Vec::new();
        body.extend_from_slice(b"10000;chunk-signature=ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648\r\n");
        body.extend(std::iter::repeat_n(b'a', 65536));
        body.extend_from_slice(b"\r\n400;chunk-signature=0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497\r\n");
        body.extend(std::iter::repeat_n(b'a', 1024));
        body.extend_from_slice(b"\r\n0;chunk-signature=b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9\r\n\r\n");
        let decoded = decode_body(&a, &r, body.clone()).unwrap();
        assert_eq!(decoded.len(), 66560);
        assert!(decoded.iter().all(|&b| b == b'a'));
        // A tampered chunk is rejected.
        let mut bad = body;
        bad[200] = b'b';
        assert!(decode_body(&a, &r, bad).is_err());
    }

    #[test]
    fn region_with_slashes() {
        let (ak, date, region, svc) =
            parse_credential("me/20261209/refs/data/xxx/s3/aws4_request").unwrap();
        assert_eq!(
            (ak.as_str(), date.as_str(), region.as_str(), svc.as_str()),
            ("me", "20261209", "refs/data/xxx", "s3")
        );
    }
}
