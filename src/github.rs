//! The few GitHub REST API calls that save wasm CPU:
//!
//! * `POST /git/blobs`: GitHub stores the content and computes its id, so a
//!   large blob is neither hashed nor packed here. The push that follows
//!   only carries trees and the commit.
//! * `GET /git/trees/{sha}`: sizes of every file of a directory in one
//!   request, instead of downloading blobs to measure them.
//!
//! Both need the account's token.

use crate::error::{Error, ErrorKind, Result};
use crate::git::object::Oid;
use crate::platform::{HttpExchange, Platform};
use crate::{bail, err};
use base64::Engine;
use serde::Deserialize;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
/// Bytes encoded per request body chunk (a multiple of 3: no padding inside).
const CHUNK: usize = 3 * 21_846;

/// One repository's REST endpoints.
pub struct Api<'a> {
    /// `{api base}/repos/{owner}/{repo}`
    pub repo_url: String,
    pub token: &'a str,
}

/// Base64 for a body split across several slices: whole 3-byte groups are
/// encoded as they come, the remaining 0-2 bytes wait for the next slice.
#[derive(Default)]
pub struct Base64Stream {
    carry: Vec<u8>,
}

impl Base64Stream {
    /// Encode what can be encoded of `carry + data`.
    pub fn feed(&mut self, mut data: &[u8]) -> String {
        let mut out = String::new();
        if !self.carry.is_empty() {
            let take = (3 - self.carry.len()).min(data.len());
            self.carry.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.carry.len() < 3 {
                return out;
            }
            B64.encode_string(&self.carry, &mut out);
            self.carry.clear();
        }
        let whole = data.len() - data.len() % 3;
        B64.encode_string(&data[..whole], &mut out);
        self.carry.extend_from_slice(&data[whole..]);
        out
    }

    /// The final, padded group.
    pub fn finish(self) -> String {
        B64.encode(&self.carry)
    }
}

fn status_error(status: u16, what: &str, body: &[u8]) -> Error {
    let detail = String::from_utf8_lossy(&body[..body.len().min(200)]).to_string();
    let kind = match status {
        401 | 403 | 404 => ErrorKind::Auth,
        429 | 500..=599 => ErrorKind::Io,
        _ => ErrorKind::Protocol,
    };
    Error::new(kind, format!("GitHub API {what}: HTTP {status}: {detail}"))
}

async fn read_body<H: HttpExchange>(ex: &mut H, max: usize) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(c) = ex.chunk().await? {
        body.extend_from_slice(&c);
        if body.len() > max {
            bail!(TooLarge, "GitHub API response larger than {max} bytes");
        }
    }
    Ok(body)
}

#[derive(Deserialize)]
struct BlobResp<'a> {
    sha: &'a str,
}

#[derive(Deserialize)]
struct TreeResp<'a> {
    #[serde(borrow)]
    tree: Vec<TreeItem<'a>>,
    #[serde(default)]
    truncated: bool,
}

#[derive(Deserialize)]
struct TreeItem<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    sha: &'a str,
    #[serde(default)]
    size: Option<u64>,
}

/// Blob ids and sizes from a `GET /git/trees` response body.
pub fn parse_tree_sizes(body: &[u8]) -> Result<(Vec<(Oid, u64)>, bool)> {
    let t: TreeResp = serde_json::from_slice(body)
        .map_err(|e| err!(Protocol, "GitHub API tree response: {e}"))?;
    let sizes = t
        .tree
        .iter()
        .filter(|i| i.kind == "blob")
        .filter_map(|i| Some((Oid::from_hex(i.sha)?, i.size?)))
        .collect();
    Ok((sizes, t.truncated))
}

impl Api<'_> {
    fn headers(&self, json_body: bool) -> Vec<(String, String)> {
        let mut h = vec![
            ("authorization".into(), format!("Bearer {}", self.token)),
            ("accept".into(), "application/vnd.github+json".into()),
            ("x-github-api-version".into(), "2022-11-28".into()),
            (
                "user-agent".into(),
                crate::git::http::USER_AGENT.to_string(),
            ),
        ];
        if json_body {
            h.push(("content-type".into(), "application/json".into()));
        }
        h
    }

    /// Upload a blob (the concatenation of `slices`) and return its id.
    /// The JSON body is streamed, so the base64 text is never held whole.
    pub async fn create_blob<P: Platform>(&self, p: &P, slices: &[&[u8]]) -> Result<Oid> {
        let url = format!("{}/git/blobs", self.repo_url);
        let mut ex = p.http("POST", &url, &self.headers(true), true).await?;
        ex.send(br#"{"encoding":"base64","content":""#).await?;
        let mut enc = Base64Stream::default();
        for s in slices {
            for piece in s.chunks(CHUNK) {
                let text = enc.feed(piece);
                if !text.is_empty() {
                    ex.send(text.as_bytes()).await?;
                }
            }
        }
        ex.send(enc.finish().as_bytes()).await?;
        ex.send(br#""}"#).await?;
        let head = ex.response().await?;
        let body = read_body(&mut ex, 64 * 1024).await?;
        if head.status != 201 && head.status != 200 {
            return Err(status_error(head.status, "create blob", &body));
        }
        let r: BlobResp = serde_json::from_slice(&body)
            .map_err(|e| err!(Protocol, "GitHub API blob response: {e}"))?;
        Oid::from_hex(r.sha).ok_or_else(|| err!(Protocol, "GitHub API returned a bad blob id"))
    }

    /// Ids and sizes of the blobs in a tree (its whole subtree with
    /// `recursive`), and whether GitHub truncated the list.
    pub async fn tree_sizes<P: Platform>(
        &self,
        p: &P,
        tree: Oid,
        recursive: bool,
    ) -> Result<(Vec<(Oid, u64)>, bool)> {
        let url = format!(
            "{}/git/trees/{tree}{}",
            self.repo_url,
            if recursive { "?recursive=1" } else { "" }
        );
        let mut ex = p.http("GET", &url, &self.headers(false), false).await?;
        let head = ex.response().await?;
        // GitHub caps recursive listings at 7 MB.
        let body = read_body(&mut ex, 16 * 1024 * 1024).await?;
        if head.status != 200 {
            return Err(status_error(head.status, "get tree", &body));
        }
        parse_tree_sizes(&body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_across_slices() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        for cuts in [
            vec![0, 1000],
            vec![1, 2, 5, 999],
            vec![4, 4, 400, 998, 1000],
        ] {
            let mut enc = Base64Stream::default();
            let mut out = String::new();
            let mut prev = 0;
            for c in cuts.into_iter().chain([1000]) {
                out += &enc.feed(&data[prev..c]);
                prev = c;
            }
            out += &enc.finish();
            assert_eq!(out, B64.encode(&data));
        }
        let mut enc = Base64Stream::default();
        assert_eq!(enc.feed(b"ab"), "");
        assert_eq!(enc.finish(), "YWI=");
    }

    #[test]
    fn tree_response() {
        let body = br#"{"sha":"x","truncated":false,"tree":[
            {"path":"a \"q\".txt","mode":"100644","type":"blob","sha":"ce013625030ba8dba906f756967f9e9ca394464a","size":6,"url":"u"},
            {"path":"d","mode":"040000","type":"tree","sha":"4b825dc642cb6eb9a060e54bf8d69288fbee4904","url":"u"},
            {"path":"m","mode":"160000","type":"commit","sha":"4b825dc642cb6eb9a060e54bf8d69288fbee4904"}]}"#;
        let (sizes, truncated) = parse_tree_sizes(body).unwrap();
        assert!(!truncated);
        assert_eq!(
            sizes,
            vec![(
                Oid::from_hex("ce013625030ba8dba906f756967f9e9ca394464a").unwrap(),
                6
            )]
        );
    }
}
