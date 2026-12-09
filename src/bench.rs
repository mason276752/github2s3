//! Micro-benchmarks of the per-byte work this service may do in wasm, to
//! decide from measurements which requests fit a CPU budget (`GET /__bench`,
//! enabled with `BENCH_ENDPOINT=1`).

use crate::git::object::Kind;
use crate::git::pack::{write_pack, PackData, PackObject};
use crate::git::GitIo;
use base64::Engine;
use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress};
use futures_util::FutureExt;
use md5::Md5;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::hint::black_box;

/// What each operation stands for.
pub const OPS: &[(&str, &str)] = &[
    ("copy", "memory copy (baseline)"),
    (
        "sha1",
        "SHA-1: blob ids on writes, object ids of fetched packs",
    ),
    ("sha256", "SHA-256: signed SigV4 payloads"),
    ("md5", "MD5: Content-MD5 checks"),
    ("base64", "base64: blob uploads with the GitHub API"),
    (
        "pack_stored",
        "push pack with a stored blob (copy + adler32 + pack SHA-1)",
    ),
    (
        "deflate_fast",
        "deflate level 1 (PACK_COMPRESSION=auto, > 1 MB)",
    ),
    ("deflate_default", "deflate level 6 (PACK_COMPRESSION=auto)"),
    ("inflate", "inflate: blobs fetched with git"),
    (
        "tree_json",
        "parsing a GitHub API tree listing (~150 bytes/file)",
    ),
];

pub struct Inputs {
    random: Vec<u8>,
    text: Vec<u8>,
    deflated: Vec<u8>,
    json: Vec<u8>,
}

struct Sink(usize);

impl GitIo for Sink {
    async fn read_exact(&mut self, _out: &mut [u8]) -> crate::Result<()> {
        unreachable!()
    }
    async fn write_all(&mut self, data: &[u8]) -> crate::Result<()> {
        self.0 += black_box(data).len();
        Ok(())
    }
}

fn deflate(data: &[u8], level: Compression) -> Vec<u8> {
    let mut z = Compress::new(level, true);
    let mut out = Vec::with_capacity(data.len() / 2 + 1024);
    loop {
        let before = z.total_in() as usize;
        let st = z
            .compress_vec(&data[before..], &mut out, FlushCompress::Finish)
            .unwrap();
        if st == flate2::Status::StreamEnd {
            return out;
        }
        out.reserve(out.len().max(64 * 1024));
    }
}

impl Inputs {
    /// `bytes` of random-looking data, text-like data of the same size, its
    /// deflated form, and a tree listing JSON of about the same size.
    pub fn new(bytes: usize) -> Self {
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let random: Vec<u8> = (0..bytes)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect();
        let words = ["bucket ", "object ", "commit ", "tree ", "blob ", "ref\n"];
        let mut text = Vec::with_capacity(bytes + 16);
        let mut i = 0usize;
        while text.len() < bytes {
            text.extend_from_slice(words[(i * 7 + i / 5) % words.len()].as_bytes());
            text.extend_from_slice(i.to_string().as_bytes());
            i += 1;
        }
        text.truncate(bytes);
        let deflated = deflate(&text, Compression::fast());
        let mut json = br#"{"sha":"x","truncated":false,"tree":["#.to_vec();
        let mut n = 0u64;
        while json.len() < bytes {
            if n > 0 {
                json.push(b',');
            }
            json.extend_from_slice(
                format!(
                    r#"{{"path":"dir/file-{n}.bin","mode":"100644","type":"blob","sha":"{:040x}","size":{n},"url":"https://api.github.com/repos/o/r/git/blobs/{:040x}"}}"#,
                    n as u128 * 0x1234567, n as u128 * 0x1234567
                )
                .as_bytes(),
            );
            n += 1;
        }
        json.extend_from_slice(b"]}");
        Self {
            random,
            text,
            deflated,
            json,
        }
    }

    /// Run one operation over the inputs; `false` for an unknown name.
    pub fn run(&self, op: &str) -> bool {
        let r = &self.random;
        match op {
            "copy" => {
                black_box(r.to_vec());
            }
            "sha1" => {
                black_box(Sha1::digest(r));
            }
            "sha256" => {
                black_box(Sha256::digest(r));
            }
            "md5" => {
                black_box(Md5::digest(r));
            }
            "base64" => {
                black_box(base64::engine::general_purpose::STANDARD.encode(r));
            }
            "pack_stored" => {
                let objs = [PackObject {
                    kind: Kind::Blob,
                    data: PackData::Borrowed(r),
                }];
                let mut sink = Sink(0);
                let done = write_pack(&mut sink, &objs, false).now_or_never();
                black_box((done, sink.0));
            }
            "deflate_fast" => {
                black_box(deflate(&self.text, Compression::fast()));
            }
            "deflate_default" => {
                black_box(deflate(&self.text, Compression::default()));
            }
            "inflate" => {
                let mut d = Decompress::new(true);
                let mut out = Vec::with_capacity(self.text.len() + 1);
                let _ = d.decompress_vec(&self.deflated, &mut out, FlushDecompress::Finish);
                black_box(out);
            }
            "tree_json" => {
                black_box(crate::github::parse_tree_sizes(&self.json).ok());
            }
            _ => return false,
        }
        true
    }
}

/// Per-MB costs (ms) of the work behind common requests, and how many MB fit
/// in `budget_ms`, from measured per-operation costs.
pub fn estimates(ms_per_mb: &dyn Fn(&str) -> Option<f64>, budget_ms: f64) -> serde_json::Value {
    let sum = |ops: &[&str]| -> Option<f64> { ops.iter().map(|o| ms_per_mb(o)).sum() };
    let mut out = serde_json::Map::new();
    for (name, ops) in [
        // The blob id, then the pack (which hashes the content again).
        ("put_via_git", &["sha1", "pack_stored"][..]),
        // Base64 only: GitHub computes the id; the pack holds trees and the commit.
        ("put_via_api", &["base64"][..]),
        ("get_via_git", &["inflate", "sha1"][..]),
    ] {
        if let Some(ms) = sum(ops) {
            out.insert(
                name.into(),
                serde_json::json!({
                    "ms_per_mb": round(ms),
                    "max_mb_within_budget": if ms > 0.0 { round(budget_ms / ms) } else { 0.0 },
                }),
            );
        }
    }
    serde_json::Value::Object(out)
}

pub fn round(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_op_runs() {
        let i = Inputs::new(100_000);
        for (op, _) in OPS {
            assert!(i.run(op), "{op}");
        }
        assert!(!i.run("nope"));
        let (sizes, _) = crate::github::parse_tree_sizes(&i.json).unwrap();
        assert!(sizes.len() > 300);
        let e = estimates(&|_| Some(2.0), 10.0);
        assert_eq!(e["put_via_git"]["ms_per_mb"], 4.0);
        assert_eq!(e["put_via_api"]["max_mb_within_budget"], 5.0);
    }
}
