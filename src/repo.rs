//! Shared repository types: ref specs, connecting, blob metadata.

use crate::config::Config;
use crate::error::Result;
use crate::git::object::Oid;
use crate::platform::Platform;
use crate::ssh::{ClientConfig, Session};
use md5::{Digest, Md5};
use ssh_key::PrivateKey;

/// Which ref a request targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefSpec {
    /// The repository's default branch (whatever HEAD points to).
    Default,
    Ref(String),
}

pub async fn connect<P: Platform>(
    p: &P,
    cfg: &Config,
    key: &PrivateKey,
) -> Result<Session<P::Stream>> {
    let stream = p.connect(&cfg.ssh_host, cfg.ssh_port).await?;
    let cc = ClientConfig::new(&cfg.ssh_user, cfg.host_fingerprints.clone());
    Session::connect(stream, &cc, key).await
}

// ------------------------------------------------------------------ blob metadata

#[derive(Debug, Clone, Copy)]
pub struct BlobMeta {
    pub size: u64,
    pub md5: [u8; 16],
}

impl BlobMeta {
    pub fn of(data: &[u8]) -> Self {
        Self {
            size: data.len() as u64,
            md5: Md5::digest(data).into(),
        }
    }
    pub fn of_chunks(chunks: &[&[u8]]) -> Self {
        let mut h = Md5::new();
        let mut size = 0;
        for c in chunks {
            h.update(c);
            size += c.len() as u64;
        }
        Self {
            size,
            md5: h.finalize().into(),
        }
    }
    pub fn etag(&self) -> String {
        format!("\"{}\"", hex::encode(self.md5))
    }
    pub fn encode(&self) -> String {
        format!("{}:{}", self.size, hex::encode(self.md5))
    }
    pub fn decode(s: &str) -> Option<Self> {
        let (size, md5) = s.split_once(':')?;
        let mut m = [0u8; 16];
        hex::decode_to_slice(md5, &mut m).ok()?;
        Some(Self {
            size: size.parse().ok()?,
            md5: m,
        })
    }
}

fn cache_key(oid: &Oid) -> String {
    format!("blob-meta:{oid}")
}

pub async fn cache_meta<P: Platform>(p: &P, oid: &Oid, meta: &BlobMeta) {
    p.cache_put(&cache_key(oid), meta.encode()).await;
}

pub fn split_key(key: &str) -> Vec<Vec<u8>> {
    key.split('/').map(|c| c.as_bytes().to_vec()).collect()
}
