//! Shared repository types: ref specs, connecting, blob metadata.

use crate::config::Config;
use crate::error::Result;
use crate::git::object::Oid;
use crate::platform::Platform;
use crate::ssh::{ClientConfig, Session};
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

/// What S3 needs to know about a blob besides its id: its size.
#[derive(Debug, Clone, Copy)]
pub struct BlobMeta {
    pub size: u64,
}

impl BlobMeta {
    pub fn of(data: &[u8]) -> Self {
        Self {
            size: data.len() as u64,
        }
    }
    pub fn encode(&self) -> String {
        self.size.to_string()
    }
    pub fn decode(s: &str) -> Option<Self> {
        // Entries written by older versions are "size:md5".
        let size = s.split(':').next()?.parse().ok()?;
        Some(Self { size })
    }
}

/// The S3 ETag of a blob: its git object id. It is content-derived like an
/// MD5 but already known (git needs it anyway), so no extra hash is computed.
pub fn etag(oid: &Oid) -> String {
    format!("\"{oid}\"")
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meta_codec() {
        assert_eq!(BlobMeta::decode("12").unwrap().size, 12);
        // Older cache entries carried an MD5 as well.
        assert_eq!(
            BlobMeta::decode("6:b1946ac92492d2347c6235b4d2611184")
                .unwrap()
                .size,
            6
        );
        assert!(BlobMeta::decode("x").is_none());
        assert_eq!(BlobMeta { size: 7 }.encode(), "7");
        let oid = crate::git::object::hash_object(crate::git::object::Kind::Blob, b"hello\n");
        assert_eq!(etag(&oid), "\"ce013625030ba8dba906f756967f9e9ca394464a\"");
    }
}
