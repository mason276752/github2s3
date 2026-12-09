//! Abstraction over the runtime (Cloudflare Workers vs. native) so the core
//! logic can be exercised by native integration tests.

use crate::error::Result;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};

/// A multipart upload being staged.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UploadInfo {
    pub key: String,
    pub region: String,
    pub created: i64,
}

#[derive(Clone, Debug)]
pub struct PartInfo {
    pub part: u32,
    pub size: u64,
    pub md5: String,
    pub time: i64,
}

#[allow(async_fn_in_trait)]
pub trait Platform {
    type Stream: AsyncRead + AsyncWrite + Unpin;

    /// Open a raw TCP connection.
    async fn connect(&self, host: &str, port: u16) -> Result<Self::Stream>;

    /// Milliseconds since the Unix epoch.
    fn now_ms(&self) -> u64;

    /// Optional key/value cache for immutable data (blob sizes, MD5s).
    async fn cache_get(&self, key: &str) -> Option<String>;
    async fn cache_put(&self, key: &str, value: String);

    // Multipart staging. Parts are kept next to the repository (Durable
    // Object storage) instead of being pushed to git, so their data travels
    // to GitHub exactly once, as the final object.
    async fn mp_create(&self, id: &str, info: &UploadInfo) -> Result<()>;
    async fn mp_get(&self, id: &str) -> Result<Option<UploadInfo>>;
    async fn mp_list(&self) -> Result<Vec<(String, UploadInfo)>>;
    async fn mp_put_part(&self, id: &str, part: &PartInfo, data: &[u8]) -> Result<()>;
    async fn mp_parts(&self, id: &str) -> Result<Vec<PartInfo>>;
    async fn mp_part_data(&self, id: &str, part: u32) -> Result<Vec<u8>>;
    async fn mp_delete(&self, id: &str) -> Result<()>;
}
