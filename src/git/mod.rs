//! Git smart protocol client pieces.

pub mod http;
pub mod object;
pub mod pack;
pub mod pktline;
pub mod protocol;
pub mod tree;

use crate::error::Result;
use tokio::io::{AsyncRead, AsyncWrite};

/// A bidirectional byte stream to a git service (an SSH exec channel, or
/// smart HTTP requests, see [`http::HttpIo`]).
#[allow(async_fn_in_trait)]
pub trait GitIo {
    async fn read_exact(&mut self, out: &mut [u8]) -> Result<()>;
    async fn write_all(&mut self, data: &[u8]) -> Result<()>;
}

impl<S: AsyncRead + AsyncWrite + Unpin> GitIo for crate::ssh::Channel<'_, S> {
    async fn read_exact(&mut self, out: &mut [u8]) -> Result<()> {
        crate::ssh::Channel::read_exact(self, out).await
    }
    async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        crate::ssh::Channel::write_all(self, data).await
    }
}
