//! SSH binary packet protocol (RFC 4253 §6) over an async byte stream.

use super::cipher::Cipher;
use crate::bail;
use crate::error::Result;
use crate::util::fill_random;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_PACKET: usize = 512 * 1024;
/// Largest single write handed to the socket. Cloudflare's production TCP
/// path dropped connections on single writes of ~128 KiB; small writes are
/// also what OpenSSH does.
const MAX_WRITE: usize = 16 * 1024;

pub struct Transport<S> {
    stream: S,
    rbuf: Vec<u8>,
    rstart: usize,
    pub send_cipher: Cipher,
    pub recv_cipher: Cipher,
    pub send_seq: u32,
    pub recv_seq: u32,
    wbuf: Vec<u8>,
    sent: u64,
    received: u64,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Transport<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            rbuf: Vec::with_capacity(64 * 1024),
            rstart: 0,
            send_cipher: Cipher::None,
            recv_cipher: Cipher::None,
            send_seq: 0,
            recv_seq: 0,
            wbuf: Vec::new(),
            sent: 0,
            received: 0,
        }
    }

    fn available(&self) -> usize {
        self.rbuf.len() - self.rstart
    }

    async fn fill(&mut self, need: usize) -> Result<()> {
        if self.available() >= need {
            return Ok(());
        }
        if self.rstart > 0 {
            self.rbuf.drain(..self.rstart);
            self.rstart = 0;
        }
        let mut tmp = vec![0u8; 64 * 1024];
        while self.available() < need {
            let n = self.stream.read(&mut tmp).await.map_err(|e| {
                crate::err!(
                    Io,
                    "{e} (reading; sent {} / received {} bytes)",
                    self.sent,
                    self.received
                )
            })?;
            self.received += n as u64;
            if n == 0 {
                bail!(Io, "connection closed by remote host");
            }
            self.rbuf.extend_from_slice(&tmp[..n]);
        }
        Ok(())
    }

    /// Read one CRLF/LF-terminated line (used for the version exchange).
    pub async fn read_line(&mut self) -> Result<Vec<u8>> {
        loop {
            if let Some(i) = self.rbuf[self.rstart..].iter().position(|&b| b == b'\n') {
                let line = self.rbuf[self.rstart..self.rstart + i].to_vec();
                self.rstart += i + 1;
                let mut line = line;
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(line);
            }
            if self.available() > 8192 {
                bail!(Protocol, "SSH identification line too long");
            }
            let need = self.available() + 1;
            self.fill(need).await?;
        }
    }

    async fn write_chunked(&mut self, data: &[u8]) -> Result<()> {
        for chunk in data.chunks(MAX_WRITE) {
            self.stream.write_all(chunk).await.map_err(|e| {
                crate::err!(
                    Io,
                    "{e} (writing; sent {} / received {} bytes)",
                    self.sent,
                    self.received
                )
            })?;
            self.sent += chunk.len() as u64;
        }
        self.stream.flush().await?;
        Ok(())
    }

    pub async fn write_raw(&mut self, data: &[u8]) -> Result<()> {
        self.write_chunked(data).await
    }

    /// Encrypt one packet and append it to the pending write buffer.
    pub fn queue(&mut self, payload: &[u8]) -> Result<()> {
        let bs = self.send_cipher.block_size();
        let base = if self.send_cipher.is_aead() {
            1 + payload.len()
        } else {
            5 + payload.len()
        };
        let mut pad = bs - (base % bs);
        if pad < 4 {
            pad += bs;
        }
        let len = 1 + payload.len() + pad;
        let mut pkt = Vec::with_capacity(4 + len + 16);
        pkt.extend_from_slice(&(len as u32).to_be_bytes());
        pkt.push(pad as u8);
        pkt.extend_from_slice(payload);
        let mut padding = [0u8; 32];
        fill_random(&mut padding[..pad])?;
        pkt.extend_from_slice(&padding[..pad]);
        self.send_cipher.seal(self.send_seq, &mut pkt)?;
        self.send_seq = self.send_seq.wrapping_add(1);
        self.wbuf.extend_from_slice(&pkt);
        Ok(())
    }

    pub async fn flush(&mut self) -> Result<()> {
        if !self.wbuf.is_empty() {
            let buf = std::mem::take(&mut self.wbuf);
            self.write_chunked(&buf).await?;
            self.wbuf = buf;
            self.wbuf.clear();
        }
        Ok(())
    }

    pub async fn send(&mut self, payload: &[u8]) -> Result<()> {
        self.queue(payload)?;
        self.flush().await
    }

    pub async fn recv(&mut self) -> Result<Vec<u8>> {
        self.fill(4).await?;
        let len = self
            .recv_cipher
            .packet_len(self.recv_seq, &self.rbuf[self.rstart..]) as usize;
        if !(5..=MAX_PACKET).contains(&len) {
            bail!(Protocol, "invalid SSH packet length {len}");
        }
        let aead = self.recv_cipher.is_aead();
        let bs = self.recv_cipher.block_size();
        if aead && !len.is_multiple_of(bs) {
            bail!(Protocol, "SSH packet length {len} not block aligned");
        }
        let tag_len = self.recv_cipher.tag_len();
        let total = 4 + len + tag_len;
        self.fill(total).await?;
        let start = self.rstart;
        let mut pkt = self.rbuf[start..start + 4 + len].to_vec();
        let tag = &self.rbuf[start + 4 + len..start + total];
        self.recv_cipher.open(self.recv_seq, &mut pkt, tag)?;
        self.rstart += total;
        self.recv_seq = self.recv_seq.wrapping_add(1);
        let pad = pkt[4] as usize;
        if pad + 1 > len {
            bail!(Protocol, "invalid SSH padding length");
        }
        pkt.truncate(4 + len - pad);
        pkt.drain(..5);
        Ok(pkt)
    }
}
