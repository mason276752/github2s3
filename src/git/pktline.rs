//! pkt-line framing used by the git wire protocol.

use super::GitIo;
use crate::bail;
use crate::error::Result;

pub const FLUSH: &[u8] = b"0000";
pub const DELIM: &[u8] = b"0001";

#[derive(Debug, PartialEq, Eq)]
pub enum Pkt {
    Flush,
    Delim,
    End,
    Data(Vec<u8>),
}

pub fn pkt(data: &[u8]) -> Vec<u8> {
    let mut out = format!("{:04x}", data.len() + 4).into_bytes();
    out.extend_from_slice(data);
    out
}

pub fn pkt_line(s: &str) -> Vec<u8> {
    pkt(format!("{s}\n").as_bytes())
}

pub fn trim_lf(d: &[u8]) -> &[u8] {
    d.strip_suffix(b"\n").unwrap_or(d)
}

pub async fn read_pkt<I: GitIo>(io: &mut I) -> Result<Pkt> {
    let mut hdr = [0u8; 4];
    io.read_exact(&mut hdr).await?;
    let len = std::str::from_utf8(&hdr)
        .ok()
        .and_then(|s| usize::from_str_radix(s, 16).ok())
        .ok_or_else(|| {
            crate::err!(
                Protocol,
                "invalid pkt-line header {:?}",
                String::from_utf8_lossy(&hdr)
            )
        })?;
    match len {
        0 => Ok(Pkt::Flush),
        1 => Ok(Pkt::Delim),
        2 => Ok(Pkt::End),
        3 => bail!(Protocol, "invalid pkt-line length 3"),
        n => {
            let mut d = vec![0u8; n - 4];
            io.read_exact(&mut d).await?;
            if let Some(msg) = d.strip_prefix(b"ERR ") {
                let msg = String::from_utf8_lossy(trim_lf(msg)).to_string();
                return Err(crate::error::Error::new(
                    crate::ssh::classify_remote_error(&msg),
                    msg,
                ));
            }
            Ok(Pkt::Data(d))
        }
    }
}
