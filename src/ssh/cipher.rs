//! Packet ciphers. Only AEAD modes are implemented (the ones every modern
//! OpenSSH-compatible server, including GitHub, supports):
//! `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com`.

use crate::bail;
use crate::error::Result;
use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::ChaCha20Legacy;
use poly1305::Poly1305;
use subtle::ConstantTimeEq;

pub const CHACHA: &str = "chacha20-poly1305@openssh.com";
pub const AES256_GCM: &str = "aes256-gcm@openssh.com";
pub const AES128_GCM: &str = "aes128-gcm@openssh.com";
pub const SUPPORTED: &[&str] = &[CHACHA, AES256_GCM, AES128_GCM];

/// (key length, IV length) for a cipher name.
pub fn key_iv_len(name: &str) -> (usize, usize) {
    match name {
        CHACHA => (64, 0),
        AES256_GCM => (32, 12),
        AES128_GCM => (16, 12),
        _ => (0, 0),
    }
}

pub enum Cipher {
    None,
    ChaCha { main: [u8; 32], header: [u8; 32] },
    Gcm128 { c: Box<Aes128Gcm>, iv: [u8; 12] },
    Gcm256 { c: Box<Aes256Gcm>, iv: [u8; 12] },
}

fn bump_iv(iv: &mut [u8; 12]) {
    let mut ctr = u64::from_be_bytes(iv[4..].try_into().unwrap());
    ctr = ctr.wrapping_add(1);
    iv[4..].copy_from_slice(&ctr.to_be_bytes());
}

impl Cipher {
    pub fn new(name: &str, key: &[u8], iv: &[u8]) -> Result<Self> {
        Ok(match name {
            CHACHA => Cipher::ChaCha {
                main: key[..32].try_into().unwrap(),
                header: key[32..64].try_into().unwrap(),
            },
            AES256_GCM => Cipher::Gcm256 {
                c: Box::new(Aes256Gcm::new(GenericArray::from_slice(key))),
                iv: iv.try_into().unwrap(),
            },
            AES128_GCM => Cipher::Gcm128 {
                c: Box::new(Aes128Gcm::new(GenericArray::from_slice(key))),
                iv: iv.try_into().unwrap(),
            },
            _ => bail!(Protocol, "unsupported cipher {name}"),
        })
    }

    pub fn block_size(&self) -> usize {
        match self {
            Cipher::Gcm128 { .. } | Cipher::Gcm256 { .. } => 16,
            _ => 8,
        }
    }

    pub fn tag_len(&self) -> usize {
        match self {
            Cipher::None => 0,
            _ => 16,
        }
    }

    pub fn is_aead(&self) -> bool {
        !matches!(self, Cipher::None)
    }

    fn chacha(key: &[u8; 32], seq: u32) -> ChaCha20Legacy {
        let nonce = (seq as u64).to_be_bytes();
        ChaCha20Legacy::new(key.into(), &nonce.into())
    }

    /// Decode the packet length from the first four bytes on the wire.
    pub fn packet_len(&self, seq: u32, first4: &[u8]) -> u32 {
        let mut b: [u8; 4] = first4[..4].try_into().unwrap();
        if let Cipher::ChaCha { header, .. } = self {
            Self::chacha(header, seq).apply_keystream(&mut b);
        }
        u32::from_be_bytes(b)
    }

    /// `pkt` holds `uint32 length || body` in plaintext. Encrypts in place and
    /// appends the authentication tag.
    pub fn seal(&mut self, seq: u32, pkt: &mut Vec<u8>) -> Result<()> {
        match self {
            Cipher::None => {}
            Cipher::ChaCha { main, header } => {
                Self::chacha(header, seq).apply_keystream(&mut pkt[..4]);
                let mut c = Self::chacha(main, seq);
                let mut poly_key = [0u8; 32];
                c.apply_keystream(&mut poly_key);
                c.seek(64u64);
                c.apply_keystream(&mut pkt[4..]);
                let tag = Poly1305::new(GenericArray::from_slice(&poly_key)).compute_unpadded(pkt);
                pkt.extend_from_slice(&tag);
            }
            Cipher::Gcm128 { c, iv } => {
                let (aad, body) = pkt.split_at_mut(4);
                let tag = c
                    .encrypt_in_place_detached(GenericArray::from_slice(iv), aad, body)
                    .map_err(|_| crate::err!(Protocol, "encryption failed"))?;
                pkt.extend_from_slice(&tag);
                bump_iv(iv);
            }
            Cipher::Gcm256 { c, iv } => {
                let (aad, body) = pkt.split_at_mut(4);
                let tag = c
                    .encrypt_in_place_detached(GenericArray::from_slice(iv), aad, body)
                    .map_err(|_| crate::err!(Protocol, "encryption failed"))?;
                pkt.extend_from_slice(&tag);
                bump_iv(iv);
            }
        }
        Ok(())
    }

    /// `pkt` holds the on-wire `length || body` (without tag). Verifies `tag`
    /// and decrypts the body in place; the length field is left as received.
    pub fn open(&mut self, seq: u32, pkt: &mut [u8], tag: &[u8]) -> Result<()> {
        match self {
            Cipher::None => {}
            Cipher::ChaCha { main, .. } => {
                let mut c = Self::chacha(main, seq);
                let mut poly_key = [0u8; 32];
                c.apply_keystream(&mut poly_key);
                let expect =
                    Poly1305::new(GenericArray::from_slice(&poly_key)).compute_unpadded(pkt);
                if !bool::from(expect.as_slice().ct_eq(tag)) {
                    bail!(Protocol, "SSH packet MAC verification failed");
                }
                c.seek(64u64);
                c.apply_keystream(&mut pkt[4..]);
            }
            Cipher::Gcm128 { c, iv } => {
                let (aad, body) = pkt.split_at_mut(4);
                c.decrypt_in_place_detached(
                    GenericArray::from_slice(iv),
                    aad,
                    body,
                    GenericArray::from_slice(tag),
                )
                .map_err(|_| crate::err!(Protocol, "SSH packet MAC verification failed"))?;
                bump_iv(iv);
            }
            Cipher::Gcm256 { c, iv } => {
                let (aad, body) = pkt.split_at_mut(4);
                c.decrypt_in_place_detached(
                    GenericArray::from_slice(iv),
                    aad,
                    body,
                    GenericArray::from_slice(tag),
                )
                .map_err(|_| crate::err!(Protocol, "SSH packet MAC verification failed"))?;
                bump_iv(iv);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(name: &str) {
        let (kl, il) = key_iv_len(name);
        let key: Vec<u8> = (0..kl as u8).collect();
        let iv: Vec<u8> = (0..il as u8).map(|x| x + 100).collect();
        let mut tx = Cipher::new(name, &key, &iv).unwrap();
        let mut rx = Cipher::new(name, &key, &iv).unwrap();
        for seq in [0u32, 1, 7, u32::MAX] {
            let body = b"\x04hello world, padded....".to_vec();
            let mut pkt = (body.len() as u32).to_be_bytes().to_vec();
            pkt.extend_from_slice(&body);
            tx.seal(seq, &mut pkt).unwrap();
            assert_eq!(rx.packet_len(seq, &pkt[..4]) as usize, body.len());
            let tag = pkt.split_off(pkt.len() - 16);
            rx.open(seq, &mut pkt, &tag).unwrap();
            assert_eq!(&pkt[4..], &body[..]);
        }
        // Tampering is detected.
        let mut pkt = vec![0, 0, 0, 8, 4, 1, 2, 3, 4, 5, 6, 7];
        tx.seal(9, &mut pkt).unwrap();
        let mut tag = pkt.split_off(pkt.len() - 16);
        tag[0] ^= 1;
        assert!(rx.open(9, &mut pkt, &tag).is_err());
    }

    #[test]
    fn ciphers_roundtrip() {
        for c in SUPPORTED {
            roundtrip(c);
        }
    }
}
