//! A minimal SSH-2 client: curve25519 key exchange, AEAD ciphers, public key
//! authentication and `exec` session channels. Enough to run
//! `git-upload-pack` / `git-receive-pack` on GitHub from a Cloudflare Worker.

pub mod cipher;
pub mod keys;
pub mod transport;
pub mod wire;

use crate::error::{ErrorKind, Result};
use crate::util::fill_random;
use crate::{bail, err};
use cipher::Cipher;
use sha2::{Digest, Sha256};
use signature::Verifier;
use ssh_encoding::Decode;
use ssh_key::{HashAlg, PrivateKey, PublicKey};
use std::collections::HashMap;
use tokio::io::{AsyncRead, AsyncWrite};
use transport::Transport;
use wire::{Reader, Writer};

// Message numbers (RFC 4250).
const MSG_DISCONNECT: u8 = 1;
const MSG_IGNORE: u8 = 2;
const MSG_UNIMPLEMENTED: u8 = 3;
const MSG_DEBUG: u8 = 4;
const MSG_SERVICE_REQUEST: u8 = 5;
const MSG_SERVICE_ACCEPT: u8 = 6;
const MSG_EXT_INFO: u8 = 7;
const MSG_KEXINIT: u8 = 20;
const MSG_NEWKEYS: u8 = 21;
const MSG_KEX_ECDH_INIT: u8 = 30;
const MSG_KEX_ECDH_REPLY: u8 = 31;
const MSG_USERAUTH_REQUEST: u8 = 50;
const MSG_USERAUTH_FAILURE: u8 = 51;
const MSG_USERAUTH_SUCCESS: u8 = 52;
const MSG_USERAUTH_BANNER: u8 = 53;
const MSG_GLOBAL_REQUEST: u8 = 80;
const MSG_REQUEST_SUCCESS: u8 = 81;
const MSG_REQUEST_FAILURE: u8 = 82;
const MSG_CHANNEL_OPEN: u8 = 90;
const MSG_CHANNEL_OPEN_CONFIRMATION: u8 = 91;
const MSG_CHANNEL_OPEN_FAILURE: u8 = 92;
const MSG_CHANNEL_WINDOW_ADJUST: u8 = 93;
const MSG_CHANNEL_DATA: u8 = 94;
const MSG_CHANNEL_EXTENDED_DATA: u8 = 95;
const MSG_CHANNEL_EOF: u8 = 96;
const MSG_CHANNEL_CLOSE: u8 = 97;
const MSG_CHANNEL_REQUEST: u8 = 98;
const MSG_CHANNEL_SUCCESS: u8 = 99;
const MSG_CHANNEL_FAILURE: u8 = 100;

const KEX_ALGS: &[&str] = &["curve25519-sha256", "curve25519-sha256@libssh.org"];
pub const HOSTKEY_ALGS: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "rsa-sha2-512",
    "rsa-sha2-256",
];
// Only offered so MAC negotiation succeeds; AEAD ciphers ignore it.
const MAC_ALGS: &[&str] = &[
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-256",
    "hmac-sha2-512",
];
const STRICT_KEX_C: &str = "kex-strict-c-v00@openssh.com";
const STRICT_KEX_S: &str = "kex-strict-s-v00@openssh.com";

const WINDOW: u32 = 4 * 1024 * 1024;
const MAX_DATA: u32 = 32 * 1024;

/// GitHub's published SSH host key fingerprints.
pub const GITHUB_FINGERPRINTS: &[&str] = &[
    "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",
    "SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM",
    "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s",
];

pub struct ClientConfig {
    pub user: String,
    /// Accepted host key fingerprints (`SHA256:...`). Empty = accept any (insecure).
    pub host_fingerprints: Vec<String>,
    pub client_id: String,
    /// Cipher preference (defaults to all supported ciphers).
    pub ciphers: Vec<&'static str>,
    /// Host key algorithm preference.
    pub hostkey_algs: Vec<&'static str>,
}

impl ClientConfig {
    pub fn new(user: &str, host_fingerprints: Vec<String>) -> Self {
        Self {
            user: user.to_string(),
            host_fingerprints,
            client_id: format!("github2s3_{}", env!("CARGO_PKG_VERSION")),
            ciphers: cipher::SUPPORTED.to_vec(),
            hostkey_algs: HOSTKEY_ALGS.to_vec(),
        }
    }
}

/// An authenticated SSH connection. Several `exec` channels may be open at
/// once; incoming packets are routed to per-channel buffers by recipient id.
pub struct Session<S> {
    t: Transport<S>,
    session_id: Vec<u8>,
    next_channel: u32,
    channels: HashMap<u32, ChanState>,
    /// Reply to our last global request (keepalive).
    global_reply: Option<bool>,
    pub host_fingerprint: String,
    /// Negotiated (host key algorithm, cipher).
    pub negotiated: (String, String),
}

#[derive(Default)]
struct ChanState {
    remote_id: u32,
    remote_window: u64,
    remote_max: usize,
    local_window: u32,
    buf: Vec<u8>,
    pos: usize,
    stderr: Vec<u8>,
    open: Option<std::result::Result<(), String>>,
    reply: Option<bool>,
    eof: bool,
    closed: bool,
    sent_close: bool,
    /// Closed without waiting; the state is dropped when the server's CLOSE arrives.
    detached: bool,
    exit_status: Option<u32>,
}

fn negotiate<'a>(ours: &[&'a str], theirs: &[&str], what: &str) -> Result<&'a str> {
    ours.iter()
        .find(|a| theirs.contains(a))
        .copied()
        .ok_or_else(|| {
            err!(
                Protocol,
                "no common {what} algorithm (server offers: {})",
                theirs.join(",")
            )
        })
}

fn derive_key(k: &[u8], h: &[u8], letter: u8, sid: &[u8], need: usize) -> Vec<u8> {
    let mut out = Sha256::new()
        .chain_update(k)
        .chain_update(h)
        .chain_update([letter])
        .chain_update(sid)
        .finalize()
        .to_vec();
    while out.len() < need {
        let more = Sha256::new()
            .chain_update(k)
            .chain_update(h)
            .chain_update(&out)
            .finalize();
        out.extend_from_slice(&more);
    }
    out.truncate(need);
    out
}

fn disconnect_error(p: &[u8]) -> crate::error::Error {
    let mut r = Reader::new(&p[1..]);
    let code = r.u32().unwrap_or(0);
    let desc = r.str().unwrap_or("");
    err!(Io, "server disconnected (code {code}): {desc}")
}

/// Map stderr text from the git host to an error kind.
pub fn classify_remote_error(stderr: &str) -> ErrorKind {
    let s = stderr.to_ascii_lowercase();
    if s.contains("repository not found")
        || s.contains("does not appear to be a git repository")
        || s.contains("not found")
    {
        ErrorKind::RepoNotFound
    } else if s.contains("permission")
        || s.contains("denied")
        || s.contains("read only")
        || s.contains("read-only")
    {
        ErrorKind::Auth
    } else {
        ErrorKind::Protocol
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Session<S> {
    /// Perform the version exchange, key exchange and user authentication.
    pub async fn connect(stream: S, cfg: &ClientConfig, key: &PrivateKey) -> Result<Self> {
        let mut t = Transport::new(stream);
        let v_c = format!("SSH-2.0-{}", cfg.client_id);

        // Send our version and KEXINIT right away (saves a round trip).
        let mut cookie = [0u8; 16];
        fill_random(&mut cookie)?;
        let mut kex_list: Vec<&str> = KEX_ALGS.to_vec();
        kex_list.push("ext-info-c");
        kex_list.push(STRICT_KEX_C);
        let mut w = Writer::msg(MSG_KEXINIT);
        w.raw(&cookie)
            .name_list(&kex_list)
            .name_list(&cfg.hostkey_algs)
            .name_list(&cfg.ciphers)
            .name_list(&cfg.ciphers)
            .name_list(MAC_ALGS)
            .name_list(MAC_ALGS)
            .name_list(&["none"])
            .name_list(&["none"])
            .name_list(&[])
            .name_list(&[])
            .bool(false)
            .u32(0);
        let i_c = w.buf;
        t.write_raw(format!("{v_c}\r\n").as_bytes()).await?;
        t.send(&i_c).await?;

        let v_s = loop {
            let line = t.read_line().await?;
            if line.starts_with(b"SSH-") {
                break line;
            }
        };
        if !(v_s.starts_with(b"SSH-2.0-") || v_s.starts_with(b"SSH-1.99-")) {
            bail!(
                Protocol,
                "unsupported SSH server version {}",
                String::from_utf8_lossy(&v_s)
            );
        }

        let i_s = loop {
            let p = t.recv().await?;
            match p.first() {
                Some(&MSG_KEXINIT) => break p,
                Some(&MSG_IGNORE) | Some(&MSG_DEBUG) => continue,
                Some(&MSG_DISCONNECT) => return Err(disconnect_error(&p)),
                _ => bail!(Protocol, "expected KEXINIT"),
            }
        };
        let mut r = Reader::new(&i_s[17..]);
        let s_kex = r.name_list()?;
        let s_hostkey = r.name_list()?;
        let s_enc_cs = r.name_list()?;
        let s_enc_sc = r.name_list()?;
        let _s_mac_cs = r.name_list()?;
        let _s_mac_sc = r.name_list()?;
        let s_comp_cs = r.name_list()?;
        let s_comp_sc = r.name_list()?;
        let _ = negotiate(KEX_ALGS, &s_kex, "key exchange")?;
        let strict = s_kex.contains(&STRICT_KEX_S);
        let hostkey_alg = negotiate(&cfg.hostkey_algs, &s_hostkey, "host key")?;
        let enc_cs = negotiate(&cfg.ciphers, &s_enc_cs, "cipher")?;
        let enc_sc = negotiate(&cfg.ciphers, &s_enc_sc, "cipher")?;
        if !s_comp_cs.contains(&"none") || !s_comp_sc.contains(&"none") {
            bail!(Protocol, "server requires compression");
        }

        // curve25519-sha256 (RFC 8731)
        let mut secret_bytes = [0u8; 32];
        fill_random(&mut secret_bytes)?;
        let secret = x25519_dalek::StaticSecret::from(secret_bytes);
        let q_c = x25519_dalek::PublicKey::from(&secret);
        let mut w = Writer::msg(MSG_KEX_ECDH_INIT);
        w.bytes(q_c.as_bytes());
        t.send(&w.buf).await?;

        let reply = loop {
            let p = t.recv().await?;
            match p.first() {
                Some(&MSG_KEX_ECDH_REPLY) => break p,
                Some(&MSG_IGNORE) | Some(&MSG_DEBUG) if !strict => continue,
                Some(&MSG_DISCONNECT) => return Err(disconnect_error(&p)),
                _ => bail!(Protocol, "expected KEX_ECDH_REPLY"),
            }
        };
        let mut r = Reader::new(&reply[1..]);
        let k_s = r.bytes()?;
        let q_s = r.bytes()?;
        let sig_blob = r.bytes()?;
        let q_s_arr: [u8; 32] = q_s
            .try_into()
            .map_err(|_| err!(Protocol, "bad server ephemeral key"))?;
        let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(q_s_arr));
        if !shared.was_contributory() {
            bail!(Protocol, "invalid key exchange result");
        }
        let mut kw = Writer::new();
        kw.mpint(shared.as_bytes());
        let k = kw.buf;

        let mut hw = Writer::new();
        hw.bytes(v_c.as_bytes())
            .bytes(&v_s)
            .bytes(&i_c)
            .bytes(&i_s)
            .bytes(k_s)
            .bytes(q_c.as_bytes())
            .bytes(q_s)
            .raw(&k);
        let h = Sha256::digest(&hw.buf).to_vec();

        // Verify the host key and its signature over the exchange hash.
        let host_key =
            PublicKey::from_bytes(k_s).map_err(|e| err!(HostKey, "cannot parse host key: {e}"))?;
        let fingerprint = host_key.fingerprint(HashAlg::Sha256).to_string();
        if !cfg.host_fingerprints.is_empty()
            && !cfg.host_fingerprints.iter().any(|f| f == &fingerprint)
        {
            bail!(
                HostKey,
                "host key {fingerprint} is not in the trusted fingerprint list"
            );
        }
        let sig = ssh_key::Signature::decode(&mut &sig_blob[..])
            .map_err(|e| err!(HostKey, "bad host signature: {e}"))?;
        if sig.algorithm().as_str() != hostkey_alg {
            bail!(
                HostKey,
                "host signature algorithm {} != negotiated {hostkey_alg}",
                sig.algorithm().as_str()
            );
        }
        host_key
            .key_data()
            .verify(&h, &sig)
            .map_err(|_| err!(HostKey, "host key signature verification failed"))?;

        let session_id = h.clone();
        t.send(&[MSG_NEWKEYS]).await?;
        let (kl, il) = cipher::key_iv_len(enc_cs);
        t.send_cipher = Cipher::new(
            enc_cs,
            &derive_key(&k, &h, b'C', &session_id, kl),
            &derive_key(&k, &h, b'A', &session_id, il),
        )?;
        if strict {
            t.send_seq = 0;
        }
        loop {
            let p = t.recv().await?;
            match p.first() {
                Some(&MSG_NEWKEYS) => break,
                Some(&MSG_IGNORE) | Some(&MSG_DEBUG) if !strict => continue,
                Some(&MSG_DISCONNECT) => return Err(disconnect_error(&p)),
                _ => bail!(Protocol, "expected NEWKEYS"),
            }
        }
        let (kl, il) = cipher::key_iv_len(enc_sc);
        t.recv_cipher = Cipher::new(
            enc_sc,
            &derive_key(&k, &h, b'D', &session_id, kl),
            &derive_key(&k, &h, b'B', &session_id, il),
        )?;
        if strict {
            t.recv_seq = 0;
        }

        let mut sess = Session {
            t,
            session_id,
            next_channel: 0,
            channels: HashMap::new(),
            global_reply: None,
            host_fingerprint: fingerprint,
            negotiated: (hostkey_alg.to_string(), enc_cs.to_string()),
        };
        sess.authenticate(cfg, key).await?;
        Ok(sess)
    }

    /// Receive the next packet that is not transport-level noise.
    async fn recv(&mut self) -> Result<Vec<u8>> {
        loop {
            let p = self.t.recv().await?;
            match p.first() {
                Some(&MSG_IGNORE)
                | Some(&MSG_DEBUG)
                | Some(&MSG_UNIMPLEMENTED)
                | Some(&MSG_EXT_INFO) => continue,
                Some(&MSG_DISCONNECT) => return Err(disconnect_error(&p)),
                Some(&MSG_KEXINIT) => {
                    bail!(Protocol, "server-initiated re-keying is not supported")
                }
                Some(&MSG_GLOBAL_REQUEST) => {
                    let mut r = Reader::new(&p[1..]);
                    let _name = r.str()?;
                    if r.bool()? {
                        self.t.send(&[MSG_REQUEST_FAILURE]).await?;
                    }
                    continue;
                }
                Some(_) => return Ok(p),
                None => bail!(Protocol, "empty SSH packet"),
            }
        }
    }

    async fn authenticate(&mut self, cfg: &ClientConfig, key: &PrivateKey) -> Result<()> {
        let mut w = Writer::msg(MSG_SERVICE_REQUEST);
        w.str("ssh-userauth");
        self.t.send(&w.buf).await?;
        loop {
            let p = self.recv().await?;
            match p[0] {
                MSG_SERVICE_ACCEPT => break,
                MSG_USERAUTH_BANNER => continue,
                other => bail!(
                    Protocol,
                    "unexpected message {other} during service request"
                ),
            }
        }

        let algo = keys::auth_algorithm(key);
        let pubkey = key
            .public_key()
            .to_bytes()
            .map_err(|e| err!(Config, "cannot encode public key: {e}"))?;
        let mut sd = Writer::new();
        sd.bytes(&self.session_id)
            .u8(MSG_USERAUTH_REQUEST)
            .str(&cfg.user)
            .str("ssh-connection")
            .str("publickey")
            .bool(true)
            .str(&algo)
            .bytes(&pubkey);
        let sig_blob = keys::sign(key, &sd.buf)?;

        let mut w = Writer::msg(MSG_USERAUTH_REQUEST);
        w.str(&cfg.user)
            .str("ssh-connection")
            .str("publickey")
            .bool(true)
            .str(&algo)
            .bytes(&pubkey)
            .bytes(&sig_blob);
        self.t.send(&w.buf).await?;
        loop {
            let p = self.recv().await?;
            match p[0] {
                MSG_USERAUTH_SUCCESS => return Ok(()),
                MSG_USERAUTH_BANNER => continue,
                MSG_USERAUTH_FAILURE => {
                    let mut r = Reader::new(&p[1..]);
                    let methods = r.str().unwrap_or("");
                    bail!(
                        Auth,
                        "SSH public key authentication failed (server allows: {methods})"
                    );
                }
                other => bail!(Protocol, "unexpected message {other} during authentication"),
            }
        }
    }

    /// Read one packet and route it to its channel.
    async fn pump(&mut self) -> Result<()> {
        let p = self.recv().await?;
        let mut r = Reader::new(&p[1..]);
        let msg = p[0];
        if msg == MSG_REQUEST_SUCCESS || msg == MSG_REQUEST_FAILURE {
            self.global_reply = Some(msg == MSG_REQUEST_SUCCESS);
            return Ok(());
        }
        if !(MSG_CHANNEL_OPEN_CONFIRMATION..=MSG_CHANNEL_FAILURE).contains(&msg) {
            return Ok(());
        }
        let id = r.u32()?;
        let Some(ch) = self.channels.get_mut(&id) else {
            return Ok(()); // late packet for a channel we already dropped
        };
        let mut reply: Option<Vec<u8>> = None;
        match msg {
            MSG_CHANNEL_OPEN_CONFIRMATION => {
                ch.remote_id = r.u32()?;
                ch.remote_window = r.u32()? as u64;
                ch.remote_max = (r.u32()?).clamp(1024, MAX_DATA) as usize;
                ch.open = Some(Ok(()));
            }
            MSG_CHANNEL_OPEN_FAILURE => {
                let code = r.u32()?;
                let desc = r.str().unwrap_or("");
                ch.open = Some(Err(format!("channel open failed ({code}): {desc}")));
                ch.closed = true;
            }
            MSG_CHANNEL_WINDOW_ADJUST => ch.remote_window += r.u32()? as u64,
            MSG_CHANNEL_DATA | MSG_CHANNEL_EXTENDED_DATA => {
                if msg == MSG_CHANNEL_EXTENDED_DATA {
                    let _ty = r.u32()?;
                }
                let d = r.bytes()?;
                if msg == MSG_CHANNEL_DATA {
                    if ch.pos > 0 && ch.pos == ch.buf.len() {
                        ch.buf.clear();
                        ch.pos = 0;
                    }
                    ch.buf.extend_from_slice(d);
                } else if ch.stderr.len() < 64 * 1024 {
                    ch.stderr.extend_from_slice(d);
                }
                ch.local_window = ch.local_window.saturating_sub(d.len() as u32);
                if ch.local_window < WINDOW / 2 {
                    let mut w = Writer::msg(MSG_CHANNEL_WINDOW_ADJUST);
                    w.u32(ch.remote_id).u32(WINDOW - ch.local_window);
                    ch.local_window = WINDOW;
                    reply = Some(w.buf);
                }
            }
            MSG_CHANNEL_EOF => ch.eof = true,
            MSG_CHANNEL_CLOSE => {
                ch.eof = true;
                ch.closed = true;
                if !ch.sent_close {
                    ch.sent_close = true;
                    let mut w = Writer::msg(MSG_CHANNEL_CLOSE);
                    w.u32(ch.remote_id);
                    reply = Some(w.buf);
                }
                if ch.detached {
                    self.channels.remove(&id);
                }
            }
            MSG_CHANNEL_REQUEST => {
                let name = r.str()?;
                let want_reply = r.bool()?;
                if name == "exit-status" {
                    ch.exit_status = Some(r.u32()?);
                }
                if want_reply {
                    let mut w = Writer::msg(MSG_CHANNEL_FAILURE);
                    w.u32(ch.remote_id);
                    reply = Some(w.buf);
                }
            }
            MSG_CHANNEL_SUCCESS => ch.reply = Some(true),
            MSG_CHANNEL_FAILURE => ch.reply = Some(false),
            _ => {}
        }
        if let Some(w) = reply {
            self.t.send(&w).await?;
        }
        Ok(())
    }

    fn chan(&mut self, id: u32) -> Result<&mut ChanState> {
        self.channels
            .get_mut(&id)
            .ok_or_else(|| err!(Internal, "unknown SSH channel {id}"))
    }

    fn remote_error(&self, id: u32) -> crate::error::Error {
        let (msg, status) = match self.channels.get(&id) {
            Some(c) => (
                String::from_utf8_lossy(&c.stderr).trim().to_string(),
                c.exit_status,
            ),
            None => (String::new(), None),
        };
        if msg.is_empty() {
            err!(
                Protocol,
                "unexpected end of stream from git server (exit status {status:?})"
            )
        } else {
            crate::error::Error::new(classify_remote_error(&msg), msg)
        }
    }

    /// Open a session channel and run `cmd`, optionally passing environment variables.
    pub async fn exec(&mut self, cmd: &str, env: &[(&str, &str)]) -> Result<Channel<'_, S>> {
        let id = self.exec_id(cmd, env).await?;
        Ok(Channel { s: self, id })
    }

    /// Like [`exec`](Self::exec) but returns the channel id, so the channel
    /// can be kept open while the session is used for other channels.
    pub async fn exec_id(&mut self, cmd: &str, env: &[(&str, &str)]) -> Result<u32> {
        let id = self.next_channel;
        self.next_channel += 1;
        self.channels.insert(
            id,
            ChanState {
                local_window: WINDOW,
                ..Default::default()
            },
        );
        let mut w = Writer::msg(MSG_CHANNEL_OPEN);
        w.str("session").u32(id).u32(WINDOW).u32(MAX_DATA);
        self.t.send(&w.buf).await?;
        while self.chan(id)?.open.is_none() {
            self.pump().await?;
        }
        if let Some(Err(e)) = self.chan(id)?.open.clone() {
            self.channels.remove(&id);
            bail!(Protocol, "{e}");
        }
        let remote_id = self.chan(id)?.remote_id;
        for (k, v) in env {
            let mut w = Writer::msg(MSG_CHANNEL_REQUEST);
            w.u32(remote_id).str("env").bool(false).str(k).str(v);
            self.t.queue(&w.buf)?;
        }
        let mut w = Writer::msg(MSG_CHANNEL_REQUEST);
        w.u32(remote_id).str("exec").bool(true).str(cmd);
        self.t.queue(&w.buf)?;
        self.t.flush().await?;
        loop {
            let c = self.chan(id)?;
            if let Some(ok) = c.reply {
                if ok {
                    return Ok(id);
                }
                self.channels.remove(&id);
                bail!(Protocol, "server refused to execute `{cmd}`");
            }
            if c.closed {
                let e = self.remote_error(id);
                self.channels.remove(&id);
                return Err(e);
            }
            self.pump().await?;
        }
    }

    /// Borrow an open channel by id.
    pub fn channel(&mut self, id: u32) -> Channel<'_, S> {
        Channel { s: self, id }
    }

    pub fn is_open(&self, id: u32) -> bool {
        self.channels.get(&id).is_some_and(|c| !c.closed)
    }

    pub async fn read_exact(&mut self, id: u32, out: &mut [u8]) -> Result<()> {
        loop {
            let c = self.chan(id)?;
            if c.buf.len() - c.pos >= out.len() {
                out.copy_from_slice(&c.buf[c.pos..c.pos + out.len()]);
                c.pos += out.len();
                if c.pos > 256 * 1024 && c.pos * 2 > c.buf.len() {
                    let pos = c.pos;
                    c.buf.drain(..pos);
                    c.pos = 0;
                }
                return Ok(());
            }
            if c.eof || c.closed {
                return Err(self.remote_error(id));
            }
            if c.reply == Some(false) {
                bail!(Protocol, "server refused to execute the git command");
            }
            self.pump().await?;
        }
    }

    /// Send CHANNEL_OPEN without waiting for the confirmation. Keeping a
    /// pre-opened channel around makes a later `exec` cost no extra round trip.
    pub async fn open_channel(&mut self) -> Result<u32> {
        let id = self.next_channel;
        self.next_channel += 1;
        self.channels.insert(
            id,
            ChanState {
                local_window: WINDOW,
                ..Default::default()
            },
        );
        let mut w = Writer::msg(MSG_CHANNEL_OPEN);
        w.str("session").u32(id).u32(WINDOW).u32(MAX_DATA);
        self.t.send(&w.buf).await?;
        Ok(id)
    }

    /// Run `cmd` on an opened channel and send `stdin` right behind the exec
    /// request, without waiting for the server's reply (pipelining).
    pub async fn exec_pipelined(
        &mut self,
        id: u32,
        cmd: &str,
        env: &[(&str, &str)],
        stdin: &[u8],
    ) -> Result<()> {
        while self.chan(id)?.open.is_none() {
            self.pump().await?;
        }
        if let Some(Err(e)) = self.chan(id)?.open.clone() {
            self.channels.remove(&id);
            bail!(Protocol, "{e}");
        }
        let c = self.chan(id)?;
        if c.closed {
            bail!(Protocol, "channel closed before exec");
        }
        let remote = c.remote_id;
        for (k, v) in env {
            let mut w = Writer::msg(MSG_CHANNEL_REQUEST);
            w.u32(remote).str("env").bool(false).str(k).str(v);
            self.t.queue(&w.buf)?;
        }
        let mut w = Writer::msg(MSG_CHANNEL_REQUEST);
        w.u32(remote).str("exec").bool(true).str(cmd);
        self.t.queue(&w.buf)?;
        self.write_all(id, stdin).await
    }

    /// Close a channel without waiting for the server to acknowledge.
    pub async fn close_nowait(&mut self, id: u32) -> Result<()> {
        let Some(c) = self.channels.get_mut(&id) else {
            return Ok(());
        };
        if c.closed {
            self.channels.remove(&id);
            return Ok(());
        }
        c.detached = true;
        if !c.sent_close {
            c.sent_close = true;
            let remote = c.remote_id;
            let mut w = Writer::msg(MSG_CHANNEL_EOF);
            w.u32(remote);
            self.t.queue(&w.buf)?;
            let mut w = Writer::msg(MSG_CHANNEL_CLOSE);
            w.u32(remote);
            self.t.queue(&w.buf)?;
            self.t.flush().await?;
        }
        Ok(())
    }

    pub async fn write_all(&mut self, id: u32, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            let c = self.chan(id)?;
            if c.closed {
                return Err(self.remote_error(id));
            }
            if c.remote_window == 0 {
                // Send what is queued first: the server only grants more window
                // once it has consumed our data (or, for a fresh session channel,
                // once it has started the command we asked for).
                self.t.flush().await?;
                self.pump().await?;
                continue;
            }
            let n = data.len().min(c.remote_max).min(c.remote_window as usize);
            c.remote_window -= n as u64;
            let mut w = Writer::msg(MSG_CHANNEL_DATA);
            w.u32(c.remote_id).bytes(&data[..n]);
            self.t.queue(&w.buf)?;
            data = &data[n..];
        }
        self.t.flush().await
    }

    /// Send EOF + close and wait for the server to close its side.
    pub async fn close_channel(&mut self, id: u32) -> Result<()> {
        let c = self.chan(id)?;
        if !c.sent_close {
            c.sent_close = true;
            let remote = c.remote_id;
            let mut w = Writer::msg(MSG_CHANNEL_EOF);
            w.u32(remote);
            self.t.queue(&w.buf)?;
            let mut w = Writer::msg(MSG_CHANNEL_CLOSE);
            w.u32(remote);
            self.t.queue(&w.buf)?;
            self.t.flush().await?;
        }
        while !self.chan(id)?.closed {
            self.pump().await?;
        }
        self.channels.remove(&id);
        Ok(())
    }

    /// Round-trip a `keepalive@openssh.com` request: proves the connection
    /// is alive and keeps idle timers on both sides from closing it. Either
    /// reply (servers usually refuse the unknown request) counts.
    pub async fn keepalive(&mut self) -> Result<()> {
        self.global_reply = None;
        let mut w = Writer::msg(MSG_GLOBAL_REQUEST);
        w.str("keepalive@openssh.com").bool(true);
        self.t.send(&w.buf).await?;
        while self.global_reply.is_none() {
            self.pump().await?;
        }
        Ok(())
    }

    pub async fn disconnect(mut self) {
        let mut w = Writer::msg(MSG_DISCONNECT);
        w.u32(11).str("bye").str("");
        let _ = self.t.send(&w.buf).await;
    }
}

/// A handle to one open channel of a [`Session`].
pub struct Channel<'a, S> {
    s: &'a mut Session<S>,
    pub id: u32,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Channel<'_, S> {
    pub fn stderr_text(&self) -> String {
        self.s
            .channels
            .get(&self.id)
            .map(|c| String::from_utf8_lossy(&c.stderr).trim().to_string())
            .unwrap_or_default()
    }
    pub async fn read_exact(&mut self, out: &mut [u8]) -> Result<()> {
        self.s.read_exact(self.id, out).await
    }
    pub async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        self.s.write_all(self.id, data).await
    }
    pub async fn close(self) -> Result<()> {
        self.s.close_channel(self.id).await
    }
}
