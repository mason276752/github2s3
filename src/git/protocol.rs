//! `git-upload-pack` (protocol v2) and `git-receive-pack` (v0) clients.

use super::object::Oid;
use super::pack::{write_pack, PackObject, PackParser};
use super::pktline::{pkt, pkt_line, read_pkt, trim_lf, Pkt, DELIM, FLUSH};
use super::GitIo;
use crate::error::Result;
use crate::{bail, err};
use std::collections::HashMap;

pub const AGENT: &str = concat!("github2s3/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone)]
pub struct RefEntry {
    pub name: String,
    pub oid: Option<Oid>,
    pub symref_target: Option<String>,
}

pub struct UploadPack<I> {
    pub io: I,
    pub caps: Vec<String>,
}

impl<I> UploadPack<I> {
    /// Continue using an already negotiated v2 channel (protocol v2 is
    /// stateless per command, so one channel serves many commands).
    pub fn resume(io: I, caps: Vec<String>) -> Self {
        Self { io, caps }
    }

    fn cap_in<'c>(caps: &'c [String], name: &str) -> Option<&'c str> {
        caps.iter().find_map(|c| {
            if c == name {
                Some("")
            } else {
                c.strip_prefix(name).and_then(|r| r.strip_prefix('='))
            }
        })
    }

    fn cap(&self, name: &str) -> Option<&str> {
        Self::cap_in(&self.caps, name)
    }

    fn command(&self, name: &str) -> Vec<u8> {
        let mut req = pkt_line(&format!("command={name}"));
        if self.cap("agent").is_some() {
            req.extend(pkt_line(&format!("agent={AGENT}")));
        }
        if self.cap("object-format").is_some() {
            req.extend(pkt_line("object-format=sha1"));
        }
        req.extend_from_slice(DELIM);
        req
    }

    /// The bytes of an `ls-refs` request (can be pipelined behind `exec`).
    pub fn ls_refs_request(&self, prefixes: &[&str]) -> Result<Vec<u8>> {
        let ls_caps = self
            .cap("ls-refs")
            .ok_or_else(|| err!(Protocol, "server lacks ls-refs"))?
            .to_string();
        let mut req = self.command("ls-refs");
        req.extend(pkt_line("symrefs"));
        if ls_caps.split(' ').any(|c| c == "unborn") {
            req.extend(pkt_line("unborn"));
        }
        for p in prefixes {
            req.extend(pkt_line(&format!("ref-prefix {p}")));
        }
        req.extend_from_slice(FLUSH);
        Ok(req)
    }
}

impl<I: GitIo> UploadPack<I> {
    pub async fn handshake(mut io: I) -> Result<Self> {
        let first = read_pkt(&mut io).await?;
        match first {
            Pkt::Data(d) if trim_lf(&d) == b"version 2" => {}
            Pkt::Data(_) => bail!(Protocol, "git server does not speak protocol v2 (is GIT_PROTOCOL accepted by the SSH server?)"),
            _ => bail!(Protocol, "unexpected git capability advertisement"),
        }
        let mut caps = Vec::new();
        loop {
            match read_pkt(&mut io).await? {
                Pkt::Data(d) => caps.push(String::from_utf8_lossy(trim_lf(&d)).to_string()),
                Pkt::Flush => break,
                _ => bail!(Protocol, "unexpected packet in capability advertisement"),
            }
        }
        if let Some(fmt) = UploadPack::<()>::cap_in(&caps, "object-format") {
            if fmt != "sha1" {
                bail!(Protocol, "unsupported object format {fmt}");
            }
        }
        Ok(Self { io, caps })
    }

    pub async fn ls_refs(&mut self, prefixes: &[&str]) -> Result<Vec<RefEntry>> {
        let req = self.ls_refs_request(prefixes)?;
        self.io.write_all(&req).await?;
        self.read_ls_refs().await
    }

    pub async fn read_ls_refs(&mut self) -> Result<Vec<RefEntry>> {
        let mut out = Vec::new();
        loop {
            match read_pkt(&mut self.io).await? {
                Pkt::Flush => break,
                Pkt::Data(d) => {
                    let line = String::from_utf8_lossy(trim_lf(&d)).to_string();
                    let mut parts = line.split(' ');
                    let oid_s = parts.next().unwrap_or("");
                    let name = parts
                        .next()
                        .ok_or_else(|| err!(Protocol, "malformed ls-refs line"))?
                        .to_string();
                    let oid = if oid_s == "unborn" {
                        None
                    } else {
                        Some(
                            Oid::from_hex(oid_s)
                                .ok_or_else(|| err!(Protocol, "malformed oid in ls-refs"))?,
                        )
                    };
                    let symref_target = parts
                        .find_map(|a| a.strip_prefix("symref-target:"))
                        .map(|s| s.to_string());
                    out.push(RefEntry {
                        name,
                        oid,
                        symref_target,
                    });
                }
                _ => bail!(Protocol, "unexpected packet in ls-refs response"),
            }
        }
        Ok(out)
    }

    /// Run a `fetch` command, feeding the returned packfile into `parser`.
    pub async fn fetch(
        &mut self,
        wants: &[Oid],
        deepen: Option<u32>,
        filter: Option<&str>,
        parser: &mut PackParser,
    ) -> Result<()> {
        self.fetch_with_haves(wants, &[], deepen, filter, parser)
            .await
    }

    /// `haves` tell the server what we already hold, so only new objects
    /// (e.g. the trees changed by an external push) are sent.
    pub async fn fetch_with_haves(
        &mut self,
        wants: &[Oid],
        haves: &[Oid],
        deepen: Option<u32>,
        filter: Option<&str>,
        parser: &mut PackParser,
    ) -> Result<()> {
        let fetch_caps = self.cap("fetch").unwrap_or("").to_string();
        let mut req = self.command("fetch");
        req.extend(pkt_line("no-progress"));
        req.extend(pkt_line("ofs-delta"));
        if let Some(d) = deepen {
            if !fetch_caps.split(' ').any(|c| c == "shallow") {
                bail!(Protocol, "server does not support shallow fetches");
            }
            req.extend(pkt_line(&format!("deepen {d}")));
        }
        if let Some(f) = filter {
            if !fetch_caps.split(' ').any(|c| c == "filter") {
                bail!(Protocol, "server does not support partial clone filters");
            }
            req.extend(pkt_line(&format!("filter {f}")));
        }
        for w in wants {
            req.extend(pkt_line(&format!("want {w}")));
        }
        for h in haves {
            req.extend(pkt_line(&format!("have {h}")));
        }
        req.extend(pkt_line("done"));
        req.extend_from_slice(FLUSH);
        self.io.write_all(&req).await?;

        loop {
            let header = match read_pkt(&mut self.io).await? {
                Pkt::Data(d) => String::from_utf8_lossy(trim_lf(&d)).to_string(),
                Pkt::Flush => bail!(Protocol, "fetch response ended without a packfile"),
                _ => bail!(Protocol, "unexpected packet in fetch response"),
            };
            if header == "packfile" {
                loop {
                    match read_pkt(&mut self.io).await? {
                        Pkt::Flush => {
                            return if parser.is_done() {
                                Ok(())
                            } else {
                                Err(err!(Protocol, "truncated packfile"))
                            }
                        }
                        Pkt::Data(d) => match d.first() {
                            Some(1) => parser.feed(&d[1..])?,
                            Some(2) => {}
                            Some(3) => bail!(
                                Protocol,
                                "git server error: {}",
                                String::from_utf8_lossy(&d[1..]).trim()
                            ),
                            _ => bail!(Protocol, "invalid sideband packet"),
                        },
                        _ => bail!(Protocol, "unexpected packet in packfile section"),
                    }
                }
            }
            // Skip other sections (shallow-info, acknowledgments, ...).
            loop {
                match read_pkt(&mut self.io).await? {
                    Pkt::Data(_) => continue,
                    Pkt::Delim => break,
                    Pkt::Flush => bail!(Protocol, "fetch response ended without a packfile"),
                    Pkt::End => bail!(Protocol, "unexpected response-end"),
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct RefUpdate {
    pub name: String,
    /// `Oid::ZERO` to create.
    pub old: Oid,
    /// `Oid::ZERO` to delete.
    pub new: Oid,
}

#[derive(Debug)]
pub struct PushReport {
    pub unpack_error: Option<String>,
    /// ref name -> rejection reason (None when accepted)
    pub refs: HashMap<String, Option<String>>,
}

impl PushReport {
    pub fn rejection(&self, name: &str) -> Option<String> {
        match self.refs.get(name) {
            Some(r) => r.clone(),
            None => Some("no status reported".into()),
        }
    }
}

pub struct ReceivePack<I> {
    pub io: I,
    pub refs: HashMap<String, Oid>,
    caps: Vec<String>,
}

impl<I: GitIo> ReceivePack<I> {
    pub async fn handshake(mut io: I) -> Result<Self> {
        let mut refs = HashMap::new();
        let mut caps = Vec::new();
        let mut first = true;
        loop {
            match read_pkt(&mut io).await? {
                Pkt::Flush => break,
                Pkt::Data(d) => {
                    let d = trim_lf(&d);
                    if d.starts_with(b"version ") || d.starts_with(b"shallow ") {
                        continue;
                    }
                    let (line, cap_part) = match d.iter().position(|&b| b == 0) {
                        Some(i) => (&d[..i], Some(&d[i + 1..])),
                        None => (d, None),
                    };
                    if first {
                        if let Some(c) = cap_part {
                            caps = String::from_utf8_lossy(c)
                                .split(' ')
                                .filter(|s| !s.is_empty())
                                .map(String::from)
                                .collect();
                        }
                        first = false;
                    }
                    let line = String::from_utf8_lossy(line);
                    if let Some((oid, name)) = line.split_once(' ') {
                        if name != "capabilities^{}" {
                            if let Some(o) = Oid::from_hex(oid) {
                                refs.insert(name.to_string(), o);
                            }
                        }
                    }
                }
                _ => bail!(Protocol, "unexpected packet in receive-pack advertisement"),
            }
        }
        if let Some(fmt) = caps.iter().find_map(|c| c.strip_prefix("object-format=")) {
            if fmt != "sha1" {
                bail!(Protocol, "unsupported object format {fmt}");
            }
        }
        Ok(Self { io, refs, caps })
    }

    fn has(&self, cap: &str) -> bool {
        self.caps
            .iter()
            .any(|c| c == cap || c.starts_with(&format!("{cap}=")))
    }

    /// Abort without pushing anything.
    pub async fn abort(mut self) -> Result<I> {
        self.io.write_all(FLUSH).await?;
        Ok(self.io)
    }

    /// Send the ref updates and a pack of `objects`, then read the report.
    /// `compress_blobs` deflates blobs (see `pack::write_pack`).
    pub async fn push(
        mut self,
        updates: &[RefUpdate],
        objects: &[PackObject<'_>],
        compress_blobs: bool,
    ) -> Result<(I, PushReport)> {
        if updates.is_empty() {
            bail!(Internal, "empty push");
        }
        let sideband = self.has("side-band-64k");
        let mut caps = vec!["report-status".to_string()];
        if sideband {
            caps.push("side-band-64k".into());
        }
        if self.has("quiet") {
            caps.push("quiet".into());
        }
        if updates.len() > 1 && self.has("atomic") {
            caps.push("atomic".into());
        }
        if self.has("object-format") {
            caps.push("object-format=sha1".into());
        }
        if self.has("agent") {
            caps.push(format!("agent={AGENT}"));
        }
        let mut req = Vec::new();
        for (i, u) in updates.iter().enumerate() {
            let mut line = format!("{} {} {}", u.old, u.new, u.name).into_bytes();
            if i == 0 {
                line.push(0);
                line.extend_from_slice(caps.join(" ").as_bytes());
            }
            line.push(b'\n');
            req.extend(pkt(&line));
        }
        req.extend_from_slice(FLUSH);
        let stage = |what: &'static str| {
            move |e: crate::error::Error| {
                crate::error::Error::new(e.kind, format!("{} [push: {what}]", e.msg))
            }
        };
        self.io
            .write_all(&req)
            .await
            .map_err(stage("sending ref updates"))?;
        let delete_only = updates.iter().all(|u| u.new.is_zero());
        if !delete_only {
            write_pack(&mut self.io, objects, compress_blobs)
                .await
                .map_err(stage("sending pack"))?;
        }

        // Collect the report (possibly wrapped in sideband channel 1).
        let report_lines = self
            .read_report(sideband)
            .await
            .map_err(stage("reading report"))?;
        let mut report = PushReport {
            unpack_error: None,
            refs: HashMap::new(),
        };
        for l in report_lines {
            if let Some(r) = l.strip_prefix("unpack ") {
                if r != "ok" {
                    report.unpack_error = Some(r.to_string());
                }
            } else if let Some(r) = l.strip_prefix("ok ") {
                report.refs.insert(r.to_string(), None);
            } else if let Some(r) = l.strip_prefix("ng ") {
                let (name, reason) = r.split_once(' ').unwrap_or((r, "rejected"));
                report
                    .refs
                    .insert(name.to_string(), Some(reason.to_string()));
            }
        }
        Ok((self.io, report))
    }

    async fn read_report(&mut self, sideband: bool) -> Result<Vec<String>> {
        let mut report_lines: Vec<String> = Vec::new();
        if sideband {
            let mut inner: Vec<u8> = Vec::new();
            loop {
                match read_pkt(&mut self.io).await? {
                    Pkt::Flush => break,
                    Pkt::Data(d) => match d.first() {
                        Some(1) => inner.extend_from_slice(&d[1..]),
                        Some(2) => {}
                        Some(3) => bail!(Rejected, "{}", String::from_utf8_lossy(&d[1..]).trim()),
                        _ => bail!(Protocol, "invalid sideband packet"),
                    },
                    _ => bail!(Protocol, "unexpected packet in push report"),
                }
            }
            let mut i = 0;
            while i + 4 <= inner.len() {
                let len =
                    usize::from_str_radix(std::str::from_utf8(&inner[i..i + 4]).unwrap_or("x"), 16)
                        .map_err(|_| err!(Protocol, "bad report pkt-line"))?;
                if len == 0 {
                    break;
                }
                if len < 4 || i + len > inner.len() {
                    bail!(Protocol, "bad report pkt-line");
                }
                report_lines
                    .push(String::from_utf8_lossy(trim_lf(&inner[i + 4..i + len])).to_string());
                i += len;
            }
        } else {
            loop {
                match read_pkt(&mut self.io).await? {
                    Pkt::Flush => break,
                    Pkt::Data(d) => {
                        report_lines.push(String::from_utf8_lossy(trim_lf(&d)).to_string())
                    }
                    _ => bail!(Protocol, "unexpected packet in push report"),
                }
            }
        }
        Ok(report_lines)
    }
}
