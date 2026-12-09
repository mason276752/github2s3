//! Packfile reading (incremental, with delta resolution) and streaming writing.

use super::object::{hash_object, Kind, Object, ObjectStore, Oid};
use super::GitIo;
use crate::bail;
use crate::error::Result;
use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use sha1::{Digest, Sha1};
use std::collections::HashMap;

enum RawKind {
    Base(Kind),
    Ofs(u64),
    Ref(Oid),
}

struct RawEntry {
    kind: RawKind,
    data: Vec<u8>,
}

struct Inflating {
    d: Decompress,
    out: Vec<u8>,
    size: usize,
    offset: u64,
    kind: Option<RawKind>,
}

enum State {
    Header,
    Entry,
    Data(Box<Inflating>),
    Trailer,
    Done,
}

/// Incremental packfile parser: feed it bytes as they arrive from the
/// network so the compressed pack never has to be held in memory.
pub struct PackParser {
    buf: Vec<u8>,
    start: usize,
    offset: u64,
    sha: Sha1,
    state: State,
    total: u32,
    entries: Vec<RawEntry>,
    by_offset: HashMap<u64, usize>,
    inflated_bytes: usize,
    max_bytes: usize,
    /// Verify the trailing SHA-1 of the pack.
    verify: bool,
}

impl Default for PackParser {
    fn default() -> Self {
        Self::new(usize::MAX)
    }
}

impl PackParser {
    /// `max_bytes` bounds the total inflated size of all objects.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            start: 0,
            offset: 0,
            sha: Sha1::new(),
            state: State::Header,
            total: 0,
            entries: Vec::new(),
            by_offset: HashMap::new(),
            inflated_bytes: 0,
            max_bytes,
            verify: true,
        }
    }

    /// Skip the pack checksum. The transport already guarantees integrity
    /// (SSH MAC, TLS), and hashing every received byte costs wasm CPU.
    /// Object ids are still computed from the content.
    pub fn without_checksum(mut self) -> Self {
        self.verify = false;
        self
    }

    fn avail(&self) -> &[u8] {
        &self.buf[self.start..]
    }

    fn consume(&mut self, n: usize) {
        if self.verify {
            self.sha.update(&self.buf[self.start..self.start + n]);
        }
        self.start += n;
        self.offset += n as u64;
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<()> {
        if self.start > 0 && self.start * 2 >= self.buf.len() {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        self.buf.extend_from_slice(data);
        self.process()
    }

    /// Parse an entry header at the start of `b`: (header len, kind, size).
    fn parse_entry_header(b: &[u8], entry_offset: u64) -> Result<Option<(usize, RawKind, usize)>> {
        let mut i = 0;
        let Some(&c) = b.first() else { return Ok(None) };
        let ty = (c >> 4) & 7;
        let mut size = (c & 0x0f) as usize;
        let mut shift = 4;
        let mut c = c;
        i += 1;
        while c & 0x80 != 0 {
            let Some(&n) = b.get(i) else { return Ok(None) };
            c = n;
            i += 1;
            if shift > 60 {
                bail!(Protocol, "pack object size overflow");
            }
            size |= ((c & 0x7f) as usize) << shift;
            shift += 7;
        }
        let kind = match ty {
            1..=4 => RawKind::Base(Kind::from_pack_type(ty).unwrap()),
            6 => {
                let Some(&n) = b.get(i) else { return Ok(None) };
                let mut c = n;
                i += 1;
                let mut off = (c & 0x7f) as u64;
                while c & 0x80 != 0 {
                    let Some(&n) = b.get(i) else { return Ok(None) };
                    c = n;
                    i += 1;
                    off = ((off + 1) << 7) | (c & 0x7f) as u64;
                }
                if off == 0 || off > entry_offset {
                    bail!(Protocol, "invalid OFS_DELTA offset");
                }
                RawKind::Ofs(entry_offset - off)
            }
            7 => {
                if b.len() < i + 20 {
                    return Ok(None);
                }
                let oid = Oid::from_slice(&b[i..i + 20]).unwrap();
                i += 20;
                RawKind::Ref(oid)
            }
            _ => bail!(Protocol, "invalid pack object type {ty}"),
        };
        Ok(Some((i, kind, size)))
    }

    fn process(&mut self) -> Result<()> {
        loop {
            match std::mem::replace(&mut self.state, State::Done) {
                State::Header => {
                    if self.avail().len() < 12 {
                        self.state = State::Header;
                        return Ok(());
                    }
                    let h = &self.avail()[..12];
                    if &h[..4] != b"PACK" {
                        bail!(Protocol, "not a packfile");
                    }
                    let version = u32::from_be_bytes(h[4..8].try_into().unwrap());
                    if version != 2 && version != 3 {
                        bail!(Protocol, "unsupported pack version {version}");
                    }
                    self.total = u32::from_be_bytes(h[8..12].try_into().unwrap());
                    self.consume(12);
                    self.state = if self.total == 0 {
                        State::Trailer
                    } else {
                        State::Entry
                    };
                }
                State::Entry => {
                    let entry_offset = self.offset;
                    match Self::parse_entry_header(self.avail(), entry_offset)? {
                        None => {
                            self.state = State::Entry;
                            return Ok(());
                        }
                        Some((n, kind, size)) => {
                            self.inflated_bytes = self.inflated_bytes.saturating_add(size);
                            if self.inflated_bytes > self.max_bytes {
                                bail!(TooLarge, "fetched objects exceed the configured size limit");
                            }
                            self.consume(n);
                            self.state = State::Data(Box::new(Inflating {
                                d: Decompress::new(true),
                                out: Vec::with_capacity(size + 1),
                                size,
                                offset: entry_offset,
                                kind: Some(kind),
                            }));
                        }
                    }
                }
                State::Data(mut inf) => {
                    let input = &self.buf[self.start..];
                    if input.is_empty() {
                        self.state = State::Data(inf);
                        return Ok(());
                    }
                    let before = inf.d.total_in();
                    let status = inf
                        .d
                        .decompress_vec(input, &mut inf.out, FlushDecompress::None)
                        .map_err(|e| crate::err!(Protocol, "corrupt pack data: {e}"))?;
                    let used = (inf.d.total_in() - before) as usize;
                    self.consume(used);
                    if status == Status::StreamEnd {
                        if inf.out.len() != inf.size {
                            bail!(Protocol, "pack object size mismatch");
                        }
                        let idx = self.entries.len();
                        self.by_offset.insert(inf.offset, idx);
                        self.entries.push(RawEntry {
                            kind: inf.kind.take().unwrap(),
                            data: std::mem::take(&mut inf.out),
                        });
                        self.state = if self.entries.len() as u32 == self.total {
                            State::Trailer
                        } else {
                            State::Entry
                        };
                    } else {
                        if inf.out.len() > inf.size {
                            bail!(Protocol, "pack object larger than declared");
                        }
                        let stalled = used == 0;
                        self.state = State::Data(inf);
                        if stalled {
                            return Ok(());
                        }
                    }
                }
                State::Trailer => {
                    if self.avail().len() < 20 {
                        self.state = State::Trailer;
                        return Ok(());
                    }
                    if self.verify {
                        let digest = self.sha.clone().finalize();
                        if digest.as_slice() != &self.avail()[..20] {
                            bail!(Protocol, "pack checksum mismatch");
                        }
                    }
                    self.start += 20;
                    self.state = State::Done;
                }
                State::Done => {
                    self.state = State::Done;
                    return Ok(());
                }
            }
        }
    }

    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    /// Resolve deltas and return all objects keyed by id.
    pub fn finish(self) -> Result<ObjectStore> {
        if !self.is_done() {
            bail!(Protocol, "truncated packfile");
        }
        let n = self.entries.len();
        let mut kinds: Vec<Option<Kind>> = vec![None; n];
        let mut datas: Vec<Vec<u8>> = Vec::with_capacity(n);
        let mut deltas: Vec<Option<RawKind>> = Vec::with_capacity(n);
        let mut by_oid: HashMap<Oid, usize> = HashMap::new();
        let mut oids: Vec<Oid> = vec![Oid::ZERO; n];
        for (i, e) in self.entries.into_iter().enumerate() {
            match e.kind {
                RawKind::Base(k) => {
                    let oid = hash_object(k, &e.data);
                    kinds[i] = Some(k);
                    oids[i] = oid;
                    by_oid.insert(oid, i);
                    deltas.push(None);
                }
                other => deltas.push(Some(other)),
            }
            datas.push(e.data);
        }
        loop {
            let mut progress = false;
            let mut pending = false;
            for i in 0..n {
                if kinds[i].is_some() {
                    continue;
                }
                let base = match deltas[i].as_ref().unwrap() {
                    RawKind::Ofs(off) => Some(
                        *self
                            .by_offset
                            .get(off)
                            .ok_or_else(|| crate::err!(Protocol, "delta base not found"))?,
                    ),
                    RawKind::Ref(oid) => by_oid.get(oid).copied(),
                    RawKind::Base(_) => unreachable!(),
                };
                match base.and_then(|b| kinds[b].map(|k| (b, k))) {
                    Some((b, k)) => {
                        let out = apply_delta(&datas[b], &datas[i])?;
                        let oid = hash_object(k, &out);
                        datas[i] = out;
                        kinds[i] = Some(k);
                        oids[i] = oid;
                        by_oid.insert(oid, i);
                        progress = true;
                    }
                    None => pending = true,
                }
            }
            if !pending {
                break;
            }
            if !progress {
                bail!(Protocol, "pack contains deltas against missing objects");
            }
        }
        let mut store = ObjectStore::default();
        for ((data, kind), oid) in datas.into_iter().zip(kinds).zip(oids) {
            store.objects.insert(
                oid,
                Object {
                    kind: kind.unwrap(),
                    data,
                },
            );
        }
        Ok(store)
    }
}

fn read_varint(d: &[u8], pos: &mut usize) -> Result<usize> {
    let mut v = 0usize;
    let mut shift = 0;
    loop {
        let Some(&b) = d.get(*pos) else {
            bail!(Protocol, "truncated delta header")
        };
        *pos += 1;
        v |= ((b & 0x7f) as usize) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            return Ok(v);
        }
        if shift > 63 {
            bail!(Protocol, "delta size overflow");
        }
    }
}

pub fn apply_delta(base: &[u8], delta: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0;
    let src_size = read_varint(delta, &mut pos)?;
    let dst_size = read_varint(delta, &mut pos)?;
    if src_size != base.len() {
        bail!(Protocol, "delta base size mismatch");
    }
    let mut out = Vec::with_capacity(dst_size);
    while pos < delta.len() {
        let op = delta[pos];
        pos += 1;
        if op & 0x80 != 0 {
            let mut off = 0usize;
            let mut size = 0usize;
            for i in 0..4 {
                if op & (1 << i) != 0 {
                    off |= (*delta
                        .get(pos)
                        .ok_or_else(|| crate::err!(Protocol, "truncated delta"))?
                        as usize)
                        << (8 * i);
                    pos += 1;
                }
            }
            for i in 0..3 {
                if op & (0x10 << i) != 0 {
                    size |= (*delta
                        .get(pos)
                        .ok_or_else(|| crate::err!(Protocol, "truncated delta"))?
                        as usize)
                        << (8 * i);
                    pos += 1;
                }
            }
            if size == 0 {
                size = 0x10000;
            }
            let end = off
                .checked_add(size)
                .filter(|&e| e <= base.len())
                .ok_or_else(|| crate::err!(Protocol, "delta copy out of range"))?;
            out.extend_from_slice(&base[off..end]);
        } else if op != 0 {
            let n = op as usize;
            if pos + n > delta.len() {
                bail!(Protocol, "truncated delta insert");
            }
            out.extend_from_slice(&delta[pos..pos + n]);
            pos += n;
        } else {
            bail!(Protocol, "invalid delta opcode 0");
        }
    }
    if out.len() != dst_size {
        bail!(Protocol, "delta result size mismatch");
    }
    Ok(out)
}

/// Content of an object to be written into a pack.
pub enum PackData<'a> {
    Owned(Vec<u8>),
    Borrowed(&'a [u8]),
    /// Concatenation of several slices (used to assemble multipart uploads).
    Chunks(Vec<&'a [u8]>),
}

impl PackData<'_> {
    pub fn len(&self) -> usize {
        match self {
            PackData::Owned(v) => v.len(),
            PackData::Borrowed(b) => b.len(),
            PackData::Chunks(c) => c.iter().map(|c| c.len()).sum(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn slices(&self) -> Vec<&[u8]> {
        match self {
            PackData::Owned(v) => vec![&v[..]],
            PackData::Borrowed(b) => vec![b],
            PackData::Chunks(c) => c.clone(),
        }
    }
    pub fn oid(&self, kind: Kind) -> Oid {
        super::object::hash_chunks(kind, &self.slices())
    }
}

/// Trees and commits are small and always deflated. Blobs are stored
/// without deflate (zlib "stored" blocks: a copy plus a checksum) unless
/// `compress_blobs` is set; deflate is by far the most expensive step of a
/// write in wasm, and GitHub repacks the repository on its side anyway.
/// When compressing, already-compressed content (images, archives, video,
/// ...) is still stored as-is: it would not shrink.
fn compression_for(kind: Kind, data: &PackData<'_>, compress_blobs: bool) -> Compression {
    if kind != Kind::Blob {
        return Compression::default();
    }
    if !compress_blobs {
        return Compression::none();
    }
    let slices = data.slices();
    let first: &[u8] = slices
        .iter()
        .find(|s| !s.is_empty())
        .copied()
        .unwrap_or(&[]);
    let sample = &first[..first.len().min(64 * 1024)];
    if is_precompressed(first) || (data.len() > 64 * 1024 && high_entropy(sample)) {
        Compression::none()
    } else if data.len() > 1024 * 1024 {
        Compression::fast()
    } else {
        Compression::default()
    }
}

fn is_precompressed(b: &[u8]) -> bool {
    const MAGIC: &[&[u8]] = &[
        b"\xff\xd8\xff",
        b"\x89PNG",
        b"GIF8",
        b"PK\x03\x04",
        b"\x1f\x8b",
        b"\x28\xb5\x2f\xfd",
        b"\xfd7zXZ",
        b"BZh",
        b"7z\xbc\xaf",
        b"Rar!",
        b"OggS",
        b"\x1a\x45\xdf\xa3",
        b"ID3",
        b"fLaC",
        b"wOFF",
        b"wOF2",
    ];
    MAGIC.iter().any(|m| b.starts_with(m))
        || (b.len() >= 12 && &b[4..8] == b"ftyp")
        || (b.len() >= 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP")
}

/// Shannon entropy above 7.5 bits/byte means deflate cannot help.
fn high_entropy(b: &[u8]) -> bool {
    if b.len() < 4096 {
        return false;
    }
    let mut hist = [0u32; 256];
    for &x in b {
        hist[x as usize] += 1;
    }
    let n = b.len() as f64;
    let h: f64 = hist
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum();
    h > 7.5
}

pub struct PackObject<'a> {
    pub kind: Kind,
    pub data: PackData<'a>,
}

struct PackWriter<'w, I> {
    io: &'w mut I,
    sha: Sha1,
    buf: Vec<u8>,
}

impl<I: GitIo> PackWriter<'_, I> {
    async fn put(&mut self, d: &[u8]) -> Result<()> {
        self.sha.update(d);
        self.buf.extend_from_slice(d);
        if self.buf.len() >= 64 * 1024 {
            self.io.write_all(&self.buf).await?;
            self.buf.clear();
        }
        Ok(())
    }
}

/// Stream a packfile (non-delta objects in zlib format) to `io`.
pub async fn write_pack<I: GitIo>(
    io: &mut I,
    objects: &[PackObject<'_>],
    compress_blobs: bool,
) -> Result<()> {
    let mut w = PackWriter {
        io,
        sha: Sha1::new(),
        buf: Vec::with_capacity(96 * 1024),
    };
    w.put(b"PACK").await?;
    w.put(&2u32.to_be_bytes()).await?;
    w.put(&(objects.len() as u32).to_be_bytes()).await?;
    let mut out = vec![0u8; 64 * 1024];
    for o in objects {
        let size = o.data.len();
        let mut hdr = Vec::with_capacity(10);
        let mut c = (o.kind.pack_type() << 4) | (size & 0x0f) as u8;
        let mut rest = size >> 4;
        while rest > 0 {
            hdr.push(c | 0x80);
            c = (rest & 0x7f) as u8;
            rest >>= 7;
        }
        hdr.push(c);
        w.put(&hdr).await?;

        let level = compression_for(o.kind, &o.data, compress_blobs);
        let mut z = Compress::new(level, true);
        for slice in o.data.slices() {
            let mut input = slice;
            while !input.is_empty() {
                let (bi, bo) = (z.total_in(), z.total_out());
                z.compress(input, &mut out, FlushCompress::None)
                    .map_err(|e| crate::err!(Internal, "deflate: {e}"))?;
                let used = (z.total_in() - bi) as usize;
                let produced = (z.total_out() - bo) as usize;
                w.put(&out[..produced]).await?;
                input = &input[used..];
            }
        }
        loop {
            let bo = z.total_out();
            let st = z
                .compress(&[], &mut out, FlushCompress::Finish)
                .map_err(|e| crate::err!(Internal, "deflate: {e}"))?;
            let produced = (z.total_out() - bo) as usize;
            w.put(&out[..produced]).await?;
            if st == Status::StreamEnd {
                break;
            }
        }
    }
    let digest = w.sha.clone().finalize();
    w.buf.extend_from_slice(&digest);
    let buf = std::mem::take(&mut w.buf);
    w.io.write_all(&buf).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct VecIo(Vec<u8>);
    impl GitIo for VecIo {
        async fn read_exact(&mut self, _out: &mut [u8]) -> Result<()> {
            unreachable!()
        }
        async fn write_all(&mut self, data: &[u8]) -> Result<()> {
            self.0.extend_from_slice(data);
            Ok(())
        }
    }

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn pack_roundtrip_incremental() {
        let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let objs = vec![
            PackObject {
                kind: Kind::Blob,
                data: PackData::Borrowed(b"hello\n"),
            },
            PackObject {
                kind: Kind::Blob,
                data: PackData::Chunks(vec![&big[..1000], &big[1000..]]),
            },
            PackObject {
                kind: Kind::Blob,
                data: PackData::Owned(vec![]),
            },
        ];
        for compress in [false, true] {
            let mut io = VecIo(Vec::new());
            block_on(write_pack(&mut io, &objs, compress)).unwrap();
            // Stored blobs are not smaller than their content.
            assert_eq!(io.0.len() > big.len(), !compress);
            // Feed in awkward chunk sizes to exercise the incremental parser.
            for verify in [true, false] {
                let mut p = PackParser::default();
                if !verify {
                    p = p.without_checksum();
                }
                for c in io.0.chunks(7) {
                    p.feed(c).unwrap();
                }
                let store = p.finish().unwrap();
                assert_eq!(store.objects.len(), 3);
                assert_eq!(store.get(&hash_object(Kind::Blob, &big)).unwrap().data, big);
                assert!(store
                    .get(&Oid::from_hex("ce013625030ba8dba906f756967f9e9ca394464a").unwrap())
                    .is_some());
                assert!(store.get(&hash_object(Kind::Blob, b"")).is_some());
            }
        }
    }

    #[test]
    fn checksum_verification() {
        let objs = vec![PackObject {
            kind: Kind::Blob,
            data: PackData::Borrowed(b"hello\n"),
        }];
        let mut io = VecIo(Vec::new());
        block_on(write_pack(&mut io, &objs, false)).unwrap();
        let n = io.0.len();
        io.0[n - 1] ^= 1;
        let mut p = PackParser::default();
        assert!(p.feed(&io.0).is_err());
        let mut p = PackParser::default().without_checksum();
        p.feed(&io.0).unwrap();
        assert_eq!(p.finish().unwrap().objects.len(), 1);
    }

    #[test]
    fn compression_choice() {
        let random: Vec<u8> = (0..100_000u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        let text = b"hello world ".repeat(10_000);
        let level = |k, d: &[u8], c| compression_for(k, &PackData::Borrowed(d), c).level();
        assert_eq!(level(Kind::Blob, b"\xff\xd8\xff\xe0 jpeg", true), 0);
        assert_eq!(level(Kind::Blob, &random, true), 0);
        assert!(level(Kind::Blob, &text, true) > 0);
        assert_eq!(level(Kind::Blob, &text, false), 0);
        assert!(level(Kind::Tree, &random, false) > 0);
    }

    #[test]
    fn delta_apply() {
        let base = b"0123456789abcdef";
        // src=16, dst=10: copy off=2 len=4, insert "XY", copy off=10 len=4
        let delta = [16u8, 10, 0x91, 2, 4, 2, b'X', b'Y', 0x91, 10, 4];
        assert_eq!(apply_delta(base, &delta).unwrap(), b"2345XYabcd");
    }
}
