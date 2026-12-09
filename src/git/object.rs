//! Git object model: object ids, trees and commits.

use crate::bail;
use crate::error::Result;
use sha1::{Digest, Sha1};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Oid(pub [u8; 20]);

impl Oid {
    pub const ZERO: Oid = Oid([0; 20]);

    pub fn from_hex(s: &str) -> Option<Oid> {
        let mut out = [0u8; 20];
        hex::decode_to_slice(s.as_bytes(), &mut out).ok()?;
        Some(Oid(out))
    }
    pub fn from_slice(b: &[u8]) -> Option<Oid> {
        Some(Oid(b.try_into().ok()?))
    }
    pub fn hex(&self) -> String {
        hex::encode(self.0)
    }
    pub fn is_zero(&self) -> bool {
        self.0 == [0; 20]
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.hex())
    }
}
impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.hex())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Commit,
    Tree,
    Blob,
    Tag,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Commit => "commit",
            Kind::Tree => "tree",
            Kind::Blob => "blob",
            Kind::Tag => "tag",
        }
    }
    pub fn pack_type(self) -> u8 {
        match self {
            Kind::Commit => 1,
            Kind::Tree => 2,
            Kind::Blob => 3,
            Kind::Tag => 4,
        }
    }
    pub fn from_pack_type(t: u8) -> Option<Kind> {
        Some(match t {
            1 => Kind::Commit,
            2 => Kind::Tree,
            3 => Kind::Blob,
            4 => Kind::Tag,
            _ => return None,
        })
    }
}

pub fn object_header(kind: Kind, size: usize) -> Vec<u8> {
    format!("{} {}\0", kind.as_str(), size).into_bytes()
}

pub fn hash_object(kind: Kind, data: &[u8]) -> Oid {
    let mut h = Sha1::new();
    h.update(object_header(kind, data.len()));
    h.update(data);
    Oid(h.finalize().into())
}

pub fn hash_chunks(kind: Kind, chunks: &[&[u8]]) -> Oid {
    let size = chunks.iter().map(|c| c.len()).sum();
    let mut h = Sha1::new();
    h.update(object_header(kind, size));
    for c in chunks {
        h.update(c);
    }
    Oid(h.finalize().into())
}

/// The well-known id of the empty tree.
pub fn empty_tree() -> Oid {
    hash_object(Kind::Tree, b"")
}

pub const MODE_TREE: u32 = 0o040000;
pub const MODE_FILE: u32 = 0o100644;
pub const MODE_EXEC: u32 = 0o100755;
pub const MODE_LINK: u32 = 0o120000;
pub const MODE_GITLINK: u32 = 0o160000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeEntry {
    pub mode: u32,
    pub name: Vec<u8>,
    pub oid: Oid,
}

impl TreeEntry {
    pub fn is_tree(&self) -> bool {
        self.mode == MODE_TREE
    }
    /// Regular files, executables and symlinks are exposed as S3 objects.
    pub fn is_blob(&self) -> bool {
        matches!(self.mode, MODE_FILE | MODE_EXEC | MODE_LINK) || (self.mode & 0o170000) == 0o100000
    }
}

/// Git's tree ordering: names compare bytewise, with directories compared as
/// if they had a trailing '/'.
pub fn tree_order(a: &[u8], a_tree: bool, b: &[u8], b_tree: bool) -> Ordering {
    let n = a.len().min(b.len());
    match a[..n].cmp(&b[..n]) {
        Ordering::Equal => {}
        o => return o,
    }
    let ca = a.get(n).copied().unwrap_or(if a_tree { b'/' } else { 0 });
    let cb = b.get(n).copied().unwrap_or(if b_tree { b'/' } else { 0 });
    ca.cmp(&cb)
}

pub fn sort_entries(entries: &mut [TreeEntry]) {
    entries.sort_by(|a, b| tree_order(&a.name, a.is_tree(), &b.name, b.is_tree()));
}

pub fn parse_tree(data: &[u8]) -> Result<Vec<TreeEntry>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let sp = match data[i..].iter().position(|&b| b == b' ') {
            Some(p) => i + p,
            None => bail!(Protocol, "malformed tree entry"),
        };
        let mode = std::str::from_utf8(&data[i..sp])
            .ok()
            .and_then(|s| u32::from_str_radix(s, 8).ok())
            .ok_or_else(|| crate::err!(Protocol, "malformed tree mode"))?;
        let nul = match data[sp + 1..].iter().position(|&b| b == 0) {
            Some(p) => sp + 1 + p,
            None => bail!(Protocol, "malformed tree entry name"),
        };
        if nul + 21 > data.len() {
            bail!(Protocol, "truncated tree entry");
        }
        out.push(TreeEntry {
            mode,
            name: data[sp + 1..nul].to_vec(),
            oid: Oid::from_slice(&data[nul + 1..nul + 21]).unwrap(),
        });
        i = nul + 21;
    }
    Ok(out)
}

pub fn encode_tree(entries: &mut [TreeEntry]) -> Vec<u8> {
    sort_entries(entries);
    let mut out = Vec::new();
    for e in entries.iter() {
        out.extend_from_slice(format!("{:o} ", e.mode).as_bytes());
        out.extend_from_slice(&e.name);
        out.push(0);
        out.extend_from_slice(&e.oid.0);
    }
    out
}

#[derive(Debug, Clone)]
pub struct CommitInfo {
    pub tree: Oid,
    pub parents: Vec<Oid>,
    pub committer_time: i64,
    pub message: String,
}

pub fn parse_commit(data: &[u8]) -> Result<CommitInfo> {
    let text = String::from_utf8_lossy(data);
    let (headers, message) = text.split_once("\n\n").unwrap_or((&text, ""));
    let mut tree = None;
    let mut parents = Vec::new();
    let mut time = 0;
    for line in headers.lines() {
        if let Some(t) = line.strip_prefix("tree ") {
            tree = Oid::from_hex(t.trim());
        } else if let Some(p) = line.strip_prefix("parent ") {
            if let Some(o) = Oid::from_hex(p.trim()) {
                parents.push(o);
            }
        } else if let Some(c) = line.strip_prefix("committer ") {
            // "Name <email> 1700000000 +0000"
            if let Some(gt) = c.rfind('>') {
                let mut it = c[gt + 1..].split_whitespace();
                time = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            }
        }
    }
    Ok(CommitInfo {
        tree: tree.ok_or_else(|| crate::err!(Protocol, "commit without tree"))?,
        parents,
        committer_time: time,
        message: message.to_string(),
    })
}

pub struct Ident<'a> {
    pub name: &'a str,
    pub email: &'a str,
}

pub fn encode_commit(tree: Oid, parents: &[Oid], who: &Ident, time: i64, message: &str) -> Vec<u8> {
    let mut s = format!("tree {tree}\n");
    for p in parents {
        s.push_str(&format!("parent {p}\n"));
    }
    let ident = format!("{} <{}> {} +0000", who.name, who.email, time);
    s.push_str(&format!("author {ident}\ncommitter {ident}\n\n{message}"));
    if !s.ends_with('\n') {
        s.push('\n');
    }
    s.into_bytes()
}

pub struct Object {
    pub kind: Kind,
    pub data: Vec<u8>,
}

#[derive(Default)]
pub struct ObjectStore {
    pub objects: HashMap<Oid, Object>,
}

impl ObjectStore {
    pub fn get(&self, oid: &Oid) -> Option<&Object> {
        self.objects.get(oid)
    }
    pub fn tree(&self, oid: &Oid) -> Result<Vec<TreeEntry>> {
        if *oid == empty_tree() {
            return Ok(vec![]);
        }
        match self.objects.get(oid) {
            Some(o) if o.kind == Kind::Tree => parse_tree(&o.data),
            Some(_) => bail!(Protocol, "object {oid} is not a tree"),
            None => Err(crate::error::Error::new(
                crate::error::ErrorKind::MissingObject,
                oid.hex(),
            )),
        }
    }
    pub fn extend(&mut self, other: ObjectStore) {
        self.objects.extend(other.objects);
    }

    pub fn contains(&self, oid: &Oid) -> bool {
        self.objects.contains_key(oid) || *oid == empty_tree()
    }

    /// Total size of stored object data, for cache budgeting.
    pub fn bytes(&self) -> usize {
        self.objects.values().map(|o| o.data.len() + 64).sum()
    }

    /// Resolve a slash separated path to its tree entry.
    pub fn lookup(&self, root: &Oid, path: &str) -> Result<Option<TreeEntry>> {
        let mut cur = *root;
        let comps: Vec<&str> = path.split('/').collect();
        for (i, c) in comps.iter().enumerate() {
            let entries = self.tree(&cur)?;
            let Some(e) = entries.into_iter().find(|e| e.name == c.as_bytes()) else {
                return Ok(None);
            };
            if i + 1 == comps.len() {
                return Ok(Some(e));
            }
            if !e.is_tree() {
                return Ok(None);
            }
            cur = e.oid;
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_match_git() {
        assert_eq!(
            empty_tree().hex(),
            "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
        );
        assert_eq!(
            hash_object(Kind::Blob, b"hello\n").hex(),
            "ce013625030ba8dba906f756967f9e9ca394464a"
        );
        assert_eq!(
            hash_chunks(Kind::Blob, &[b"hel", b"lo\n"]).hex(),
            "ce013625030ba8dba906f756967f9e9ca394464a"
        );
    }

    #[test]
    fn tree_sorting() {
        let mk = |n: &str, mode| TreeEntry {
            mode,
            name: n.as_bytes().to_vec(),
            oid: Oid::ZERO,
        };
        let mut v = vec![
            mk("a", MODE_TREE),
            mk("a-b", MODE_FILE),
            mk("a.c", MODE_FILE),
            mk("a0", MODE_FILE),
        ];
        sort_entries(&mut v);
        let names: Vec<_> = v
            .iter()
            .map(|e| String::from_utf8(e.name.clone()).unwrap())
            .collect();
        // '-' (0x2d) < '.' (0x2e) < '/' (0x2f, dir "a") < '0' (0x30)
        assert_eq!(names, vec!["a-b", "a.c", "a", "a0"]);
        let enc = encode_tree(&mut v);
        assert_eq!(parse_tree(&enc).unwrap(), v);
    }
}
