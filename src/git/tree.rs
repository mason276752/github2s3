//! Tree editing (applying S3 writes) and S3-style listing over git trees.

use super::object::{
    encode_tree, hash_object, sort_entries, Kind, ObjectStore, Oid, TreeEntry, MODE_EXEC,
    MODE_FILE, MODE_TREE,
};
use crate::bail;
use crate::error::Result;
use std::collections::BTreeMap;

/// Remaining path components and the blob to write (`None` = delete).
type PathEdit<'a> = (&'a [Vec<u8>], Option<Oid>);

/// One change to apply: `Some(blob)` writes a file, `None` deletes it.
pub struct Edit {
    pub path: Vec<Vec<u8>>,
    pub blob: Option<Oid>,
}

/// Apply edits on top of `root`, appending newly created tree objects to
/// `out`. Returns the new root tree, or `None` if it became empty.
pub fn apply_edits(
    store: &ObjectStore,
    root: Option<Oid>,
    edits: &[Edit],
    out: &mut Vec<(Oid, Vec<u8>)>,
) -> Result<Option<Oid>> {
    let refs: Vec<PathEdit> = edits.iter().map(|e| (&e.path[..], e.blob)).collect();
    edit_tree(store, root, &refs, "", out)
}

fn edit_tree(
    store: &ObjectStore,
    tree: Option<Oid>,
    edits: &[PathEdit],
    dir: &str,
    out: &mut Vec<(Oid, Vec<u8>)>,
) -> Result<Option<Oid>> {
    let mut entries: BTreeMap<Vec<u8>, TreeEntry> = match tree {
        Some(t) => store
            .tree(&t)?
            .into_iter()
            .map(|e| (e.name.clone(), e))
            .collect(),
        None => BTreeMap::new(),
    };
    let mut groups: BTreeMap<&[u8], Vec<PathEdit>> = BTreeMap::new();
    for (path, blob) in edits {
        if let Some((first, rest)) = path.split_first() {
            groups.entry(&first[..]).or_default().push((rest, *blob));
        }
    }
    for (name, group) in groups {
        let display = format!("{dir}{}", String::from_utf8_lossy(name));
        let leaf = group
            .iter()
            .rev()
            .find(|(rest, _)| rest.is_empty())
            .map(|(_, b)| *b);
        let deeper: Vec<PathEdit> = group
            .iter()
            .filter(|(rest, _)| !rest.is_empty())
            .cloned()
            .collect();
        let deeper_puts = deeper.iter().any(|(_, b)| b.is_some());

        match leaf {
            Some(Some(blob)) => {
                if deeper_puts {
                    bail!(
                        Invalid,
                        "cannot write both '{display}' and '{display}/...' in one request"
                    );
                }
                let existing = entries.get(name);
                if existing.is_some_and(|e| e.is_tree()) {
                    bail!(Invalid, "key '{display}' conflicts with existing keys under '{display}/'; git cannot store both");
                }
                let mode = if existing.is_some_and(|e| e.mode == MODE_EXEC) {
                    MODE_EXEC
                } else {
                    MODE_FILE
                };
                entries.insert(
                    name.to_vec(),
                    TreeEntry {
                        mode,
                        name: name.to_vec(),
                        oid: blob,
                    },
                );
                continue;
            }
            Some(None) if entries.get(name).is_some_and(|e| !e.is_tree()) => {
                entries.remove(name);
            }
            _ => {}
        }
        if deeper.is_empty() {
            continue;
        }
        let sub_dir = format!("{display}/");
        match entries.get(name).cloned() {
            Some(e) if e.is_tree() => {
                match edit_tree(store, Some(e.oid), &deeper, &sub_dir, out)? {
                    Some(oid) => {
                        entries.insert(
                            name.to_vec(),
                            TreeEntry {
                                mode: MODE_TREE,
                                name: name.to_vec(),
                                oid,
                            },
                        );
                    }
                    None => {
                        entries.remove(name);
                    }
                }
            }
            Some(_) => {
                if deeper_puts {
                    bail!(Invalid, "key '{display}' already exists as an object; git cannot also store keys under '{display}/'");
                }
            }
            None => {
                if deeper_puts {
                    if let Some(oid) = edit_tree(store, None, &deeper, &sub_dir, out)? {
                        entries.insert(
                            name.to_vec(),
                            TreeEntry {
                                mode: MODE_TREE,
                                name: name.to_vec(),
                                oid,
                            },
                        );
                    }
                }
            }
        }
    }
    if entries.is_empty() {
        return Ok(None);
    }
    let mut list: Vec<TreeEntry> = entries.into_values().collect();
    let data = encode_tree(&mut list);
    let oid = hash_object(Kind::Tree, &data);
    if Some(oid) != tree {
        out.push((oid, data));
    }
    Ok(Some(oid))
}

#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    Object { key: String, oid: Oid, mode: u32 },
    Prefix(String),
}

pub struct ListParams<'a> {
    pub prefix: &'a str,
    pub delimiter: Option<&'a str>,
    /// Exclusive lower bound (marker / start-after / continuation token).
    pub after: &'a str,
    pub max: usize,
}

pub struct Listing {
    pub items: Vec<Item>,
    pub truncated: bool,
}

/// List keys in S3 order (UTF-8 byte order). Git's tree order, where
/// directories sort as `name/`, yields exactly that order in a depth-first walk.
pub fn list(store: &ObjectStore, root: Option<Oid>, p: &ListParams) -> Result<Listing> {
    let mut items = Vec::new();
    if let Some(root) = root {
        if p.max > 0 {
            walk(store, &root, "", p, &mut items)?;
        }
    }
    let truncated = items.len() > p.max;
    items.truncate(p.max);
    Ok(Listing { items, truncated })
}

/// Returns true when enough items were collected.
fn walk(
    store: &ObjectStore,
    tree: &Oid,
    dir: &str,
    p: &ListParams,
    items: &mut Vec<Item>,
) -> Result<bool> {
    let mut entries = store.tree(tree)?;
    sort_entries(&mut entries);
    for e in entries {
        let Ok(name) = std::str::from_utf8(&e.name) else {
            continue;
        };
        if e.is_tree() {
            let sub = format!("{dir}{name}/");
            if !(sub.starts_with(p.prefix) || p.prefix.starts_with(&sub)) {
                continue;
            }
            // Everything under `sub` sorts before the marker.
            if sub.as_str() < p.after && !p.after.starts_with(&sub) {
                continue;
            }
            if p.delimiter == Some("/") && sub.len() > p.prefix.len() && sub.starts_with(p.prefix) {
                if sub.as_str() > p.after {
                    items.push(Item::Prefix(sub));
                    if items.len() > p.max {
                        return Ok(true);
                    }
                }
                continue;
            }
            if walk(store, &e.oid, &sub, p, items)? {
                return Ok(true);
            }
        } else if e.is_blob() {
            let key = format!("{dir}{name}");
            if !key.starts_with(p.prefix) || key.as_str() <= p.after {
                continue;
            }
            if let Some(d) = p.delimiter.filter(|d| !d.is_empty()) {
                if let Some(i) = key[p.prefix.len()..].find(d) {
                    let cp = key[..p.prefix.len() + i + d.len()].to_string();
                    if cp.as_str() <= p.after
                        || matches!(items.last(), Some(Item::Prefix(last)) if *last == cp)
                    {
                        continue;
                    }
                    items.push(Item::Prefix(cp));
                    if items.len() > p.max {
                        return Ok(true);
                    }
                    continue;
                }
            }
            items.push(Item::Object {
                key,
                oid: e.oid,
                mode: e.mode,
            });
            if items.len() > p.max {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::object::Object;

    fn build(keys: &[&str]) -> (ObjectStore, Option<Oid>) {
        let mut store = ObjectStore::default();
        let edits: Vec<Edit> = keys
            .iter()
            .map(|k| Edit {
                path: k.split('/').map(|c| c.as_bytes().to_vec()).collect(),
                blob: Some(hash_object(Kind::Blob, k.as_bytes())),
            })
            .collect();
        let mut out = Vec::new();
        let root = apply_edits(&store, None, &edits, &mut out).unwrap();
        for (oid, data) in out {
            store.objects.insert(
                oid,
                Object {
                    kind: Kind::Tree,
                    data,
                },
            );
        }
        (store, root)
    }

    fn keys(l: &Listing) -> Vec<String> {
        l.items
            .iter()
            .map(|i| match i {
                Item::Object { key, .. } => key.clone(),
                Item::Prefix(p) => format!("P:{p}"),
            })
            .collect()
    }

    const KEYS: &[&str] = &[
        "a-b",
        "a/x",
        "a/y/z",
        "a0",
        "b.txt",
        "photos/2024/a.jpg",
        "photos/2024/b.jpg",
        "photos/2025/c.jpg",
        "photos/x.jpg",
    ];

    #[test]
    fn lists_in_s3_order() {
        let (store, root) = build(KEYS);
        let all = list(
            &store,
            root,
            &ListParams {
                prefix: "",
                delimiter: None,
                after: "",
                max: 1000,
            },
        )
        .unwrap();
        let mut sorted: Vec<String> = KEYS.iter().map(|s| s.to_string()).collect();
        sorted.sort();
        assert_eq!(keys(&all), sorted);
    }

    #[test]
    fn delimiter_and_prefix() {
        let (store, root) = build(KEYS);
        let l = list(
            &store,
            root,
            &ListParams {
                prefix: "",
                delimiter: Some("/"),
                after: "",
                max: 1000,
            },
        )
        .unwrap();
        assert_eq!(keys(&l), vec!["a-b", "P:a/", "a0", "b.txt", "P:photos/"]);
        let l = list(
            &store,
            root,
            &ListParams {
                prefix: "photos/",
                delimiter: Some("/"),
                after: "",
                max: 1000,
            },
        )
        .unwrap();
        assert_eq!(
            keys(&l),
            vec!["P:photos/2024/", "P:photos/2025/", "photos/x.jpg"]
        );
        let l = list(
            &store,
            root,
            &ListParams {
                prefix: "photos/20",
                delimiter: Some("/"),
                after: "",
                max: 1000,
            },
        )
        .unwrap();
        assert_eq!(keys(&l), vec!["P:photos/2024/", "P:photos/2025/"]);
        let l = list(
            &store,
            root,
            &ListParams {
                prefix: "a",
                delimiter: Some("/"),
                after: "",
                max: 1000,
            },
        )
        .unwrap();
        assert_eq!(keys(&l), vec!["a-b", "P:a/", "a0"]);
        // Non-slash delimiter.
        let l = list(
            &store,
            root,
            &ListParams {
                prefix: "photos/",
                delimiter: Some("."),
                after: "",
                max: 1000,
            },
        )
        .unwrap();
        assert_eq!(
            keys(&l),
            vec![
                "P:photos/2024/a.",
                "P:photos/2024/b.",
                "P:photos/2025/c.",
                "P:photos/x."
            ]
        );
    }

    #[test]
    fn pagination() {
        let (store, root) = build(KEYS);
        let mut after = String::new();
        let mut seen = Vec::new();
        loop {
            let l = list(
                &store,
                root,
                &ListParams {
                    prefix: "",
                    delimiter: Some("/"),
                    after: &after,
                    max: 2,
                },
            )
            .unwrap();
            let ks = keys(&l);
            seen.extend(ks.clone());
            if !l.truncated {
                break;
            }
            after = match l.items.last().unwrap() {
                Item::Object { key, .. } => key.clone(),
                Item::Prefix(p) => p.clone(),
            };
        }
        assert_eq!(seen, vec!["a-b", "P:a/", "a0", "b.txt", "P:photos/"]);
        let mut after = String::new();
        let mut seen = Vec::new();
        loop {
            let l = list(
                &store,
                root,
                &ListParams {
                    prefix: "",
                    delimiter: None,
                    after: &after,
                    max: 3,
                },
            )
            .unwrap();
            seen.extend(keys(&l));
            if !l.truncated {
                break;
            }
            if let Item::Object { key, .. } = l.items.last().unwrap() {
                after = key.clone();
            }
        }
        assert_eq!(seen.len(), KEYS.len());
    }

    #[test]
    fn edits_and_conflicts() {
        let (mut store, root) = build(KEYS);
        let mut out = Vec::new();
        let del = |k: &str| Edit {
            path: k.split('/').map(|c| c.as_bytes().to_vec()).collect(),
            blob: None,
        };
        // Deleting everything under a/ removes the directory.
        let r2 = apply_edits(&store, root, &[del("a/x"), del("a/y/z")], &mut out).unwrap();
        for (oid, data) in out.drain(..) {
            store.objects.insert(
                oid,
                Object {
                    kind: Kind::Tree,
                    data,
                },
            );
        }
        let l = list(
            &store,
            r2,
            &ListParams {
                prefix: "a/",
                delimiter: None,
                after: "",
                max: 10,
            },
        )
        .unwrap();
        assert!(l.items.is_empty());
        // Deleting a missing key is a no-op.
        assert_eq!(
            apply_edits(&store, r2, &[del("nope/x")], &mut out).unwrap(),
            r2
        );
        // File vs directory conflicts are rejected.
        let put = |k: &str| Edit {
            path: k.split('/').map(|c| c.as_bytes().to_vec()).collect(),
            blob: Some(Oid::ZERO),
        };
        assert!(apply_edits(&store, root, &[put("photos")], &mut out).is_err());
        assert!(apply_edits(&store, root, &[put("b.txt/x")], &mut out).is_err());
        // Deleting everything yields an empty root.
        let all: Vec<Edit> = KEYS.iter().map(|k| del(k)).collect();
        assert_eq!(apply_edits(&store, root, &all, &mut out).unwrap(), None);
    }
}
