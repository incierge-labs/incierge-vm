// SPDX-License-Identifier: Apache-2.0
//! A delta is a big-endian count, that many (tag, relative path, payload)
//! records, then a SHA-256 trailer. Tag 0 deletes the named subtree. Other
//! tags carry the exact full-tree entry payload, excluding child entries.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use ivm_proto::Sha256Digest;

use super::{
    DIRECTORY, END, FILE, LINK, MAX_DEPTH, MAX_ENTRIES, MAX_TREE, check, field, invalid, pack,
    put_bytes, unpack, word,
};

const MAX_DELTA: usize = MAX_TREE - 64; // two more digests in the enclosing frame
const DELETE: u8 = 0;

// Borrow names and payloads from the verified pack and the delta. Only
// directories have children. Validate the entire edit sequence before any filesystem mutation.
type Tree<'a> = BTreeMap<&'a [u8], Node<'a>>;

struct Node<'a> {
    tag: u8,
    payload: &'a [u8],
    children: Tree<'a>,
}

fn byte(input: &mut &[u8]) -> io::Result<u8> {
    let (&tag, rest) = input.split_first().ok_or_else(|| invalid("missing tag"))?;
    *input = rest;
    Ok(tag)
}

fn node<'a>(tag: u8, input: &mut &'a [u8]) -> io::Result<Node<'a>> {
    let start = *input;
    match tag {
        DIRECTORY => {
            if word(input)? > 0o1777 {
                return Err(invalid("invalid directory mode"));
            }
        }
        FILE => {
            if word(input)? > 0o777 {
                return Err(invalid("invalid file mode"));
            }
            field(input)?;
        }
        LINK => {
            field(input)?;
        }
        _ => return Err(invalid("unknown delta operation")),
    }
    Ok(Node {
        tag,
        payload: &start[..start.len() - input.len()],
        children: Tree::new(),
    })
}

// Only called on the bounded output of pack().
fn index<'a>(input: &mut &'a [u8]) -> io::Result<Tree<'a>> {
    let mut tree = Tree::new();
    loop {
        let tag = byte(input)?;
        if tag == END {
            return Ok(tree);
        }
        let name = field(input)?;
        let mut entry = node(tag, input)?;
        if tag == DIRECTORY {
            entry.children = index(input)?;
        }
        tree.insert(name, entry);
    }
}

// Both inputs have already been packed and indexed. None means only that
// the next edit would not fit, even if the enclosing tree does.
fn changes(
    old: &Tree<'_>,
    new: &Tree<'_>,
    path: &mut Vec<u8>,
    count: &mut u32,
    out: &mut Vec<u8>,
) -> Option<()> {
    let prefix = path.len();
    for &name in old
        .keys()
        .filter(|name| !new.contains_key(**name))
        .chain(new.keys())
    {
        path.truncate(prefix);
        if prefix != 0 {
            path.push(b'/');
        }
        path.extend(name);
        let before = old.get(name);
        let after = new.get(name);
        if !matches!((before, after), (Some(a), Some(b)) if a.tag == b.tag && a.payload == b.payload)
        {
            let (tag, payload) = after.map_or((DELETE, &[][..]), |n| (n.tag, n.payload));
            if out.len() + 5 + path.len() + payload.len() + 32 > MAX_DELTA {
                return None;
            }
            *count += 1;
            out.push(tag);
            put_bytes(out, path);
            out.extend(payload);
        }
        if let Some(entry) = after.filter(|n| n.tag == DIRECTORY) {
            let empty = Tree::new();
            let previous = before.map_or(&empty, |n| &n.children);
            changes(previous, &entry.children, path, count, out)?;
        }
    }
    path.truncate(prefix);
    Some(())
}

/// Return both full-tree digests and the edits needed to turn base into target.
/// Callers that can exchange either representation should use [pack_update].
pub fn pack_delta(base: &Path, target: &Path) -> io::Result<(Sha256Digest, Sha256Digest, Vec<u8>)> {
    let (before, after, update) = pack_update(base, target)?;
    match update {
        Update::Delta(delta) => Ok((before, after, delta)),
        Update::Tree(_) => Err(invalid("delta exceeds transfer limit")),
    }
}

pub enum Update {
    Delta(Vec<u8>),
    Tree(Vec<u8>),
}

/// Preserve the baseline digest on fallback. Send the already verified
/// target from the same scan so an oversized edit never requires a rescan.
pub fn pack_update(base: &Path, target: &Path) -> io::Result<(Sha256Digest, Sha256Digest, Update)> {
    // On APFS the two independent scans can overlap. PID 1 stays single
    // threaded on its single guest CPU.
    #[cfg(target_os = "macos")]
    let (base, target) = std::thread::scope(|scope| -> io::Result<_> {
        let before = std::thread::Builder::new().spawn_scoped(scope, || pack(base))?;
        let after = pack(target);
        let before = before
            .join()
            .map_err(|_| invalid("workspace scan interrupted"))??;
        Ok((before, after?))
    })?;
    #[cfg(not(target_os = "macos"))]
    let (base, target) = (pack(base)?, pack(target)?);
    let before = Sha256Digest::of(&base);
    let after = Sha256Digest::of(&target);
    let mut out = vec![0; 4];
    if base != target {
        let mut count = 0u32;
        let fits = changes(
            &index(&mut base.as_slice())?,
            &index(&mut target.as_slice())?,
            &mut Vec::new(),
            &mut count,
            &mut out,
        );
        if fits.is_none() {
            return Ok((before, after, Update::Tree(target)));
        }
        out[..4].copy_from_slice(&count.to_be_bytes());
    }
    out.extend(Sha256Digest::of(&out).0);
    Ok((before, after, Update::Delta(out)))
}

fn edit<'a>(mut tree: &mut Tree<'a>, input: &mut &'a [u8]) -> io::Result<()> {
    let tag = byte(input)?;
    let mut components = field(input)?.split(|&b| b == b'/').peekable();
    let mut depth = 0;
    loop {
        let name = components.next().ok_or_else(|| invalid("missing path"))?;
        if matches!(name, b"" | b"." | b"..") || name.contains(&0) || depth > MAX_DEPTH {
            return Err(invalid("invalid delta path"));
        }
        if components.peek().is_none() {
            let old = tree.remove(name);
            if tag == DELETE {
                old.ok_or_else(|| invalid("missing delta deletion"))?;
            } else {
                let mut updated = node(tag, input)?;
                if tag == DIRECTORY {
                    if depth == MAX_DEPTH {
                        return Err(invalid("delta directory too deep"));
                    }
                    if let Some(old) = old {
                        updated.children = old.children;
                    }
                }
                tree.insert(name, updated);
            }
            return Ok(());
        }
        tree = &mut tree
            .get_mut(name)
            .filter(|n| n.tag == DIRECTORY)
            .ok_or_else(|| invalid("delta parent is not a directory"))?
            .children;
        depth += 1;
    }
}

fn emit(tree: &Tree<'_>, out: &mut Vec<u8>) -> io::Result<()> {
    for (name, entry) in tree {
        check(0, out.len() + 5 + name.len() + entry.payload.len())?;
        out.push(entry.tag);
        put_bytes(out, name);
        out.extend(entry.payload);
        if entry.tag == DIRECTORY {
            emit(&entry.children, out)?;
        }
    }
    out.push(END);
    Ok(())
}

/// Apply edits to a private copy of the verified root. Reuse full import's
/// single 0700 sibling stage, byte-for-byte readback and atomic EXCHANGE.
/// A deletion or type change operates only on the index, never through a
/// filesystem path that a previous operation might have made into a link.
pub fn apply_delta(
    root: &Path,
    base_sha256: Sha256Digest,
    target_sha256: Sha256Digest,
    delta: &[u8],
) -> io::Result<()> {
    if let Some(target) = delta_target(root, base_sha256, target_sha256, delta)? {
        unpack(root, &target)?;
    }
    Ok(())
}

/// Reconstruct once for both destinations. None is a verified empty update.
pub(crate) fn delta_target(
    root: &Path,
    base_sha256: Sha256Digest,
    target_sha256: Sha256Digest,
    delta: &[u8],
) -> io::Result<Option<Vec<u8>>> {
    if delta.len() > MAX_DELTA {
        return Err(invalid("delta exceeds transfer limit"));
    }
    let (mut input, digest) = delta
        .split_last_chunk::<32>()
        .ok_or_else(|| invalid("missing delta digest"))?;
    if Sha256Digest::of(input).0 != *digest {
        return Err(invalid("delta digest mismatch"));
    }
    let count = word(&mut input)? as usize;
    if count > 2 * MAX_ENTRIES {
        return Err(invalid("too many delta operations"));
    }
    let base = pack(root)?;
    if Sha256Digest::of(&base) != base_sha256 {
        return Err(invalid("delta base mismatch"));
    }
    if count == 0 && input.is_empty() && base_sha256 == target_sha256 {
        return Ok(None);
    }
    let mut tree = index(&mut base.as_slice())?;
    for _ in 0..count {
        edit(&mut tree, &mut input)?;
    }
    if !input.is_empty() {
        return Err(invalid("trailing delta data"));
    }
    let mut target = Vec::new();
    emit(&tree, &mut target)?;
    target.extend(Sha256Digest::of(&target).0);
    if Sha256Digest::of(&target) != target_sha256 {
        return Err(invalid("delta target mismatch"));
    }
    Ok(Some(target))
}

#[cfg(test)]
mod tests {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    fn verify(base: &Path, target: &Path) -> Vec<u8> {
        let before = pack(base).unwrap();
        let expected = pack(target).unwrap();
        let (a, b, delta) = pack_delta(base, target).unwrap();
        assert_eq!(a, Sha256Digest::of(&before));
        assert_eq!(b, Sha256Digest::of(&expected));
        let (again_a, again_b, again) = pack_delta(base, target).unwrap();
        assert_eq!((a, b, &delta), (again_a, again_b, &again));
        apply_delta(base, a, b, &delta).unwrap();
        assert_eq!(pack(base).unwrap(), expected);
        if a != b {
            assert!(apply_delta(base, a, b, &delta).is_err());
            assert_eq!(pack(base).unwrap(), expected);
        }
        delta
    }

    #[test]
    fn edits_preserve_unchanged_children_and_never_traverse_replaced_links() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("base");
        let target = temp.path().join("target");
        let outside = temp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("keep"), "outside").unwrap();
        for dir in [&base, &target] {
            fs::create_dir_all(dir.join("bin")).unwrap();
            fs::write(dir.join("bin/unchanged"), vec![23; 16_384]).unwrap();
            fs::write(dir.join("bin/run"), "same").unwrap();
        }
        symlink(&outside, base.join("d")).unwrap();
        fs::create_dir(target.join("d")).unwrap();
        fs::write(target.join("d/keep"), "inside").unwrap();
        fs::create_dir_all(base.join("deleted/sub")).unwrap();
        fs::write(base.join("deleted/sub/file"), "gone").unwrap();
        fs::write(base.join("edit"), "old").unwrap();
        fs::write(target.join("edit"), "new").unwrap();
        symlink("edit", base.join("link")).unwrap();
        symlink("bin/run", target.join("link")).unwrap();
        fs::set_permissions(target.join("bin/run"), Permissions::from_mode(0o751)).unwrap();
        fs::set_permissions(target.join("bin"), Permissions::from_mode(0o555)).unwrap();

        let before = pack(&base).unwrap();
        let (b, a, reverse) = pack_delta(&target, &base).unwrap();
        let delta = verify(&base, &target);
        assert!(delta.len() < 512);
        assert!(!delta.windows(9).any(|w| w == b"unchanged"));
        assert_eq!(fs::read(base.join("d/keep")).unwrap(), b"inside");
        let empty = verify(&base, &target);
        assert_eq!(empty.len(), 36);
        assert_eq!(empty[..4], [0; 4]);
        assert_eq!(empty[4..], Sha256Digest::of(&[0; 4]).0);

        apply_delta(&base, b, a, &reverse).unwrap();
        assert_eq!(pack(&base).unwrap(), before);
        assert_eq!(fs::read_link(base.join("d")).unwrap(), outside);
        assert_eq!(fs::read(outside.join("keep")).unwrap(), b"outside");
        fs::set_permissions(target.join("bin"), Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn malformed_or_stale_delta_cannot_change_the_root_or_link_target() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("base");
        let target = temp.path().join("target");
        let outside = temp.path().join("outside");
        fs::create_dir_all(outside.join("child")).unwrap();
        fs::write(outside.join("child/kept"), "outside").unwrap();
        fs::create_dir(&base).unwrap();
        fs::create_dir(base.join("sub")).unwrap();
        fs::create_dir(&target).unwrap();
        symlink(&outside, base.join("link")).unwrap();
        fs::write(base.join("file"), "before").unwrap();
        fs::write(target.join("file"), "after").unwrap();
        let before = pack(&base).unwrap();
        let protected = pack(&outside).unwrap();
        let (a, b, delta) = pack_delta(&base, &target).unwrap();
        let reject = |from, to, delta: &[u8]| {
            assert!(apply_delta(&base, from, to, delta).is_err());
            assert_eq!(pack(&base).unwrap(), before);
            assert_eq!(pack(&outside).unwrap(), protected);
            assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 3);
        };
        reject(b, b, &delta);
        reject(a, a, &delta);
        for i in 0..delta.len() {
            let mut corrupt = delta.clone();
            corrupt[i] ^= 1;
            reject(a, b, &corrupt);
            reject(a, b, &delta[..i]);
        }
        for path in [
            b"".as_slice(),
            b".",
            b"..",
            b"../child",
            b"/root",
            b"a//b",
            b"file/",
            b"sub/",
            b"sub//child",
            b"link/child/kept",
            b"file/child",
            b"a\0b",
            b"sub/./file",
            b"sub/../file",
        ] {
            let mut bytes = 1u32.to_be_bytes().to_vec();
            bytes.push(FILE);
            put_bytes(&mut bytes, path);
            bytes.extend(0o644u32.to_be_bytes());
            put_bytes(&mut bytes, b"bad");
            // Ensure the parser itself detects the bad path, independent
            // of the final target-digest check.
            let mut tree = index(&mut before.as_slice()).unwrap();
            assert!(edit(&mut tree, &mut &bytes[4..]).is_err());
            bytes.extend(Sha256Digest::of(&bytes).0);
            reject(a, a, &bytes);
        }
        let alias = base.join("link/child");
        assert!(pack(&alias).is_err());
        assert!(unpack(&alias, &before).is_err());
        assert!(pack_delta(&alias, &base).is_err());
        assert!(apply_delta(&alias, a, b, &delta).is_err());
        assert_eq!(pack(&outside).unwrap(), protected);
    }

    #[test]
    fn generated_type_and_mode_transitions_match_full_import() {
        // Every pair of absent / regular / directory / symlink, with a
        // deterministic variety of siblings, binary payloads and modes.
        let temp = tempfile::tempdir().unwrap();
        for seed in 0u8..64 {
            let root = temp.path().join(format!("case-{seed}"));
            let base = root.join("base");
            let target = root.join("target");
            for (dir, state) in [(&base, seed), (&target, seed / 4)] {
                fs::create_dir_all(dir).unwrap();
                for i in 0u8..8 {
                    let name = dir.join(format!("node-{i}"));
                    match (state + i) % 4 {
                        0 => (),
                        1 => {
                            fs::write(&name, [state, i, 0, 255]).unwrap();
                            let mode = 0o600 | u32::from(state);
                            fs::set_permissions(&name, Permissions::from_mode(mode)).unwrap();
                        }
                        2 => {
                            fs::create_dir_all(name.join("sub")).unwrap();
                            fs::write(name.join("sub/child"), [i, state]).unwrap();
                        }
                        _ => symlink(format!("../{state}"), &name).unwrap(),
                    }
                }
            }
            verify(&base, &target);
        }
    }
}
