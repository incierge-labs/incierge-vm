// SPDX-License-Identifier: Apache-2.0
//! What is kept of machines, how long, and what remains when they are gone.
//!
//! | Tier | is                                     | holds                              |
//! |------|----------------------------------------|------------------------------------|
//! | Hot  | RAM, shared between processes          | branches that run                  |
//! | Warm | files, mapped when they are used       | setups, starts of failed attempts  |
//! | Cold | records in the log, without a machine  | everything else that was tried     |
//!
//! Warm images go when nobody has used them for a while, or when all of them together
//! take too much space, the least recently used ones first. Those that a job goes on
//! from are not part of that: they stay until it does.

use std::collections::BTreeSet;
use std::fs;
use std::io;

use ivm_driver::tree;

use crate::fleet::{Result, Shared};
use crate::model::{Event, State};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    /// How long something stays that nobody uses.
    pub warm_ms: u64,
    /// For all images together that only serve reuse.
    pub warm_bytes: u64,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            warm_ms: 7 * 24 * 3600 * 1000,
            warm_bytes: 8 << 30,
        }
    }
}

/// Decide what has to go.
pub fn expired(state: &State, retention: &Retention, now_unix_ms: u64) -> Vec<Event> {
    let mut events = Vec::new();
    let is_old = |used: u64| used.saturating_add(retention.warm_ms) <= now_unix_ms;
    for (key, memos) in &state.memos {
        if memos.iter().all(|m| is_old(m.used_unix_ms)) {
            events.push(Event::MemoDropped(*key));
        }
    }
    // Several nodes can have the same image, so this goes by image.
    let wanted = state.jobs.values().filter(|j| !j.phase.is_final());
    let wanted: BTreeSet<_> = wanted.filter_map(|j| j.spec.from.as_ref()).collect();
    let mut kept: Vec<(u64, &str, u64)> = Vec::new();
    for (name, image) in &state.images {
        let prefixes = state.prefixes.values().filter(|p| p.image == *name);
        let nodes = state
            .nodes
            .iter()
            .filter(|(_, n)| n.image.as_ref() == Some(name));
        let nodes: Vec<_> = nodes.collect();
        if nodes.iter().any(|(id, _)| wanted.contains(id)) {
            continue;
        }
        let used = prefixes.map(|p| p.used_unix_ms);
        let used = used.chain(nodes.iter().map(|(_, n)| n.at_unix_ms)).max();
        // Otherwise it belongs to a job.
        if let Some(used) = used {
            kept.push((used, name, image.bytes));
        }
    }
    kept.sort_unstable();
    // Wide enough for any number of images, whatever sizes the log has for them.
    let mut total: u128 = kept.iter().map(|(.., bytes)| u128::from(*bytes)).sum();
    for (used, name, bytes) in kept {
        if !is_old(used) && total <= u128::from(retention.warm_bytes) {
            break;
        }
        total -= u128::from(bytes);
        let prefixes = state.prefixes.iter().filter(|(_, p)| p.image == name);
        events.extend(prefixes.map(|(key, _)| Event::PrefixDropped(*key)));
        let nodes = state.nodes.iter();
        let nodes = nodes.filter(|(_, n)| n.image.as_deref() == Some(name));
        events.extend(nodes.map(|(id, _)| Event::NodeCooled(id.clone())));
    }
    events
}

impl Shared {
    /// First the log, then the files: what the log refers to is always there.
    pub(crate) fn collect_garbage(&self, now_unix_ms: u64) -> Result<u64> {
        let retention = self.config.retention;
        self.change(|state| Ok((expired(state, &retention, now_unix_ms), ())))?;
        self.sweep()
    }

    /// Remove all files that nobody needs. Others change the state meanwhile, and what
    /// they have decided may not be on the disk yet. A crash would undo that, so what
    /// was needed before is still needed until then.
    pub(crate) fn sweep(&self) -> Result<u64> {
        let mut removed = 0;
        for (dir, is_image) in [("images", true), ("work", false)] {
            for entry in fs::read_dir(self.dir(dir))? {
                let path = entry?.path();
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                let core = self.lock();
                core.check_measurable()?;
                let is_used = match is_image {
                    true => core.needs_image(&name),
                    false => core.workspaces.contains(&path),
                };
                drop(core);
                // Nobody can start to use it now, since names are not used again.
                if !is_used {
                    match tree::remove(&path) {
                        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                        _ => removed += 1,
                    }
                }
            }
        }
        // An artifact can be stored again any time, so nobody may do that meanwhile.
        let core = self.lock();
        core.check_measurable()?;
        let needed = core.needed_artifacts();
        removed += self.blobs.retain(|digest| needed.contains(digest))?;
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ivm_proto::Sha256Digest;

    use super::*;
    use crate::model::{Image, Prefix};
    use crate::reuse::Rerun;

    #[test]
    fn what_was_not_used_for_longest_goes_first_and_no_more_than_needed() {
        let mut state = State::new("h".into(), Sha256Digest::ZERO);
        for n in 1..=4u8 {
            let image = Image {
                ram: Sha256Digest::of(&[n]),
                tree: Sha256Digest::ZERO,
                heap_bytes: 0,
                bytes: 10,
                kernel: Sha256Digest::ZERO,
            };
            let prefix = Prefix {
                image: format!("i{n}"),
                steps: 1,
                rerun: Rerun::default(),
                used_unix_ms: u64::from(n) * 100,
                uses: 0,
            };
            let key = Sha256Digest::of(&[n]);
            let stored = Event::PrefixStored { key, prefix, image };
            state.apply(&stored).unwrap();
        }
        let dropped = |warm_ms, warm_bytes, now| {
            let retention = Retention {
                warm_ms,
                warm_bytes,
            };
            let mut state = state.clone();
            for event in expired(&state.clone(), &retention, now) {
                state.apply(&event).unwrap();
            }
            let left: BTreeMap<_, _> = state.images;
            left.into_keys().collect::<Vec<_>>()
        };
        assert_eq!(dropped(1000, 40, 500), ["i1", "i2", "i3", "i4"]);
        assert_eq!(dropped(1000, 25, 500), ["i3", "i4"]);
        assert_eq!(dropped(200, 40, 400), ["i3", "i4"]);
        assert!(dropped(1000, 0, 500).is_empty());
    }

    #[test]
    fn images_of_any_size_count_towards_the_limit() {
        let mut state = State::new("h".into(), Sha256Digest::ZERO);
        for (n, bytes) in [(1u8, u64::MAX), (2, 1)] {
            let image = Image {
                ram: Sha256Digest::of(&[n]),
                tree: Sha256Digest::ZERO,
                heap_bytes: 0,
                bytes,
                kernel: Sha256Digest::ZERO,
            };
            let prefix = Prefix {
                image: format!("i{n}"),
                steps: 1,
                rerun: Rerun::default(),
                used_unix_ms: u64::from(n) * 100,
                uses: 0,
            };
            let key = Sha256Digest::of(&[n]);
            let stored = Event::PrefixStored { key, prefix, image };
            state.apply(&stored).unwrap();
        }
        let dropped = |warm_bytes| {
            let retention = Retention {
                warm_ms: 1000,
                warm_bytes,
            };
            expired(&state, &retention, 500)
        };
        let first = Event::PrefixDropped(Sha256Digest::of(&[1]));
        let second = Event::PrefixDropped(Sha256Digest::of(&[2]));
        assert_eq!(dropped(0), [first.clone(), second]);
        // The one that is left fits exactly.
        assert_eq!(dropped(1), std::slice::from_ref(&first));
        assert_eq!(dropped(u64::MAX), [first]);
    }
}
