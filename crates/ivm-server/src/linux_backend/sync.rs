// SPDX-License-Identifier: Apache-2.0
//! The baseline belongs to the RAM generation, never to the checkout alone.
use super::{Request, Response, Result, Sha256Digest, Worker, clone_tree, fault, tree, workspace};
use std::fs;
use std::io;
use std::path::Path;

pub(super) struct Input {
    pub request: Request,
    pub expected: Sha256Digest,
    pub bytes: usize,
}

impl Worker {
    pub(super) fn prepare(&self) -> Result<Input> {
        let path = self.workspace();
        let (expected, tree) = if let Some(previous) = self.synced_workspace {
            let (base_sha256, target_sha256, update) =
                workspace::pack_update(&self.dir.join("synced_base"), &path)?;
            if base_sha256 != previous {
                return Err(fault("workspace baseline changed"));
            }
            match update {
                workspace::Update::Delta(delta) => {
                    return Ok(Input {
                        expected: target_sha256,
                        bytes: delta.len(),
                        request: Request::ImportDelta {
                            id: 2,
                            base_sha256,
                            target_sha256,
                            delta,
                        },
                    });
                }
                workspace::Update::Tree(tree) => (target_sha256, tree),
            }
        } else {
            let tree = workspace::pack(&path)?;
            (Sha256Digest::of(&tree), tree)
        };
        Ok(Input {
            expected,
            bytes: tree.len(),
            request: Request::Import { id: 2, tree },
        })
    }

    // A failed cache refresh must not rewind RAM after a successful workspace
    // exchange. Disable deltas until the next verified full round trip.
    pub(super) fn refresh(&mut self, digest: Sha256Digest) {
        if self.synced_workspace == Some(digest) {
            return;
        }
        self.synced_workspace = None;
        let base = self.dir.join("synced_base");
        match fs::symlink_metadata(&base) {
            Ok(meta) if meta.is_dir() => {
                if tree::remove(&base).is_err() {
                    return;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            _ => return,
        }
        if clone_tree(&self.workspace(), &base).is_ok() {
            self.synced_workspace = Some(digest);
        }
    }
}

pub(super) fn publish(
    path: &Path,
    expected: Sha256Digest,
    incremental: bool,
    reply: Response,
) -> Result<(Sha256Digest, usize)> {
    match reply {
        Response::Tree { id: 4, tree } => {
            // Full replies have no embedded base digest. Give them the same
            // stale-checkout protection as apply_delta before atomic exchange.
            if Sha256Digest::of(&workspace::pack(path)?) != expected {
                return Err(fault("workspace changed since import"));
            }
            workspace::unpack(path, &tree)?;
            Ok((Sha256Digest::of(&tree), tree.len()))
        }
        Response::Delta {
            id: 4,
            base_sha256,
            target_sha256,
            delta,
        } if incremental && base_sha256 == expected => {
            workspace::apply_delta(path, base_sha256, target_sha256, &delta)?;
            Ok((target_sha256, delta.len()))
        }
        _ => Err(fault("wrong workspace export or base digest")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ivm_guest_init::frame::{MAX_SERIAL_FRAME_LEN, write_serial_frame};
    use ivm_proto::{BranchIdentity, Epoch, VmId};

    #[test]
    fn oversized_edits_use_import_only_with_the_expected_baseline() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("synced_base");
        fs::create_dir(&base).unwrap();
        let worker = Worker {
            dependency_tree: None,
            vendor_seeded: false,
            synced_workspace: Some(Sha256Digest::of(&workspace::pack(&base).unwrap())),
            dir: temp.path().to_owned(),
            identity: BranchIdentity::root(VmId::mint()),
            epoch: Epoch::FIRST,
            machine: None,
            resumed: false,
            interrupted: false,
        };
        let path = worker.workspace();
        fs::create_dir(&path).unwrap();
        assert!(matches!(
            worker.prepare().unwrap().request,
            Request::ImportDelta { .. }
        ));
        fs::File::create(path.join("x"))
            .unwrap()
            .set_len((MAX_SERIAL_FRAME_LEN - 64) as u64)
            .unwrap();
        let input = worker.prepare().unwrap();
        let Request::Import { id: 2, ref tree } = input.request else {
            panic!("expected full import")
        };
        assert_eq!(input.bytes, tree.len());
        assert_eq!(input.expected, Sha256Digest::of(tree));
        write_serial_frame(&mut io::sink(), &input.request).unwrap();
        drop(input);
        fs::write(base.join("extra"), "changed").unwrap();
        assert!(worker.prepare().is_err());
    }

    #[test]
    fn full_reply_to_delta_export_checks_base_and_tree_before_exchange() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("workspace");
        let target = temp.path().join("target");
        fs::create_dir(&path).unwrap();
        fs::create_dir(&target).unwrap();
        fs::write(path.join("file"), b"old").unwrap();
        fs::write(target.join("file"), b"updated").unwrap();
        let before = workspace::pack(&path).unwrap();
        let expected = Sha256Digest::of(&before);
        let tree = workspace::pack(&target).unwrap();
        let mut corrupt = tree.clone();
        corrupt[0] ^= 1;
        for (digest, id, tree) in [
            (expected, 4, corrupt),
            (expected, 3, tree.clone()),
            (Sha256Digest::ZERO, 4, tree.clone()),
        ] {
            assert!(publish(&path, digest, true, Response::Tree { id, tree }).is_err());
            assert_eq!(workspace::pack(&path).unwrap(), before);
        }
        let reply = Response::Tree {
            id: 4,
            tree: tree.clone(),
        };
        assert_eq!(
            publish(&path, expected, true, reply).unwrap(),
            (Sha256Digest::of(&tree), tree.len())
        );
        assert_eq!(workspace::pack(&path).unwrap(), tree);
    }
}
