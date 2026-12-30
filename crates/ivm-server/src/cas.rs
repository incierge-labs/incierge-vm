// SPDX-License-Identifier: Apache-2.0
//! Immutable bodies for the signed flight log. The Spine writer serializes
//! publication, pin resolution and collection, including across daemon restarts.
//! A crash before the log append can leave only unreachable, complete bodies.
use crate::engine::{
    Refusable,
    model::{Execution, ExecutionState, ExperienceRow, Submission, Task, VmRow, VmState, stream},
};
use crate::spine::{Tx, sync_dir};
use ivm_devices::Secret;
use ivm_proto::{
    ActionableRefusal, Epoch, ExecutionId, MediaType, RefusalCode, Sha256Digest, TaskId,
    TypedBlobRef, Verdict, VmId,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

mod index;
mod scrub;
pub use index::Pruning;
pub(crate) use index::{FlightIndex, Latest, OMISSIONS, RestoredOmissions};
pub const DEFAULT_FLIGHT_RETENTION_MS: u64 = 7 * 24 * 60 * 60 * 1000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DiffOmission {
    pub reason: String,
    pub before_tree: Option<Sha256Digest>,
    pub after_tree: Sha256Digest,
}

pub const DEFAULT_MAX_BYTES: u64 = 4 << 30;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Blob {
    #[serde(flatten)]
    pub body: TypedBlobRef,
    pub redacted: bool,
}

/// Both the read index and the flight view use this classification.
pub(crate) fn public_role(name: &str) -> bool {
    !matches!(name, "verifier" | "court" | "verdict")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FlightRecord {
    pub sequence: u64,
    pub at_unix_ms: u64,
    pub task: TaskId,
    pub epoch: Epoch,
    pub vm: Option<VmId>,
    pub execution: Option<ExecutionId>,
    pub parent: Option<ExecutionId>,
    pub event: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_omitted: Option<DiffOmission>,
    pub artifact: Option<Sha256Digest>,
    pub experience_id: Option<Sha256Digest>,
    pub verdict: Option<Verdict>,
    pub blobs: BTreeMap<String, Blob>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_lineage_refs: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct Status {
    pub cas_max_bytes: u64,
    pub flight_retention_ms: u64,
    pub foreign_entries: usize,
    pub pinned_bytes: u64,
    pub reclaimable_bytes: u64,
    pub used_bytes: u64,
    pub blobs: usize,
    pub pinned: usize,
    pub last_hot_rebuild_ms: Option<u64>,
    pub hot_rebuild_rows: usize,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct Collection {
    pub reclaimed_bytes: u64,
    pub removed: Vec<Sha256Digest>,
}

pub(crate) struct Cas {
    dir: PathBuf,
    pub max: u64,
    secrets: Vec<Secret>,
}

fn io_error(e: io::Error) -> ActionableRefusal {
    if e.kind() == io::ErrorKind::StorageFull || e.raw_os_error() == Some(libc::ENOSPC) {
        return exhausted();
    }
    ActionableRefusal::unmeasurable(format!("CAS I/O: {e}"))
}

pub(crate) fn exhausted() -> ActionableRefusal {
    ActionableRefusal::new(
        RefusalCode::ResourceExhausted,
        "CAS capacity exhausted. Reclaim scratch data or increase available storage.",
    )
}

type Inventory = BTreeMap<Sha256Digest, (u64, SystemTime)>;
pub(crate) type Staged = BTreeMap<Sha256Digest, tempfile::TempPath>;

#[derive(Default)]
pub(crate) struct Batch {
    pub refs: BTreeMap<String, Blob>,
    pub bodies: BTreeMap<Sha256Digest, Vec<u8>>,
}

impl Batch {
    pub fn remove(&mut self, role: &str) {
        if let Some(blob) = self.refs.remove(role)
            && !self
                .refs
                .values()
                .any(|b| b.body.sha256 == blob.body.sha256)
        {
            self.bodies.remove(&blob.body.sha256);
        }
    }

    pub fn add(
        &mut self,
        name: &str,
        bytes: Vec<u8>,
        media: MediaType,
        redacted: bool,
    ) -> Sha256Digest {
        let body = TypedBlobRef::of(&bytes, media);
        let id = body.sha256;
        self.bodies.entry(id).or_insert(bytes);
        self.refs
            .entry(name.into())
            .and_modify(|existing| existing.redacted |= redacted)
            .or_insert(Blob { body, redacted });
        id
    }
}

// These calculations run under the Spine writer. Account each distinct
// digest once and hold if the inventory cannot be represented.
fn account(entries: impl Iterator<Item = (u64, bool)>) -> Option<(u64, u64, u64)> {
    let (mut used, mut pinned) = (0u64, 0u64);
    for (size, is_pinned) in entries {
        used = used.checked_add(size)?;
        if is_pinned {
            pinned = pinned.checked_add(size)?;
        }
    }
    Some((used, pinned, used - pinned))
}

fn evictable(pinned: bool, publishing: bool) -> bool {
    !pinned && !publishing
}

fn bytes_to_reclaim(used: u64, quota: u64) -> u64 {
    used.saturating_sub(quota)
}

/// Cross-process readers do not hold the Spine writer. Keep a shared
/// directory lock from pin lookup through the final digest check. Neither
/// backups nor readers may re-enter the writer while holding this guard.
pub(crate) fn reader_guard(dir: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)?;
    file.lock_shared()?;
    Ok(file)
}

fn parent(path: &Path) -> Refusable<&Path> {
    path.parent()
        .ok_or_else(|| ActionableRefusal::unmeasurable("CAS path has no parent"))
}

impl Cas {
    pub fn open(root: PathBuf, max: u64, secrets: Vec<Secret>) -> Refusable<Self> {
        let dir = root.join("blobs");
        for path in [&root, &dir] {
            match fs::create_dir(path) {
                Ok(()) => sync_dir(parent(path)?).map_err(io_error)?,
                Err(e)
                    if e.kind() == io::ErrorKind::AlreadyExists
                        && fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) => {}
                Err(e) => return Err(io_error(e)),
            }
            for item in fs::read_dir(path).map_err(io_error)? {
                let item = item.map_err(io_error)?;
                let name = item.file_name();
                let name = name.to_string_lossy();
                if name.starts_with(".tmp") && item.file_type().map_err(io_error)?.is_file() {
                    if path == &root {
                        fs::remove_file(item.path()).map_err(io_error)?;
                    } else {
                        // Older versions staged .tmp files among blobs. Their
                        // provenance is ambiguous, so preserve the bytes.
                        let saved = tempfile::Builder::new()
                            .prefix("recovered-")
                            .tempdir_in(&root)
                            .map_err(io_error)?
                            .keep();
                        fs::rename(item.path(), saved.join(item.file_name())).map_err(io_error)?;
                        sync_dir(&saved).map_err(io_error)?;
                        sync_dir(&root).map_err(io_error)?;
                    }
                }
            }
            sync_dir(path).map_err(io_error)?;
        }
        Ok(Self { dir, max, secrets })
    }

    pub fn text(&self, raw: &str) -> String {
        String::from_utf8_lossy(&self.scrub(raw.as_bytes())).into_owned()
    }

    pub fn capture(&self, batch: &mut Batch, role: &str, raw: &[u8]) {
        let bytes = self.scrub(raw);
        let changed = bytes != raw;
        let media = if std::str::from_utf8(&bytes).is_ok() {
            MediaType::text()
        } else {
            MediaType::octets()
        };
        batch.add(role, bytes, media, changed);
    }

    fn open_body(dir: &Path, id: Sha256Digest) -> Refusable<File> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dir.join(id.to_string()))
            .map_err(io_error)?;
        if !file.metadata().map_err(io_error)?.is_file() {
            return Err(ActionableRefusal::unmeasurable("invalid CAS object"));
        }
        Ok(file)
    }

    pub fn get(&self, id: Sha256Digest) -> Refusable<Vec<u8>> {
        let _guard = reader_guard(&self.dir).map_err(io_error)?;
        Self::read_body(&self.dir, id)
    }

    pub(crate) fn read_body(dir: &Path, id: Sha256Digest) -> Refusable<Vec<u8>> {
        use std::io::Read;
        let mut file = Self::open_body(dir, id)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(io_error)?;
        if Sha256Digest::of(&bytes) != id {
            return Err(ActionableRefusal::unmeasurable(format!(
                "CAS digest mismatch for {id}"
            )));
        }
        Ok(bytes)
    }

    fn inventory(&self) -> Refusable<(Inventory, usize)> {
        let inventory = self.accounting()?;
        self.audit(&inventory.0)?;
        Ok(inventory)
    }

    fn audit(&self, inventory: &Inventory) -> Refusable<()> {
        for &id in inventory.keys() {
            use sha2::{Digest, Sha256};
            let mut hash = Sha256::new();
            io::copy(&mut Self::open_body(&self.dir, id)?, &mut hash).map_err(io_error)?;
            if Sha256Digest(hash.finalize().into()) != id {
                return Err(ActionableRefusal::unmeasurable(format!(
                    "CAS digest mismatch for {id}"
                )));
            }
        }
        Ok(())
    }

    // Ordinary publication checks only the bodies being reused. A full
    // inventory audit on every write would hash up to the whole disk quota.
    fn accounting(&self) -> Refusable<(Inventory, usize)> {
        let mut foreign = 0;
        let mut entries = Inventory::new();
        for item in fs::read_dir(&self.dir).map_err(io_error)? {
            let item = item.map_err(io_error)?;
            let name = item.file_name();
            let Some(id) = name.to_str().and_then(|s| s.parse::<Sha256Digest>().ok()) else {
                foreign += 1;
                continue;
            };
            let meta = item.metadata().map_err(io_error)?;
            if !meta.is_file() || name.to_string_lossy() != id.to_string() {
                return Err(ActionableRefusal::unmeasurable("invalid CAS entry"));
            }
            entries.insert(id, (meta.len(), meta.modified().map_err(io_error)?));
        }
        Ok((entries, foreign))
    }

    // A verified export can explicitly omit historical binary objects.
    // Neither those exemptions nor prior pruning discharge new pins.
    fn roots(tx: &Tx<'_>, inventory: &Inventory) -> Refusable<BTreeSet<Sha256Digest>> {
        let index = tx.flights()?;
        let mut pins: BTreeSet<_> = index
            .required()
            .filter(|id| inventory.contains_key(id) || index.omitted_size(id).is_none())
            .chain(tx.pending_pins())
            .collect();
        if !pins.iter().all(|id| inventory.contains_key(id)) {
            return Err(ActionableRefusal::unmeasurable("missing pinned CAS object"));
        }
        pins.extend(
            Self::sealed_refs(
                tx.list(stream::EXPERIENCE)?,
                tx.list(stream::RECEIPT)?,
                tx.list(stream::SUBMISSION)?,
            )
            .into_iter()
            .filter(|id| inventory.contains_key(id)),
        );
        Ok(pins)
    }

    fn expired(
        tx: &Tx<'_>,
        roots: &BTreeSet<Sha256Digest>,
        ttl: u64,
        now: u64,
    ) -> Refusable<BTreeSet<Sha256Digest>> {
        let index = tx.flights()?;
        let mut expired = roots.clone();
        let mut active = BTreeSet::new();
        for e in tx.list::<Execution>(stream::EXECUTION)? {
            if e.state != ExecutionState::Ended {
                active.insert(e.identity.task);
            }
        }
        // A canceled VM can still be waiting for its final capture.
        for vm in tx.list::<VmRow>(stream::VM)? {
            if vm.state != VmState::Gone {
                active.insert(vm.task);
            }
        }
        for (task, refs) in &index.references {
            let row = tx.get::<Task>(stream::TASK, task.as_str())?;
            // Legacy tasks only record whole seconds. Wait until the end
            // of that second so they cannot lose a fraction of their TTL.
            let finalized_ms = tx.get::<u64>(stream::FINALIZED_MS, task.as_str())?;
            let finalized = if active.contains(task) {
                None
            } else {
                match row {
                    Some(t) if t.state.is_final() => Some(finalized_ms.unwrap_or_else(|| {
                        t.updated_unix.saturating_mul(1000).saturating_add(999)
                    })),
                    Some(_) => None,
                    // Only an explicit finalization can expire a registration
                    // whose provisional VM never made it into service.
                    None => finalized_ms,
                }
            };
            for (id, r) in refs {
                if r.permanent
                    || finalized.is_none_or(|done| {
                        let at = r.at_ms.max(done);
                        now.checked_sub(at).is_none_or(|age| age < ttl)
                    })
                {
                    expired.remove(id);
                }
            }
        }
        for id in Self::sealed_refs(
            tx.list(stream::EXPERIENCE)?,
            tx.list(stream::RECEIPT)?,
            tx.list(stream::SUBMISSION)?,
        ) {
            expired.remove(&id);
        }
        Ok(expired)
    }

    // Sealed references can also identify bodies in the separate artifact
    // store. Retain every one that exists in CAS, including older history.
    pub(crate) fn sealed_refs(
        atoms: Vec<ExperienceRow>,
        receipts: Vec<ivm_proto::Sealed<ivm_proto::Receipt>>,
        submissions: Vec<Submission>,
    ) -> BTreeSet<Sha256Digest> {
        let mut pins = BTreeSet::new();
        pins.extend(submissions.into_iter().map(|s| s.artifact));
        for row in atoms {
            pins.extend(row.sealed.value.experience().parent_id);
            let experience = row.sealed.value.experience();
            pins.insert(experience.state.delta_digest);
            pins.insert(experience.verification.evidence_digest);
            pins.insert(experience.purpose_id);
            pins.insert(experience.decision.assumptions_digest);
            pins.insert(experience.verification.oracle_digest);
            pins.insert(experience.state.before_digest);
            pins.insert(experience.state.after_digest);
        }
        for receipt in receipts {
            pins.insert(receipt.value.artifact);
            pins.insert(receipt.value.experience_id);
        }
        pins
    }

    pub fn status(
        &self,
        tx: &Tx<'_>,
        last_hot_rebuild_ms: Option<u64>,
        hot_rebuild_rows: usize,
        flight_retention_ms: u64,
    ) -> Refusable<Status> {
        let (entries, foreign_entries) = self.inventory()?;
        let mut pinned = Self::roots(tx, &entries)?;
        let now = crate::state::since_epoch().as_millis() as u64;
        for id in Self::expired(tx, &pinned, flight_retention_ms, now)? {
            pinned.remove(&id);
        }
        let (used_bytes, pinned_bytes, reclaimable_bytes) = account(
            entries
                .iter()
                .map(|(id, &(size, _))| (size, pinned.contains(id))),
        )
        .ok_or_else(exhausted)?;
        Ok(Status {
            cas_max_bytes: self.max,
            flight_retention_ms,
            foreign_entries,
            used_bytes,
            pinned_bytes,
            reclaimable_bytes,
            blobs: entries.len(),
            pinned: pinned.len(),
            last_hot_rebuild_ms,
            hot_rebuild_rows,
        })
    }

    pub fn prune(&self, tx: &mut Tx<'_>, ttl: u64) -> Refusable<()> {
        let roots = Self::roots(tx, &self.inventory()?.0)?;
        let at_unix_ms = crate::state::since_epoch().as_millis() as u64;
        let expired = Self::expired(tx, &roots, ttl, at_unix_ms)?;
        if !expired.is_empty() {
            let sequence = tx.next_position().0;
            let row = Pruning {
                sequence,
                at_unix_ms,
                digests: expired.into_iter().collect(),
            };
            tx.put(stream::PRUNING, &format!("{sequence:020}"), &row)?;
        }
        Ok(())
    }

    pub fn gc(&self, tx: &Tx<'_>) -> Refusable<Collection> {
        let plan = self.plan(tx, &self.inventory()?.0, None)?;
        self.reclaim(&plan)?;
        sync_dir(&self.dir).map_err(io_error)?;
        Ok(plan)
    }

    fn plan(
        &self,
        tx: &Tx<'_>,
        inventory: &Inventory,
        needed: Option<(&Batch, u64)>,
    ) -> Refusable<Collection> {
        let pins = Self::roots(tx, inventory)?;

        let mut scratch: Vec<_> = inventory
            .iter()
            .filter(|(id, _)| {
                evictable(
                    pins.contains(id),
                    needed.is_some_and(|(b, _)| b.bodies.contains_key(id)),
                )
            })
            .map(|(&id, &(size, time))| (time, id, size))
            .collect();
        scratch.sort_unstable();
        let mut result = Collection {
            reclaimed_bytes: 0,
            removed: vec![],
        };
        for (_, id, size) in scratch {
            if needed.is_some_and(|(_, limit)| result.reclaimed_bytes >= limit) {
                break;
            }
            result.reclaimed_bytes = result
                .reclaimed_bytes
                .checked_add(size)
                .ok_or_else(exhausted)?;
            result.removed.push(id);
        }
        // Decide feasibility before deleting even a scratch object.
        if needed.is_some_and(|(_, limit)| result.reclaimed_bytes < limit) {
            return Err(exhausted());
        }
        Ok(result)
    }

    fn reclaim(&self, plan: &Collection) -> Refusable<()> {
        if plan.removed.is_empty() {
            return Ok(());
        }
        let guard = File::open(&self.dir).map_err(io_error)?;
        guard.lock().map_err(io_error)?;
        for id in &plan.removed {
            fs::remove_file(self.dir.join(id.to_string())).map_err(io_error)?;
        }
        Ok(())
    }

    fn stage_body(&self, bytes: &[u8]) -> Refusable<tempfile::TempPath> {
        let mut tmp = tempfile::NamedTempFile::new_in(parent(&self.dir)?).map_err(io_error)?;
        tmp.write_all(bytes).map_err(io_error)?;
        tmp.as_file().sync_all().map_err(io_error)?;
        Ok(tmp.into_temp_path())
    }

    // Outside the writer, existence is only a hint. Keep temporaries outside
    // blobs/ and close each handle before starting the next body.
    pub fn stage(&self, batch: &Batch) -> Refusable<Staged> {
        let mut staged = Staged::new();
        for (id, bytes) in &batch.bodies {
            if !self
                .dir
                .join(id.to_string())
                .try_exists()
                .map_err(io_error)?
            {
                staged.insert(*id, self.stage_body(bytes)?);
            }
        }
        Ok(staged)
    }

    pub fn publish(&self, tx: &Tx<'_>, batch: &Batch) -> Refusable<()> {
        self.publish_staged(tx, batch, Staged::new())
    }

    pub fn publish_staged(&self, tx: &Tx<'_>, batch: &Batch, mut staged: Staged) -> Refusable<()> {
        if batch.bodies.is_empty() {
            return Ok(());
        }
        let (inventory, _) = self.accounting()?;
        let (mut total, _, _) =
            account(inventory.values().map(|e| (e.0, false))).ok_or_else(exhausted)?;
        for (id, bytes) in &batch.bodies {
            if inventory.contains_key(id) {
                self.get(*id)?;
            } else {
                total = total
                    .checked_add(bytes.len() as u64)
                    .ok_or_else(exhausted)?;
            }
        }
        let needed = bytes_to_reclaim(total, self.max);
        let plan = if needed > 0 {
            let plan = self.plan(tx, &inventory, Some((batch, needed)))?;
            // Automatic collection must satisfy the same integrity check as GC.
            self.audit(&inventory)?;
            Some(plan)
        } else {
            None
        };
        // Only the final batch is authoritative. A stale diff can be dropped,
        // another writer may have published a body, or GC may have removed one.
        // Finish late additions (e.g. command output) before any rename.
        let mut pending = Vec::new();
        for (id, bytes) in &batch.bodies {
            if inventory.contains_key(id) {
                continue;
            }
            let tmp = match staged.remove(id) {
                Some(tmp) => tmp,
                None => self.stage_body(bytes)?,
            };
            pending.push((tmp, self.dir.join(id.to_string())));
        }
        if pending.is_empty() && plan.is_none() {
            return Ok(());
        }
        let mut created = Vec::new();
        let publish = (|| {
            for (tmp, path) in pending {
                tmp.persist_noclobber(&path)
                    .map_err(|e| io_error(e.error))?;
                created.push(path);
            }
            if let Some(plan) = plan {
                self.reclaim(&plan)?;
            }
            sync_dir(&self.dir).map_err(io_error)
        })();
        if publish.is_err() {
            for path in created {
                let _ = fs::remove_file(path);
            }
            let _ = sync_dir(&self.dir);
        }
        publish
    }

    pub fn touch(&self, id: Sha256Digest) -> Refusable<()> {
        File::open(self.dir.join(id.to_string()))
            .and_then(|f| f.set_modified(SystemTime::now()))
            .map_err(io_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spine::Spine;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn pinned_and_publishing_objects_stay_while_scratch_can_be_collected() {
        assert!(evictable(false, false));
        assert!(!evictable(true, false));
        assert!(!evictable(false, true));
        assert!(!evictable(true, true));
        let inventory = [(10, true), (42, false), (3, true)];
        assert_eq!(account(inventory.into_iter()), Some((55, 13, 42)));
        assert_eq!(bytes_to_reclaim(55, 55), 0);
        assert_eq!(bytes_to_reclaim(55, 13), 42);
        assert_eq!(account([(u64::MAX, true), (1, false)].into_iter()), None);
    }

    #[test]
    fn collection_waits_for_a_reader_even_after_a_pin_expires() {
        let dir = tempfile::tempdir().unwrap();
        let spine = Spine::create(dir.path().join("spine")).unwrap();
        let cas = Cas::open(dir.path().join("cas"), 4096, vec![]).unwrap();
        let mut batch = Batch::default();
        cas.capture(&mut batch, "file", b"reading");
        let id = batch.refs["file"].body.sha256;
        spine.transact(|tx| cas.publish(tx, &batch)).unwrap();
        let guard = reader_guard(&cas.dir).unwrap();
        let contender = File::open(&cas.dir).unwrap();
        assert!(matches!(
            contender.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));
        let (ready, started) = std::sync::mpsc::sync_channel(0);
        let spine_ref = &spine;
        let cas_ref = &cas;
        std::thread::scope(|scope| {
            let collector = scope.spawn(move || {
                let (spine, cas) = (spine_ref, cas_ref);
                spine.transact(|tx| {
                    let plan = cas.plan(tx, &cas.inventory()?.0, None)?;
                    assert_eq!(plan.removed, [id]);
                    ready.send(()).unwrap();
                    cas.reclaim(&plan)
                })
            });
            started.recv().unwrap();
            assert_eq!(Cas::read_body(&cas.dir, id).unwrap(), b"reading");
            assert!(!collector.is_finished());
            drop(guard);
            collector.join().unwrap().unwrap();
        });
        assert!(!cas.dir.join(id.to_string()).exists());
        contender.try_lock().unwrap();
    }

    #[test]
    fn staging_is_private_and_publication_reconciles_changes_under_the_writer() {
        let dir = tempfile::tempdir().unwrap();
        let spine = Spine::create(dir.path().join("spine")).unwrap();
        let cas = Cas::open(dir.path().join("cas"), 4096, vec![]).unwrap();
        let mut batch = Batch::default();
        cas.capture(&mut batch, "file", b"first");
        let id = batch.refs["file"].body.sha256;
        let staged = cas.stage(&batch).unwrap();
        let duplicate = cas.stage(&batch).unwrap();
        let inode = fs::metadata(&staged[&id]).unwrap().ino();
        let unused = duplicate[&id].to_path_buf();
        assert!(cas.get(id).is_err());
        assert!(cas.accounting().unwrap().0.is_empty());
        for pending in [staged, duplicate] {
            spine
                .transact(|tx| cas.publish_staged(tx, &batch, pending))
                .unwrap();
            assert_eq!(cas.get(id).unwrap(), b"first");
            assert_eq!(
                Cas::open_body(&cas.dir, id)
                    .unwrap()
                    .metadata()
                    .unwrap()
                    .ino(),
                inode
            );
        }
        assert!(!unused.exists());

        cas.capture(&mut batch, "diff", b"stale");
        let staged = cas.stage(&batch).unwrap();
        let diff = batch.refs["diff"].body.sha256;
        assert!(!staged.contains_key(&id));
        let dropped = staged[&diff].to_path_buf();
        spine.transact(|tx| cas.gc(tx)).unwrap();
        assert!(cas.get(id).is_err());
        batch.remove("diff");
        spine
            .transact(|tx| cas.publish_staged(tx, &batch, staged))
            .unwrap();
        assert_eq!(cas.get(id).unwrap(), b"first");
        assert!(!dropped.exists());
        assert!(cas.get(diff).is_err());
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(10)]
fn quota_and_pins() {
    // Each slot denotes one distinct digest after deduplication. The two
    // masks range independently over all root sets and pending batches.
    let sizes: [u64; 3] = kani::any();
    let pins: u8 = kani::any();
    let pending: u8 = kani::any();
    let quota: u64 = kani::any();
    let entries = sizes
        .into_iter()
        .enumerate()
        .map(|(i, size)| (size, pins & (1 << i) != 0));
    let sum = u128::from(sizes[0]) + u128::from(sizes[1]) + u128::from(sizes[2]);
    let Some((used, pinned_bytes, reclaimable_bytes)) = account(entries) else {
        assert!(sum > u128::from(u64::MAX));
        kani::cover!(sum > u128::from(u64::MAX), "inventory overflow held");
        return;
    };
    assert_eq!(sum, u128::from(used));
    assert_eq!(used, pinned_bytes + reclaimable_bytes);
    let mut scratch = 0;
    let mut removable = 0;
    for (i, size) in sizes.into_iter().enumerate() {
        let mask = 1 << i;
        if pins & mask == 0 {
            scratch += size;
        }
        if evictable(pins & mask != 0, pending & mask != 0) {
            assert_eq!((pins | pending) & mask, 0);
            removable += size;
        } else {
            assert_ne!((pins | pending) & mask, 0);
        }
    }
    assert_eq!(scratch, reclaimable_bytes);
    assert!(removable <= reclaimable_bytes);
    let required = bytes_to_reclaim(used, quota);
    assert_eq!(required <= removable, used - removable <= quota);
    kani::cover!(
        required > 0 && required == removable && pinned_bytes > 0,
        "exact fit after GC"
    );
    kani::cover!(
        required > removable && pinned_bytes > quota,
        "pinned data exceeds quota"
    );
}
