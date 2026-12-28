// SPDX-License-Identifier: Apache-2.0
//! Jobs that move to another host.
//!
//! A suspended job is exported to a directory: a manifest, the RAM and the files. The
//! manifest has the digests of the others, and names the one host that may import it.
//! From the moment that the log says so, the job is not on this host any more: its
//! epoch is over, and its sink refuses it. The other host continues it in a later
//! epoch. If anything goes wrong in between, the job can be exported again.
//!
//! The digest of the manifest has to get to the other host by a way that nobody else
//! can write to. With that, no part of a bundle can be changed without being noticed.
//!
//! Budgets do not move. The other host has a ledger of its own, and the manifest says
//! how much of its cap the job has spent. Files that a job names, such as secrets,
//! have to be there as well.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use ivm_driver::{clone_file, clone_tree, tree};
use ivm_proto::{Epoch, Sha256Digest, TaskId, random_hex};
use ivm_vmm::CheckpointFile;
use serde::{Deserialize, Serialize};

use crate::drive::sync_tree;
use crate::fleet::{Error, Fleet, Result, now_unix_ms};
use crate::journal::sync_dir;
use crate::model::{Event, Image, Job, Phase, State};
use crate::store::{private_dir, write_new};
use crate::worker::OVERHEAD_BYTES;

const FORMAT: u32 = 1;
/// The latest epoch that a job may arrive in. Epochs do not start over, so one that has none
/// left could neither fail nor move on. After this one, there are more than can ever pass.
const LAST_ARRIVAL: Epoch = Epoch(u64::MAX / 2);

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: u32,
    from: String,
    to: String,
    /// As it is to be on the other host.
    job: Job,
    image: Image,
    /// The event that it waits for has arrived already.
    signaled: bool,
}

/// What the other host needs besides the bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Waybill {
    pub job: TaskId,
    /// The first epoch on the other host.
    pub epoch: Epoch,
    pub manifest: Sha256Digest,
}

/// The job `id`, if it was exported to begin the epoch `arriving` elsewhere, and did not come
/// back since. Whoever has decided to export it, or was told that it has arrived, may be late.
fn exported<'a>(state: &'a State, id: &TaskId, arriving: Epoch) -> Result<&'a Job> {
    let job = state.job(id)?;
    if job.phase != Phase::Exported || job.epoch.next() != arriving {
        let why = format!("job {id} is not exported for epoch {arriving} any more");
        return Err(Error::Refused(why));
    }
    Ok(job)
}

fn encode(manifest: &Manifest) -> Result<Vec<u8>> {
    serde_json::to_vec(manifest).map_err(|e| Error::Refused(e.to_string()))
}

impl Fleet {
    /// The name that others can export jobs to.
    pub fn host(&self) -> String {
        self.shared().lock().state.host.clone()
    }

    /// Give a suspended job to the host `to`. The bundle is a new directory at `path`,
    /// on the same volume as this manager. This can be repeated for the same host, for
    /// instance to pass on that the event has arrived meanwhile. The host imports one
    /// of the bundles.
    pub fn export(&self, id: &TaskId, to: &str, path: &Path) -> Result<Waybill> {
        let shared = self.shared();
        let arriving = shared.change(|state| {
            if to == state.host {
                return Err(Error::Refused("it is on this host already".into()));
            }
            let job = state.job(id)?;
            let exported = Event::Exported {
                job: id.clone(),
                epoch: job.epoch,
                to: to.into(),
            };
            let arriving = job.epoch.next();
            match job.phase {
                Phase::Exported if job.reason == format!("exported to {to}") => {
                    Ok((vec![], arriving))
                }
                Phase::Exported => Err(Error::Refused(job.reason.clone())),
                _ => Ok((vec![exported], arriving)),
            }
        })?;
        // Now that it cannot run here any more, it is known what it has spent.
        shared.settle(id)?;
        let (job, image, manifest) = {
            let core = shared.lock();
            // It may have been there and back meanwhile, and belong to this host again.
            let job = exported(&core.state, id, arriving)?;
            if job.grants.values().any(Option::is_none) {
                let why = format!("what job {id} has spent is not settled yet");
                return Err(Error::Transient(why));
            }
            let departed = || Error::Refused(format!("job {id} has arrived there already"));
            let name = job.image.clone().ok_or_else(departed)?;
            let image = core.state.images.get(&name).cloned();
            let image = image.ok_or_else(departed)?;
            let signaled = job.spec.wait_for.as_ref();
            let manifest = Manifest {
                format: FORMAT,
                from: core.state.host.clone(),
                to: to.into(),
                job: Job {
                    seq: 0,
                    phase: Phase::Suspended,
                    epoch: arriving,
                    tenure: None,
                    // The other host gives it a name of its own.
                    image: None,
                    grants: BTreeMap::new(),
                    payers: BTreeMap::new(),
                    spent_elsewhere: job.spec.cost_cap_micro_usd - job.budget_left(),
                    model: None,
                    verifier: None,
                    // Those were of an epoch that is over.
                    retired: BTreeSet::new(),
                    reason: format!("imported from {}", core.state.host),
                    ..job.clone()
                },
                image: image.clone(),
                signaled: signaled.is_some_and(|s| core.state.signals.contains(s)),
            };
            (job.clone(), name, manifest)
        };
        shared.sink.fence(id, manifest.job.epoch)?;
        let source = shared.dir("images").join(&image);
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        let parent = parent.unwrap_or(Path::new("."));
        let staged = parent.join(format!(".ivm-{}", random_hex()));
        let text = encode(&manifest)?;
        let write = || -> Result<()> {
            private_dir(&staged)?;
            clone_file(&source.join("ram"), &staged.join("ram"))?;
            clone_tree(&source.join("tree"), &staged.join("tree"))?;
            write_new(&staged.join("manifest.json"), &text)?;
            sync_tree(&staged)?;
            // A directory is never replaced, unless it is empty.
            fs::rename(&staged, path)?;
            Ok(sync_dir(parent)?)
        };
        write().inspect_err(|_| drop(tree::remove(&staged)))?;
        Ok(Waybill {
            job: job.spec.id,
            epoch: manifest.job.epoch,
            manifest: Sha256Digest::of(&text),
        })
    }

    /// The other host has imported the job with this waybill, or with another one for the same
    /// epoch. Its image on this host is of no use now. Refused if the job has come back since:
    /// a later export needs its image.
    pub fn confirm_export(&self, waybill: &Waybill) -> Result<()> {
        self.shared().change(|state| {
            exported(state, &waybill.job, waybill.epoch)?;
            Ok((vec![Event::Departed(waybill.job.clone())], ()))
        })
    }

    /// Continue a job that another host has exported to this one. The bundle is not
    /// changed, and not needed afterwards.
    pub fn import(&self, path: &Path, waybill: &Waybill) -> Result<()> {
        let shared = self.shared();
        let invalid = |why: &str| Error::Refused(format!("the bundle is not valid: {why}"));
        let text = fs::read(path.join("manifest.json"))?;
        if Sha256Digest::of(&text) != waybill.manifest {
            return Err(invalid("the manifest is another one"));
        }
        let manifest: Manifest =
            serde_json::from_slice(&text).map_err(|e| invalid(&e.to_string()))?;
        if manifest.format != FORMAT {
            return Err(invalid("it is of another version"));
        }
        if manifest.to != self.host() {
            return Err(Error::Refused("it is for another host".into()));
        }
        if manifest.job.spec.id != waybill.job || manifest.job.epoch != waybill.epoch {
            return Err(invalid("it is of another job"));
        }
        if manifest.job.epoch > LAST_ARRIVAL {
            return Err(invalid("it has too few epochs left"));
        }
        // With the models of this host, which the other one may not have.
        shared.check_valid(&manifest.job.spec)?;
        if manifest.image.kernel != shared.kernel
            || manifest.image.heap_bytes != manifest.job.spec.heap_bytes
        {
            return Err(invalid("incompatible kernel or heap"));
        }
        if manifest.job.spec.step_timeout_ms > shared.config.command_limit_ms() {
            return Err(invalid("command timeout exceeds the destination lease"));
        }
        let name = format!("img-{}", random_hex());
        let dir = shared.dir("images").join(&name);
        shared.lock().pinned_images.insert(name.clone(), 1);
        let image = &manifest.image;
        let take = || -> Result<()> {
            private_dir(&dir)?;
            clone_file(&path.join("ram"), &dir.join("ram"))?;
            clone_tree(&path.join("tree"), &dir.join("tree"))?;
            // What is checked is the copy, which nobody else can change any more.
            let ram = CheckpointFile::open(&dir.join("ram"));
            let ram = ram.map_err(|e| invalid(&e.to_string()))?;
            if ram.id() != image.ram {
                return Err(invalid("the RAM is another one"));
            }
            if ram.ram_bytes() > image.heap_bytes + OVERHEAD_BYTES {
                return Err(invalid("it has more RAM than it says"));
            }
            ram.verify().map_err(|e| invalid(&e.to_string()))?;
            if tree::Manifest::scan(&dir.join("tree"))?.digest() != image.tree {
                return Err(invalid("the files were changed"));
            }
            sync_tree(&dir)?;
            sync_dir(&shared.dir("images"))?;
            let mut job = manifest.job.clone();
            job.image = Some(name.clone());
            let event = Event::Imported {
                manifest: waybill.manifest,
                job: Box::new(job),
                name: name.clone(),
                image: image.clone(),
                signaled: manifest.signaled,
            };
            shared.change(|state| {
                // Reject collisions before advancing a local job's sink floor. Nothing can
                // come in between, since the state is locked.
                state.clone().apply(&event)?;
                // The bundle can be imported once only, so all that can fail comes first.
                shared.sink.fence(&waybill.job, waybill.epoch)?;
                Ok((vec![event], ()))
            })
        };
        let result = take();
        shared.lock().pinned_images.remove(&name);
        if result.is_err() {
            shared.collect_garbage(now_unix_ms())?;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use ivm_proto::{BranchIdentity, VmId};

    use super::*;
    use crate::fleet::tests::{config, idle};
    use crate::routing::Model;
    use crate::spec::{JobSpec, Step, Verify};

    #[test]
    fn whoever_is_late_does_not_act_on_a_job_that_has_come_back() {
        let id = TaskId::new("a").unwrap();
        let verify = Verify {
            argv: vec!["cat".into(), "out".into()],
            output: "x".into(),
        };
        let image = Image {
            ram: Sha256Digest::ZERO,
            tree: Sha256Digest::ZERO,
            heap_bytes: 0,
            bytes: 0,
            kernel: Sha256Digest::ZERO,
        };
        let export = |epoch| Event::Exported {
            job: id.clone(),
            epoch,
            to: "b".into(),
        };
        let mut state = State::new("here".into(), Sha256Digest::ZERO);
        for event in [
            Event::Submitted(Box::new(JobSpec::new(id.clone(), "out", verify))),
            Event::Started {
                job: id.clone(),
                epoch: Epoch(1),
                root: BranchIdentity::root(VmId::mint()),
                expires_unix_ms: u64::MAX,
                model: None,
                verifier: None,
            },
            Event::Suspended {
                job: id.clone(),
                epoch: Epoch(1),
                name: "i".into(),
                image: image.clone(),
                reclaimed_bytes: 0,
            },
        ] {
            state.apply(&event).unwrap();
        }
        assert!(exported(&state, &id, Epoch(2)).is_err(), "not yet");
        state.apply(&export(Epoch(1))).unwrap();
        exported(&state, &id, Epoch(2)).unwrap();

        // It was there in epoch 2, and is here again.
        let mut job = state.jobs[&id].clone();
        (job.phase, job.epoch) = (Phase::Suspended, Epoch(3));
        (job.tenure, job.image) = (None, Some("j".into()));
        job.grants.clear();
        let imported = Event::Imported {
            manifest: Sha256Digest::ZERO,
            job: Box::new(job),
            name: "j".into(),
            image,
            signaled: false,
        };
        state.apply(&imported).unwrap();
        for late in [2, 4] {
            assert!(exported(&state, &id, Epoch(late)).is_err(), "{late}");
        }
        // Nor on the next export.
        state.apply(&export(Epoch(3))).unwrap();
        assert!(exported(&state, &id, Epoch(2)).is_err());
        exported(&state, &id, Epoch(4)).unwrap();
    }

    #[test]
    fn a_job_that_has_no_epochs_left_is_not_imported() {
        let id = TaskId::new("a").unwrap();
        let verify = Verify {
            argv: vec!["cat".into(), "out".into()],
            output: "x".into(),
        };
        let mut spec = JobSpec::new(id.clone(), "out", verify);
        spec.wait_for = Some("go".into());
        let tmp = tempfile::tempdir().unwrap();
        let fleet = idle(config(tmp.path()));
        let kernel = fleet.shared().kernel;
        let mut state = State::new("there".into(), kernel);
        let submitted = Event::Submitted(Box::new(spec.clone()));
        state.apply(&submitted).unwrap();
        for (n, (epoch, is_refused)) in [
            (Epoch(u64::MAX), true),
            (LAST_ARRIVAL.next(), true),
            // Control: it is taken for valid, and only the RAM is missing.
            (LAST_ARRIVAL, false),
        ]
        .into_iter()
        .enumerate()
        {
            let mut job = state.jobs[&id].clone();
            (job.phase, job.epoch) = (Phase::Suspended, epoch);
            let manifest = Manifest {
                format: FORMAT,
                from: "there".into(),
                to: fleet.host(),
                job,
                image: Image {
                    ram: Sha256Digest::ZERO,
                    tree: Sha256Digest::ZERO,
                    heap_bytes: spec.heap_bytes,
                    bytes: 0,
                    kernel,
                },
                signaled: false,
            };
            let text = encode(&manifest).unwrap();
            let bundle = tmp.path().join(format!("bundle-{n}"));
            private_dir(&bundle).unwrap();
            write_new(&bundle.join("manifest.json"), &text).unwrap();
            let waybill = Waybill {
                job: id.clone(),
                epoch,
                manifest: Sha256Digest::of(&text),
            };
            let error = fleet.import(&bundle, &waybill).unwrap_err();
            match is_refused {
                true => {
                    assert!(matches!(&error, Error::Refused(why) if why.contains("epochs left")));
                }
                false => assert!(matches!(error, Error::Io(_)), "{error}"),
            }
            assert!(fleet.state().jobs.is_empty());
        }
    }

    #[test]
    fn a_job_has_to_fit_with_the_models_of_the_host_that_it_comes_to() {
        let id = TaskId::new("a").unwrap();
        let verify = Verify {
            argv: vec!["cat".into(), "out".into()],
            output: "x".into(),
        };
        let mut spec = JobSpec::new(id.clone(), "out", verify);
        spec.wait_for = Some("go".into());
        // Two numbers, and the lengths of two strings: there is no room for a variable.
        let rest = ivm_devices::agent::MAILBOX_SIZE - 16 - "echo".len();
        let argv = vec!["echo".into(), "x".repeat(rest)];
        spec.after = vec![Step { argv, pure: false }];
        for has_model in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let mut config = config(tmp.path());
            if has_model {
                config.models = vec![Model {
                    name: "m".into(),
                    family: "f".into(),
                    tokens_per_window: 1,
                    window_ms: 1,
                }];
            }
            let fleet = idle(config);
            let kernel = fleet.shared().kernel;
            let mut state = State::new("there".into(), kernel);
            let submitted = Event::Submitted(Box::new(spec.clone()));
            state.apply(&submitted).unwrap();
            let mut job = state.jobs[&id].clone();
            (job.phase, job.epoch) = (Phase::Suspended, Epoch(2));
            let manifest = Manifest {
                format: FORMAT,
                from: "there".into(),
                to: fleet.host(),
                job,
                image: Image {
                    ram: Sha256Digest::ZERO,
                    tree: Sha256Digest::ZERO,
                    heap_bytes: 0,
                    bytes: 0,
                    kernel,
                },
                signaled: false,
            };
            let text = encode(&manifest).unwrap();
            let bundle = tmp.path().join("bundle");
            private_dir(&bundle).unwrap();
            write_new(&bundle.join("manifest.json"), &text).unwrap();
            let waybill = Waybill {
                job: id.clone(),
                epoch: Epoch(2),
                manifest: Sha256Digest::of(&text),
            };
            let error = fleet.import(&bundle, &waybill).unwrap_err();
            match has_model {
                true => {
                    assert!(matches!(&error, Error::Refused(why) if why.contains("too long")));
                }
                // Control: without a model it fits, and only the RAM is missing.
                false => assert!(matches!(error, Error::Io(_)), "{error}"),
            }
        }
    }
}
