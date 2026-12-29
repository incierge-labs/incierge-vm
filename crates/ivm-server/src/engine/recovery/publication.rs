// SPDX-License-Identifier: Apache-2.0
//! Publish a stopped restore across two names. The private directory containing
//! the record becomes visible atomically, before either destination does.

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::PathBuf;

use rustix::fs::{CWD, RenameFlags, renameat_with};

use super::*;
use crate::spine::{sync_dir, verify_history};

const RECORD: &str = "publication";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Publication {
    control: PathBuf,
    ledger: PathBuf,
    control_id: (u64, u64),
    ledger_id: (u64, u64),
    manifest: backup::Manifest,
    stopped_head: LedgerHead,
    report: RestoreReport,
}

fn failed(e: impl std::fmt::Display) -> ActionableRefusal {
    ActionableRefusal::unmeasurable(format!("restore publication failed: {e}"))
}

fn destination(path: &Path) -> Refusable<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| failed("missing destination name"))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(parent.canonicalize().map_err(failed)?.join(name))
}

fn journal(control: &Path) -> PathBuf {
    let id = Sha256Digest::of(control.as_os_str().as_encoded_bytes());
    control.with_file_name(format!(".ivm-restore-{id}"))
}

fn publish(from: &Path, to: &Path) -> Refusable<()> {
    renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE).map_err(failed)
}

fn identity(path: &Path, directory: bool) -> Refusable<(u64, u64)> {
    let meta = fs::symlink_metadata(path).map_err(failed)?;
    if meta.uid() != rustix::process::geteuid().as_raw()
        || if directory {
            !meta.is_dir() || meta.mode() & 0o077 != 0
        } else {
            !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o077 != 0
        }
    {
        return Err(failed(format!(
            "unexpected owner, type or permissions at {}",
            path.display()
        )));
    }
    Ok((meta.dev(), meta.ino()))
}

fn present(path: &Path) -> Refusable<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(failed(e)),
    }
}

/// Called before opening the ledger, which may still be under its staging name.
pub fn resume_restore(layout: &Layout, ledger: &Path) -> Refusable<()> {
    let control = destination(layout.dir())?;
    if present(&journal(&control))? {
        finish(&control, &destination(ledger)?, None, |_| Ok(()))?;
    }
    Ok(())
}

pub(super) fn restore_pair(
    from: &Path,
    root: Sha256Digest,
    keys: backup::Keys,
    layout: &Layout,
    ledger: &Path,
    boundary: impl FnMut(&str) -> Refusable<()>,
) -> Refusable<RestoreReport> {
    let start = Instant::now();
    let control = destination(layout.dir())?;
    let ledger = destination(ledger)?;
    let stage = journal(&control);
    if present(&stage)? {
        let manifest = backup::verify(from, root)?;
        return finish(&control, &ledger, Some((&manifest, keys)), boundary);
    }
    if present(&control)? || present(&ledger)? {
        let why = format!(
            "{} or {} exists already",
            control.display(),
            ledger.display()
        );
        return Err(ActionableRefusal::new(RefusalCode::AlreadyExists, why));
    }
    let parent = control.parent().unwrap();
    if ledger == control
        || ledger == stage
        || fs::metadata(parent).map_err(failed)?.dev()
            != fs::metadata(ledger.parent().unwrap())
                .map_err(failed)?
                .dev()
    {
        return Err(failed("restore needs two distinct names on one filesystem"));
    }
    let work = tempfile::Builder::new()
        .prefix(".restore-")
        .tempdir_in(parent)
        .map_err(failed)?;
    fs::set_permissions(
        work.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .map_err(failed)?;
    let staged = Layout::new(work.path().join("control"));
    let money = work.path().join("ledger");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(staged.dir())
        .map_err(failed)?;
    let (report, manifest) = restore_staged(from, root, keys, &staged, &money, start)?;
    fs::set_permissions(&money, std::os::unix::fs::PermissionsExt::from_mode(0o600))
        .map_err(failed)?;
    File::open(&money)
        .and_then(|file| file.sync_all())
        .map_err(failed)?;
    let record = Publication {
        control: control.clone(),
        ledger: ledger.clone(),
        control_id: identity(staged.dir(), true)?,
        ledger_id: identity(&money, false)?,
        manifest,
        stopped_head: verify_history(&staged.spine())?,
        report,
    };
    sync_dir(staged.dir()).map_err(failed)?;
    let mut file = File::options()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(work.path().join(RECORD))
        .map_err(failed)?;
    file.write_all(&serde_json::to_vec(&record).map_err(failed)?)
        .map_err(failed)?;
    file.sync_all().map_err(failed)?;
    drop(file);
    sync_dir(work.path()).map_err(failed)?;
    publish(work.path(), &stage)?;
    let _ = work.keep();
    finish(&control, &ledger, Some((&record.manifest, keys)), boundary)
}

fn finish(
    control: &Path,
    ledger: &Path,
    expected: Option<(&backup::Manifest, backup::Keys)>,
    mut boundary: impl FnMut(&str) -> Refusable<()>,
) -> Refusable<RestoreReport> {
    let stage = journal(control);
    identity(&stage, true)?;
    let path = stage.join(RECORD);
    identity(&path, false)?;
    let file = File::options()
        .read(true)
        .write(true)
        .open(&path)
        .map_err(failed)?;
    file.try_lock().map_err(failed)?;
    let record: Publication = serde_json::from_reader(&file).map_err(failed)?;
    let report = &record.report;
    if record.control != control
        || record.ledger != ledger
        || expected.is_some_and(|(manifest, keys)| {
            manifest != &record.manifest || report.new_keys != (keys == backup::Keys::New)
        })
        || report.spine_head != record.manifest.spine_head
        || report.ledger_head != record.manifest.ledger_head
        || report.state_sha256 != record.manifest.state_sha256
    {
        return Err(failed(
            "the pending restore belongs to another backup or destination",
        ));
    }

    // Check both names before changing either. An absent staged entry only
    // counts as published if its original inode is at the recorded destination.
    let locate = |name: &str, to: &Path, id: (u64, u64), directory: bool| {
        let source = stage.join(name);
        let here = match (present(&source)?, present(to)?) {
            (true, false) => source,
            (false, true) => to.to_path_buf(),
            _ => return Err(failed("missing or conflicting restore entries")),
        };
        if identity(&here, directory)? != id {
            return Err(failed("a restore entry was replaced"));
        }
        Ok(here)
    };
    let here = locate("control", control, record.control_id, true)?;
    let money = locate("ledger", ledger, record.ledger_id, false)?;
    let layout = Layout::new(&here);
    if verify_history(&layout.spine())? != record.stopped_head
        || WagLedger::open(&money)?.head()? != report.ledger_head
    {
        return Err(failed("the restored history changed"));
    }
    for (dir, prefix) in [(layout.artifacts(), "artifacts/"), (layout.cas(), "cas/")] {
        let artifacts = if present(&dir)? {
            backup::digests(&dir, false)?
        } else {
            BTreeMap::new()
        };
        let expected_artifacts = record
            .manifest
            .files
            .iter()
            .filter_map(|(path, digest)| {
                path.strip_prefix(prefix)
                    .map(|name| (name.to_owned(), *digest))
            })
            .collect::<BTreeMap<_, _>>();
        if artifacts != expected_artifacts {
            return Err(failed("the restored artifacts changed"));
        }
    }
    let spine = Spine::open(layout.spine())?;
    if spine.head() != record.stopped_head
        || !spine
            .get::<KillSwitch>(stream::CONTROL, KILL_SWITCH)?
            .is_some_and(|s| s.engaged)
        || spine
            .get::<RestoreReport>(stream::CONTROL, LAST_RESTORE)?
            .as_ref()
            != Some(report)
    {
        return Err(failed(
            "the control plane is not the verified stopped restore",
        ));
    }
    drop(spine);
    let parent = control.parent().unwrap();
    boundary("journal renamed")?;
    sync_dir(parent).map_err(failed)?;
    boundary("journal durable")?;
    for (source, target, renamed, synced, durable) in [
        (
            here.as_path(),
            control,
            "control renamed",
            "control synced",
            "control durable",
        ),
        (
            money.as_path(),
            ledger,
            "ledger renamed",
            "ledger synced",
            "ledger durable",
        ),
    ] {
        if source != target {
            publish(source, target)?;
        }
        boundary(renamed)?;
        sync_dir(target.parent().unwrap()).map_err(failed)?;
        boundary(synced)?;
        sync_dir(&stage).map_err(failed)?;
        boundary(durable)?;
    }
    // Retire the record atomically. Only the record is removed, never a
    // destination or any unrecognized contents of the staging directory.
    let retired = parent.join(format!(".published-{}", ivm_proto::random_hex()));
    publish(&stage, &retired)?;
    boundary("retired")?;
    if let Err(error) = sync_dir(parent) {
        publish(&retired, &stage)?;
        return Err(failed(error));
    }
    boundary("retirement durable")?;
    let _ = fs::remove_file(retired.join(RECORD));
    let _ = fs::remove_dir(retired);
    Ok(record.report)
}

#[test]
fn either_publication_can_be_resumed_only_at_the_original_destinations() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    let original = Spine::create(base.join("spine")).unwrap();
    let budget = WagLedger::create(base.join("budget")).unwrap();
    let source = base.join("backup");
    let manifest = backup::create(&original, &budget, &base.join("artifacts"), &source).unwrap();
    let keys = backup::Keys::Same;
    for (n, point) in [
        "journal renamed",
        "journal durable",
        "control renamed",
        "control synced",
        "control durable",
        "ledger renamed",
        "ledger synced",
        "ledger durable",
        "retired",
        "retirement durable",
    ]
    .into_iter()
    .enumerate()
    {
        let money = base.join(format!("restored-{n}"));
        let layout = Layout::beside(&money);
        let interrupted = restore_pair(&source, manifest.root, keys, &layout, &money, |at| {
            if at == point {
                Err(failed(point))
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert!(
            interrupted.failed_invariant.contains(point),
            "{interrupted}"
        );
        let committed = matches!(point, "retired" | "retirement durable");
        if !committed {
            assert!(resume_restore(&layout, &base.join("unrelated")).is_err());
        }
        if point == "control renamed" {
            let away = base.join("away");
            fs::rename(layout.dir(), &away).unwrap();
            fs::DirBuilder::new()
                .mode(0o700)
                .create(layout.dir())
                .unwrap();
            assert!(resume_restore(&layout, &money).is_err());
            assert!(!money.exists());
            fs::remove_dir(layout.dir()).unwrap();
            fs::rename(away, layout.dir()).unwrap();
        }
        if !committed && n % 2 == 0 {
            let report = restore(&source, manifest.root, keys, &layout, &money).unwrap();
            assert_eq!(report.spine_head, manifest.spine_head);
        } else {
            resume_restore(&layout, &money).unwrap();
        }
        assert!(!journal(&destination(layout.dir()).unwrap()).exists());
        assert_eq!(
            WagLedger::open(&money).unwrap().head().unwrap(),
            manifest.ledger_head
        );
        let restored = Spine::open(layout.spine()).unwrap();
        assert!(
            restored
                .get::<KillSwitch>(stream::CONTROL, KILL_SWITCH)
                .unwrap()
                .unwrap()
                .engaged
        );
        assert!(restore(&source, manifest.root, keys, &layout, &money).is_err());
    }
}
