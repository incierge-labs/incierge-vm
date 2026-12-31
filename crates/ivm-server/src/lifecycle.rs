// SPDX-License-Identifier: Apache-2.0
//! Local administrative operations. These are never dispatched over a control socket.
pub mod environment;

mod export;
#[cfg(test)]
pub(crate) use export::check_specification;
pub(crate) use export::verify_court_archive;
pub use export::{export, export_with_options};

use crate::{
    adapter::HostConfig,
    engine::{Engine, Layout},
    spine::sync_dir,
};
use ivm_attest::{Attestor, PublicKeys};
use ivm_proto::{Sealed, Sealer, Sha256Digest, WagLedger};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const DOMAIN: &[u8] = b"incierge-vm.local-runtime.v1";
const INPUTS: &str = "redaction_input_sha256";
const RECORD: &str = "local-runtime.json";

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Copy)]
enum Kind {
    Socket,
    Boot,
    Linux,
    Fleet,
}

// Local names never go in the portable log. A purge must find exactly the
// objects the service created, including when STATE_DIR is outside LEDGER.control.
#[derive(Clone, Serialize, Deserialize, Default)]
struct Runtime {
    control: (u64, u64),
    paths: BTreeMap<PathBuf, (Kind, u64, u64)>,
    // Keep references only, and refuse an export when verification against a
    // configured value is no longer possible.
    inputs: BTreeSet<(PathBuf, Sha256Digest)>,
    // Intent alone never grants permission to remove an arbitrary path.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    intended: BTreeMap<PathBuf, Kind>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    created: BTreeSet<PathBuf>,
}

fn existing(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn regular(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err("expected a private regular file".into());
    }
    Ok(())
}

impl Runtime {
    fn load(layout: &Layout, keys: &PublicKeys) -> Result<Self> {
        let meta = fs::symlink_metadata(layout.dir())?;
        if !meta.is_dir() {
            return Err("invalid control directory".into());
        }
        let control = (meta.dev(), meta.ino());
        let path = layout.dir().join(RECORD);
        if existing(&path)?.is_none() {
            return Ok(Self {
                control,
                ..Self::default()
            });
        }
        regular(&path)?;
        let signed: Sealed<Self> = serde_json::from_slice(&fs::read(path)?)?;
        keys.verify(DOMAIN, &signed.value.digest()?, &signed.seal.0)?;
        if signed.value.control != control {
            return Err("runtime record belongs to another control directory".into());
        }
        Ok(signed.value)
    }
    fn digest(&self) -> Result<Sha256Digest> {
        Ok(Sha256Digest::of(&serde_json::to_vec(self)?))
    }
    fn remember(&mut self, path: &Path, kind: Kind) -> Result<()> {
        let meta = fs::symlink_metadata(path)?;
        let valid = match kind {
            Kind::Socket => meta.file_type().is_socket(),
            _ => meta.is_dir(),
        };
        if !valid {
            return Err("unexpected runtime path type".into());
        }
        self.paths
            .insert(path.canonicalize()?, (kind, meta.dev(), meta.ino()));
        Ok(())
    }

    fn save(&self, layout: &Layout, key: &Attestor) -> Result<()> {
        let seal = key.seal(DOMAIN, &self.digest()?)?;
        let mut tmp = tempfile::NamedTempFile::new_in(layout.dir())?;
        serde_json::to_writer(&mut tmp, &Sealed { value: self, seal })?;
        tmp.as_file().sync_all()?;
        tmp.persist(layout.dir().join(RECORD))?;
        sync_dir(layout.dir())?;
        Ok(())
    }
}

/// Hold the same Spine writer lock from the first durable intent until the
/// service takes over. A second startup cannot overwrite the first one's plan.
pub struct Startup {
    layout: Layout,
    ledger: WagLedger,
    spine: crate::spine::Spine,
    inputs: Vec<(PathBuf, Sha256Digest)>,
}

pub fn prepare(
    layout: &Layout,
    ledger: WagLedger,
    socket: &Path,
    state: &Path,
    linux: bool,
    config: &HostConfig,
) -> Result<Startup> {
    use crate::engine::model::{KILL_SWITCH, KillSwitch, LAST_RESTORE, stream::CONTROL};
    ensure_not_purging(layout)?;
    let spine = Engine::open_spine(layout, &ledger)?;
    let key = spine.sealer();
    let mut record = Runtime::load(layout, key.public_keys())?;
    let prior = spine.get::<BTreeSet<Sha256Digest>>(CONTROL, INPUTS)?;
    if existing(&layout.dir().join(RECORD))?.is_none()
        && spine.head().seq != 0
        && (prior.is_none() || spine.get::<Value>(CONTROL, LAST_RESTORE)?.is_none())
    {
        // Before the first serve, engage_offline can commit one control
        // row. Check the verified row count at open, before any writes.
        let only_offline_stop = spine.head().seq == 1
            && spine.hot_rebuild_rows == 1
            && spine
                .get::<KillSwitch>(CONTROL, KILL_SWITCH)?
                .is_some_and(|stop| stop.engaged && stop.by.as_str() == crate::engine::HOST);
        if !only_offline_stop {
            return Err("missing runtime provenance for existing history".into());
        }
    }
    let socket = std::path::absolute(socket)?;
    let state = std::path::absolute(state)?;
    let mut dirs = vec![(state, if linux { Kind::Linux } else { Kind::Boot })];
    if config.fleet.is_some() {
        let mut fleet = ledger.path().as_os_str().to_owned();
        fleet.push(".fleet");
        dirs.push((std::path::absolute(fleet)?, Kind::Fleet));
    }
    let mut inputs = vec![];
    for input in config
        .tool_servers
        .iter()
        .flat_map(|s| s.env_files.values())
        .chain(config.agents.iter().filter_map(|a| a.token_file.as_ref()))
        .chain(config.egress.values().map(|rule| &rule.credential_file))
    {
        let path = input.canonicalize()?;
        let bytes = fs::read(&path)?;
        ivm_devices::Secret::new(std::str::from_utf8(&bytes)?.trim().as_bytes())?;
        let digest = Sha256Digest::of(&bytes);
        inputs.push((path.clone(), digest));
        record.inputs.insert((path, digest));
    }
    let mut required = prior.unwrap_or_default();
    required.extend(record.inputs.iter().map(|(_, digest)| *digest));
    record.intended.insert(socket, Kind::Socket);
    for (dir, kind) in &dirs {
        if let Some(meta) = existing(dir)? {
            let canonical = dir.canonicalize()?;
            let known = record.paths.get(&canonical);
            if !meta.is_dir()
                || *kind == Kind::Boot
                || known.is_some_and(|saved| *saved != (*kind, meta.dev(), meta.ino()))
                || (known.is_none()
                    && fs::read_dir(dir)?.next().is_some()
                    && (*kind != Kind::Linux || existing(&dir.join("linux.sealed"))?.is_none()))
            {
                return Err("refusing to claim unrelated or replaced VM state".into());
            }
            record.remember(dir, *kind)?;
            record.intended.remove(dir);
        } else {
            record.intended.insert(dir.clone(), *kind);
        }
    }
    record.save(layout, &key)?;
    if spine
        .get::<BTreeSet<Sha256Digest>>(CONTROL, INPUTS)?
        .as_ref()
        != Some(&required)
    {
        spine.transact(|tx| tx.put(CONTROL, INPUTS, &required))?;
    }
    for (dir, kind) in dirs {
        if !record.intended.contains_key(&dir) {
            continue;
        }
        let mut builder = fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        if let Some(parent) = dir.parent() {
            fs::create_dir_all(parent)?;
        }
        builder.create(&dir)?;
        record.created.insert(dir.canonicalize()?);
        record.remember(&dir, kind)?;
        record.intended.remove(&dir);
        record.save(layout, &key)?;
    }
    Ok(Startup {
        layout: layout.clone(),
        ledger,
        spine,
        inputs,
    })
}

impl Startup {
    pub fn start(
        self,
        backend: Box<dyn ivm_proto::SandboxBackend>,
        config: &HostConfig,
    ) -> Result<crate::Service> {
        let connected = config.connect()?;
        // Do not let a concurrent rotation separate the signed file digest
        // from the actual bytes used by the recorder. As in prepare, egress
        // comes last, in service order (the common "net." prefix preserves it).
        let secrets: Vec<_> = connected
            .recording_secrets
            .iter()
            .chain(connected.egress.secrets())
            .collect();
        if self.inputs.len() != secrets.len() {
            return Err("redaction inputs changed during startup".into());
        }
        for ((path, digest), secret) in self.inputs.iter().zip(secrets) {
            let bytes = fs::read(path)?;
            if Sha256Digest::of(&bytes) != *digest
                || std::str::from_utf8(&bytes)?.trim().as_bytes() != secret.bytes()
            {
                return Err("redaction input changed during startup".into());
            }
        }
        let engine = Engine::with_spine(
            self.layout,
            backend.into(),
            self.ledger,
            connected,
            self.spine,
        )?;
        Ok(crate::Service::from_engine(engine))
    }
}

pub fn bound(engine: &Engine, socket: &Path) -> Result<()> {
    let key = engine.spine().sealer();
    let layout = engine.layout();
    let mut record = Runtime::load(layout, key.public_keys())?;
    if record.intended.remove(&std::path::absolute(socket)?) != Some(Kind::Socket) {
        return Err("missing socket intent".into());
    }
    record.remember(socket, Kind::Socket)?;
    record.save(layout, &key)
}

fn lock(path: &Path) -> Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    file.try_lock()
        .map_err(|e| format!("state in use, stop the daemon before removal ({e})"))?;
    Ok(file)
}

fn installed(prefix: &Path, layout: &Layout) -> Result<Vec<PathBuf>> {
    let mut files = vec![];
    let mut include = |base: &Path, relative: &str| -> Result<()> {
        let path = base.join(relative);
        if let Some(meta) = existing(&path)? {
            let parent = path.parent().ok_or("invalid installation path")?;
            if !parent.canonicalize()?.starts_with(base.canonicalize()?)
                || !(meta.is_file() || meta.is_symlink())
            {
                return Err("unexpected installation path".into());
            }
            files.push(path);
        }
        Ok(())
    };
    for path in [
        "bin/ivm",
        "bin/ivm-court",
        "Library/LaunchAgents/jp.incierge.ivm.plist",
        "ivm.plist",
    ] {
        include(prefix, path)?;
    }
    let upgrades = layout.upgrades();
    if let Some(meta) = existing(&upgrades)? {
        if !meta.is_dir() {
            return Err("invalid upgrade directory".into());
        }
        include(&upgrades, "current")?;
        for entry in fs::read_dir(&upgrades)? {
            let entry = entry?;
            let name = entry.file_name();
            if entry.file_type()?.is_dir() && name.to_string_lossy().parse::<Sha256Digest>().is_ok()
            {
                for binary in ["ivm", "ivm-court"] {
                    include(&entry.path(), binary)?;
                }
            }
        }
    }
    files.sort();
    Ok(files)
}

/// Validate the entire scope before removing anything. Keep the Spine and
/// worker locks through deletion. Never infer ownership from adjacent paths.
pub fn remove(prefix: Option<&Path>, ledger: &Path, confirm: bool, purge: bool) -> Result<Value> {
    remove_with_options(prefix, ledger, confirm, purge, None, false)
}

pub fn purge_data(ledger: &Path, state: Option<&Path>, allow_missing: bool) -> Result<Value> {
    remove_with_options(None, ledger, true, true, state, allow_missing)
}

type Identity = (u64, u64);

fn identity(path: &Path) -> io::Result<Option<Identity>> {
    Ok(existing(path)?.map(|m| (m.dev(), m.ino())))
}

// No paths supplied by the journal are ever used as deletion targets.
// Move the control tree last, then its partial contents need not be opened
// again (the writer lock or the signing key may already be gone).
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct PurgeIntent {
    ledger: Identity,
    control: Identity,
}

fn remove_with_options(
    prefix: Option<&Path>,
    ledger: &Path,
    confirm: bool,
    purge: bool,
    state: Option<&Path>,
    allow_missing: bool,
) -> Result<Value> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    let layout = Layout::beside(ledger);
    let marker = purge_marker(&layout);
    let retired = marker.with_extension("purging");
    let parent = marker.parent().ok_or("invalid ledger path")?;
    let mut locks = vec![];
    let mut sockets = vec![];
    let mut trees = vec![];
    let mut files = vec![];
    let mut empty_dirs = vec![];
    let mut fallback = None;
    let pending = if existing(&marker)?.is_some() {
        if !purge || !confirm {
            return Err("interrupted purge requires purge-data --confirm".into());
        }
        regular(&marker)?;
        let file = lock(&marker)?;
        let intent: PurgeIntent = serde_json::from_reader(&file)?;
        locks.push(file);
        Some(intent)
    } else {
        None
    };
    let has_ledger = existing(ledger)?.is_some();
    let has_control = existing(layout.dir())?.is_some();
    if let Some(intent) = &pending {
        if has_ledger && identity(ledger)? != Some(intent.ledger)
            || has_control && identity(layout.dir())? != Some(intent.control)
            || existing(&retired)?.is_some()
                && (has_control || identity(&retired)? != Some(intent.control))
            || !has_control && has_ledger && existing(&retired)?.is_none()
        {
            return Err("purge target changed since confirmation".into());
        }
    } else if purge && existing(&retired)?.is_some() {
        return Err("unexpected purge staging path".into());
    }
    if purge && has_ledger && !has_control && pending.is_none() && !allow_missing {
        return Err("missing control directory, supply --allow-missing-runtime".into());
    }
    if has_ledger {
        regular(ledger)?;
        WagLedger::open(ledger)?.head()?;
    }
    if let Some(meta) = existing(layout.dir())? {
        if !has_ledger || !meta.is_dir() || !fs::symlink_metadata(layout.spine())?.is_dir() {
            return Err("unrecognized control directory".into());
        }
        locks.push(lock(layout.dir())?);
        let writer = layout.spine().join("LOCK");
        regular(&writer)?;
        locks.push(lock(&writer)?);
        let key = layout.spine().join("signing.sealed");
        regular(&key)?;
        let mut runtime = Runtime::load(&layout, &Attestor::public_keys_of(&fs::read(key)?)?)?;
        if purge && existing(&layout.dir().join(RECORD))?.is_none() {
            if let Some(state) = state {
                // An explicit fallback still needs a recognizable worker store.
                if fs::symlink_metadata(state)?.is_symlink() {
                    return Err("invalid state directory".into());
                }
                if existing(&state.join("linux.sealed"))?.is_some() {
                    runtime.remember(state, Kind::Linux)?;
                } else {
                    for entry in fs::read_dir(state)? {
                        let entry = entry?;
                        let path = entry.path();
                        if !entry.file_type()?.is_dir()
                            || entry
                                .file_name()
                                .to_str()
                                .and_then(|n| n.strip_prefix("boot-"))
                                .and_then(|n| n.parse::<u64>().ok())
                                .is_none()
                            || !path.join("vms").is_dir()
                            || !(path.join("snapshots").is_dir() || path.join("parked").is_dir())
                        {
                            return Err("unrecognized VM state directory".into());
                        }
                        runtime.remember(&path, Kind::Boot)?;
                    }
                }
                fallback = Some(runtime.clone());
            } else if !allow_missing {
                return Err("missing local-runtime.json, supply --state-dir PATH or --allow-missing-runtime".into());
            }
        } else if state.is_some() && pending.is_none() {
            return Err("state override requires a missing runtime record".into());
        }
        // A crash between mkdir and the inode record can leave only an
        // empty directory. Never recursively delete an unbound intention.
        if purge {
            for (path, kind) in &runtime.intended {
                if let Some(meta) = existing(path)? {
                    if *kind == Kind::Socket {
                        if meta.file_type().is_socket()
                            && !runtime.paths.contains_key(&path.canonicalize()?)
                        {
                            sockets.push(path.clone());
                        }
                    } else if meta.is_dir() && fs::read_dir(path)?.next().is_none() {
                        empty_dirs.push(path.clone());
                    } else if !runtime.paths.contains_key(&path.canonicalize()?) {
                        return Err("unresolved startup path changed, refusing removal".into());
                    }
                }
            }
        }
        for (path, (kind, dev, ino)) in runtime.paths {
            if kind != Kind::Socket && !purge {
                continue;
            }
            let Some(meta) = existing(&path)? else {
                continue;
            };
            if (meta.dev(), meta.ino()) != (dev, ino) || path.canonicalize()? != path {
                return Err("managed runtime path changed, refusing removal".into());
            }
            if kind == Kind::Socket && meta.file_type().is_socket() {
                sockets.push(path);
            } else if kind != Kind::Socket && meta.is_dir() {
                locks.push(lock(&path)?);
                if kind == Kind::Linux {
                    let key = path.join("linux.sealed");
                    let has_key = existing(&key)?.is_some();
                    if has_key {
                        regular(&key)?;
                        Attestor::public_keys_of(&fs::read(&key)?)?;
                        files.push(key);
                    }
                    if runtime.created.contains(&path) {
                        empty_dirs.push(path.clone());
                    }
                    for name in ["workers", "snapshots", "quarantine"] {
                        let dir = path.join(name);
                        let Some(meta) = existing(&dir)? else {
                            continue;
                        };
                        if !has_key || !meta.is_dir() {
                            return Err("invalid worker store".into());
                        }
                        trees.push(dir);
                    }
                } else {
                    trees.push(path);
                }
            } else {
                return Err("managed runtime object changed type".into());
            }
        }
        if purge {
            for entry in fs::read_dir(layout.dir())? {
                let name = entry?.file_name();
                if !matches!(
                    name.to_str(),
                    Some("spine" | "cas" | "artifacts" | "operator.token" | "upgrades" | RECORD)
                ) {
                    return Err("unexpected entry in the control directory, refusing purge".into());
                }
            }
            trees.push(layout.dir().to_owned());
        }
    }
    if has_ledger {
        locks.push(lock(ledger)?);
    }
    if let Some(prefix) = prefix {
        files.extend(installed(prefix, &layout)?);
    }
    if purge && has_ledger {
        files.push(ledger.to_owned());
    }
    if confirm {
        if purge && has_control && pending.is_none() {
            let intent = PurgeIntent {
                ledger: identity(ledger)?.ok_or("missing ledger")?,
                control: identity(layout.dir())?.ok_or("missing control directory")?,
            };
            let mut file = tempfile::NamedTempFile::new_in(parent)?;
            serde_json::to_writer(&mut file, &intent)?;
            file.as_file().sync_all()?;
            file.as_file().try_lock()?;
            locks.push(file.persist_noclobber(&marker)?);
            sync_dir(parent)?;
        }
        if let Some(runtime) = fallback {
            let key = Attestor::open(&fs::read(layout.spine().join("signing.sealed"))?)?;
            runtime.save(&layout, &key)?;
        }
        for socket in &sockets {
            crate::server::remove_stale_socket(socket)?;
        }
        for tree in &trees {
            if tree != layout.dir() && existing(tree)?.is_some() {
                ivm_driver::tree::remove(tree)?;
                sync_dir(tree.parent().ok_or("invalid tree path")?)?;
            }
        }
        for file in &files {
            if file != ledger && existing(file)?.is_some() {
                fs::remove_file(file)?;
                sync_dir(file.parent().ok_or("invalid file path")?)?;
            }
        }
        for dir in &empty_dirs {
            if fs::read_dir(dir)?.next().is_none() {
                fs::remove_dir(dir)?;
            }
        }
        if purge {
            if has_control {
                renameat_with(CWD, layout.dir(), CWD, &retired, RenameFlags::NOREPLACE)?;
                sync_dir(parent)?;
            }
            if has_ledger {
                fs::remove_file(ledger)?;
                sync_dir(parent)?;
            }
            if has_control || pending.is_some() {
                if existing(&retired)?.is_some() {
                    ivm_driver::tree::remove(&retired)?;
                    sync_dir(parent)?;
                }
                fs::remove_file(&marker)?;
                sync_dir(parent)?;
            }
        }
    }
    Ok(
        json!({"dry_run":!confirm,"purge_data":purge,"files":files,"directories":trees,"sockets":sockets}),
    )
}

pub fn ensure_not_purging(layout: &Layout) -> Result<()> {
    if existing(&purge_marker(layout))?.is_some() {
        return Err("purge in progress, finish purge-data first".into());
    }
    Ok(())
}

fn purge_marker(layout: &Layout) -> PathBuf {
    let mut marker = layout.dir().as_os_str().to_owned();
    marker.push(".purge-intent");
    marker.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{
        engage_offline,
        model::{KILL_SWITCH, KillSwitch, stream::CONTROL},
    };

    #[test]
    fn first_start_keeps_an_offline_stop_but_requires_provenance_afterward() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("wag")).unwrap();
        let layout = Layout::beside(ledger.path());
        drop(Engine::open_spine(&layout, &ledger).unwrap());
        let stop = engage_offline(&layout, "maintenance").unwrap();
        let start = || {
            prepare(
                &layout,
                ledger.clone(),
                &dir.path().join("socket"),
                &dir.path().join("state"),
                true,
                &HostConfig::default(),
            )
        };
        let startup = start().unwrap();
        assert_eq!(
            startup
                .spine
                .get::<KillSwitch>(CONTROL, KILL_SWITCH)
                .unwrap(),
            Some(stop)
        );
        drop(startup);
        fs::remove_file(layout.dir().join(RECORD)).unwrap();
        assert!(
            matches!(start(), Err(e) if e.to_string() == "missing runtime provenance for existing history")
        );
    }

    #[test]
    fn restart_reconciles_an_already_created_linux_directory() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = WagLedger::create(dir.path().join("wag")).unwrap();
        let layout = Layout::beside(ledger.path());
        let state = dir.path().join("state");
        let spine = Engine::open_spine(&layout, &ledger).unwrap();
        let key = spine.sealer();
        let mut record = Runtime::load(&layout, key.public_keys()).unwrap();
        record.intended.insert(state.clone(), Kind::Linux);
        record.save(&layout, &key).unwrap();
        fs::create_dir(&state).unwrap();
        drop(spine);
        let _startup = prepare(
            &layout,
            ledger,
            &dir.path().join("socket"),
            &state,
            true,
            &HostConfig::default(),
        )
        .unwrap();
        let record = Runtime::load(&layout, key.public_keys()).unwrap();
        assert!(!record.intended.contains_key(&state));
        assert!(record.paths.contains_key(&state.canonicalize().unwrap()));
    }
}
