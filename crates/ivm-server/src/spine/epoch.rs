// SPDX-License-Identifier: Apache-2.0
//! Explicit writer generations and isolated restore verification.
use std::path::Path;
use std::time::Instant;

use ivm_proto::{LedgerHead, Sha256Digest, WagLedger};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{Result, Spine, Tx, Unmeasurable, backup, cold, verify_index};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EpochReceipt {
    pub epoch: u64,
    pub prev_epoch_tail: Sha256Digest,
    pub head: LedgerHead,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RestoreDrillReceipt {
    pub status: String,
    /// Signed records, including the initial checkpoint at sequence zero.
    pub verified_transactions: u64,
    pub verified_epochs: u64,
    pub verified_blobs: u64,
    pub rto_ms: u64,
    pub head_digest: Sha256Digest,
}

/// An outer log signature alone cannot establish that a stored verdict or
/// receipt was sealed by the host that recorded it.
pub(super) fn check_sealed_row(key: &ivm_attest::PublicKeys, put: &cold::Put) -> Result<()> {
    use crate::engine::model::{ExperienceRow, stream};
    use ivm_proto::{
        Receipt, Sealed,
        experience::{RECEIPT_DOMAIN, SEAL_DOMAIN},
    };
    let (domain, digest, seal) = match put.stream.as_str() {
        stream::EXPERIENCE => {
            let row: ExperienceRow = super::decode(&put.stream, &put.key, &put.body)?;
            (SEAL_DOMAIN, row.sealed.value.id(), row.sealed.seal)
        }
        stream::RECEIPT => {
            let row: Sealed<Receipt> = super::decode(&put.stream, &put.key, &put.body)?;
            (RECEIPT_DOMAIN, row.value.id(), row.seal)
        }
        _ => return Ok(()),
    };
    key.verify(domain, &digest, &seal.0)
        .map_err(|e| Unmeasurable(e.to_string()))
}

impl Spine {
    pub fn epoch(&self) -> u64 {
        self.lock().cold.epoch()
    }

    /// Compare under the same writer lock that protects the append. Use for
    /// work prepared outside the transaction (including after a restart).
    pub fn transact_at_epoch<T>(
        &self,
        expected: u64,
        f: impl FnOnce(&mut Tx<'_>) -> Result<T>,
    ) -> Result<T> {
        self.transact(|tx| {
            if expected != tx.epoch {
                return Err(Unmeasurable("stale Spine epoch".into()));
            }
            f(tx)
        })
    }

    /// The signed segment start is the single publication point for both
    /// the carried state and the changes to outstanding execution rights.
    pub fn continue_as_new_epoch(&self) -> Result<EpochReceipt> {
        self.rollover(None)
    }

    pub(crate) fn rollover(&self, ledger: Option<&WagLedger>) -> Result<EpochReceipt> {
        let mut inner = self.lock();
        let mut tx = inner.transaction()?;
        let prev_epoch_tail = tx.head.hash;
        crate::engine::fence_epoch(&mut tx, ledger).map_err(|e| Unmeasurable(e.to_string()))?;
        tx.changed.flights.checked()?;
        let changes = tx.puts;
        inner.checkpoint(Some(changes))?;
        Ok(EpochReceipt {
            epoch: inner.cold.epoch(),
            prev_epoch_tail,
            head: inner.cold.head(),
        })
    }

    // Both copies contain host-only records. Keep them under the control
    // directory hidden from directory workers, outside the live log tree.
    fn drill_stage(&self, prefix: &str) -> Result<tempfile::TempDir> {
        let control = self
            .dir()
            .parent()
            .ok_or_else(|| Unmeasurable::at(self.dir(), "missing control directory"))?;
        tempfile::Builder::new()
            .prefix(prefix)
            .tempdir_in(control)
            .map_err(|e| Unmeasurable::at(control, e))
    }

    /// Capture a consistent, signed backup. No live directory is replaced,
    /// and no VM, external operation or grant is resumed during the drill.
    pub fn restore_drill(
        &self,
        ledger: &WagLedger,
        artifacts: &Path,
    ) -> Result<RestoreDrillReceipt> {
        let temp = self.drill_stage(".ivm-drill-")?;
        let source = temp.path().join("backup");
        backup::create(self, ledger, artifacts, &source)?;
        self.restore_drill_from(&source)
    }

    /// Exercise a supplied backup against this Spine's trust root. Compare
    /// with the state at capture, even if the live writer has advanced.
    pub fn restore_drill_from(&self, source: &Path) -> Result<RestoreDrillReceipt> {
        let started = Instant::now();
        let root = self.frozen(|_, _| cold::root(self.dir()))?;
        let temp = self.drill_stage(".ivm-replay-")?;
        let dir = temp.path().join(backup::SPINE);
        let ledger = temp.path().join(backup::LEDGER);
        let manifest = backup::copy_out(
            source,
            root,
            backup::Keys::Same,
            &dir,
            &temp.path().join(backup::ARTIFACTS),
            &ledger,
        )?;
        if !manifest.complete {
            return Err(Unmeasurable(
                "restore drill requires every pinned blob".into(),
            ));
        }
        let restored = Spine::open(&dir)?;
        let head = verify_index(&dir)?;
        crate::engine::check_rows(&restored).map_err(|e| Unmeasurable(e.to_string()))?;
        use crate::engine::model::{Submission, stream};
        for submission in restored.list::<Submission>(stream::SUBMISSION)? {
            if let Some(id) = submission.evidence.strip_prefix("court:") {
                let digest = id
                    .parse::<Sha256Digest>()
                    .map_err(|_| Unmeasurable("invalid Court digest".into()))?;
                let path = temp.path().join(backup::ARTIFACTS).join(digest.to_string());
                let bytes = std::fs::read(&path).map_err(|e| Unmeasurable::at(&path, e))?;
                crate::lifecycle::verify_court_archive(&bytes)
                    .map_err(|e| Unmeasurable::at(&path, e))?;
            }
        }
        let wag = WagLedger::open(ledger)
            .and_then(|l| l.head())
            .map_err(|e| Unmeasurable(e.to_string()))?;
        if cold::verify_history_with(&dir, check_sealed_row)?.0 != head
            || head != manifest.spine_head
            || restored.state_digest() != manifest.state_sha256
            || wag != manifest.ledger_head
        {
            return Err(Unmeasurable(
                "restored state differs from the signed checkpoint".into(),
            ));
        }
        Ok(RestoreDrillReceipt {
            status: "Verified".into(),
            verified_transactions: head
                .seq
                .checked_add(1)
                .ok_or_else(|| Unmeasurable("invalid record count".into()))?,
            verified_epochs: restored.epoch(),
            verified_blobs: manifest
                .files
                .keys()
                .filter(|n| n.starts_with("cas/blobs/"))
                .count() as u64,
            rto_ms: started.elapsed().as_millis() as u64,
            head_digest: head.hash,
        })
    }
}

#[test]
fn restore_drill_stages_are_hidden_from_directory_workers() {
    use crate::process::{Confinement, run};
    use std::{fs, time::Duration};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let control = root.join("control");
    let state = root.join("state");
    let workspace = state.join("worker");
    fs::create_dir(&control).unwrap();
    fs::create_dir_all(&workspace).unwrap();
    let spine = Spine::create(control.join("spine")).unwrap();
    let confinement = Confinement {
        state_root: &state,
        hidden: &control,
        workspace: &workspace,
        ledger: &root.join("ledger"),
    };
    let read = |path: &Path| {
        fs::write(path, b"record").unwrap();
        let argv = ["/bin/cat".into(), path.to_str().unwrap().into()];
        let result = run(
            &confinement,
            &argv,
            &Default::default(),
            Duration::from_secs(10),
            || false,
        )
        .unwrap();
        (result.exit_code, result.stdout.bytes)
    };
    assert_eq!(read(&root.join("public")), (Some(0), b"record".to_vec()));
    for prefix in [".ivm-drill-", ".ivm-replay-"] {
        let stage = spine.drill_stage(prefix).unwrap();
        assert_eq!(stage.path().parent(), Some(control.as_path()));
        assert_eq!(read(&stage.path().join("copy")), (Some(1), Vec::new()));
    }
}
