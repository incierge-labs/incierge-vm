// SPDX-License-Identifier: Apache-2.0
//! Machines that leave the process: into files, and to other processes. The guest
//! is the real kernel with 64 MiB of heap, so that copies would be noticed.

mod common;
#[path = "common/kernel_host.rs"]
mod kernel_host;

use std::fs::{self, OpenOptions};
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::path::Path;

use ivm_devices::agent;
use ivm_proto::BranchAuthority;
use ivm_vmm::{
    CheckpointFile, ChildVm, Error, PAGE_SIZE, RamExchange, VmCheckpoint, adopt, scrub, submit,
};

use common::exclusive;
use kernel_host::Host;

const HEAP: usize = 64 << 20;
const PAGES: usize = HEAP / PAGE_SIZE;

/// Run `test` with a machine that has booted and waits for its first command.
fn booted(test: impl FnOnce(&mut Host<'_>, ChildVm)) {
    let _guard = exclusive();
    kernel_host::booted(HEAP, test);
}

fn load(path: &Path) -> Result<VmCheckpoint, Error> {
    CheckpointFile::open(path)?.load()
}

#[test]
fn a_machine_goes_on_from_a_file_that_it_never_changes() {
    booted(|host, mut machine| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("machine");
        host.ok(&mut machine, &["keep", "state in RAM"]);
        let pages = PAGES.to_string();
        let empty = machine.resident_bytes().unwrap();
        host.ok(&mut machine, &["fill", &pages, "7"]);
        // Also what only the guest has written to.
        assert_eq!(machine.resident_bytes().unwrap() - empty, HEAP);
        let id = machine.checkpoint().unwrap().save(&path).unwrap();
        let on_disk = fs::read(&path).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o400
        );
        let identity = machine.identity().clone();
        // The original goes on, and is dropped. Neither is of any concern.
        host.ok(&mut machine, &["keep", "later"]);
        drop(machine);

        let file = CheckpointFile::open(&path).unwrap();
        assert_eq!(file.id(), id);
        let mut resumed = file.load().unwrap().thaw();
        // By name it is the same, but the file cannot know whether it was moved.
        assert_eq!(resumed.identity().vm(), identity.vm());
        assert_ne!(resumed.identity().execution(), identity.execution());
        assert_eq!(resumed.identity().authority(), BranchAuthority::Hypothesis);
        assert_eq!(resumed.private_bytes().unwrap(), 0, "nothing was copied");
        assert_eq!(host.ok(&mut resumed, &["recall"]), "state in RAM");
        // All of the heap was saved. Only the pages that the guest writes to are
        // copied, however large it is.
        assert_eq!(host.ok(&mut resumed, &["check", &pages, "7"]), "0\n");
        assert_eq!(host.exec(&mut resumed, &["check", "1", "8"]).0, Some(1));
        let before = resumed.private_bytes().unwrap();
        assert!(before < HEAP / 32, "{before}");
        host.ok(&mut resumed, &["fill", "100", "8"]);
        let written = resumed.private_bytes().unwrap() - before;
        assert_eq!(written, 100 * PAGE_SIZE);
        assert_eq!(host.ok(&mut resumed, &["check", "100", "8"]), "0\n");
        assert!(fs::read(&path).unwrap() == on_disk, "the file has changed");

        // Two machines from one file, or a branch of one, are independent.
        let mut second = file.load().unwrap().vm_fork(1).unwrap().remove(0);
        assert_eq!(second.identity().authority(), BranchAuthority::Hypothesis);
        assert_ne!(second.identity().vm(), identity.vm());
        assert_eq!(host.ok(&mut second, &["check", &pages, "7"]), "0\n");
        let mut branch = resumed.checkpoint().unwrap().vm_fork(1).unwrap().remove(0);
        host.ok(&mut branch, &["keep", "branch"]);
        assert_eq!(host.ok(&mut resumed, &["recall"]), "state in RAM");
    });
}

#[test]
fn ram_that_was_never_used_takes_no_space_in_files() {
    booted(|host, mut machine| {
        let dir = tempfile::tempdir().unwrap();
        let size = |machine: &ChildVm, name: &str| {
            let path = dir.path().join(name);
            machine.checkpoint().unwrap().save(&path).unwrap();
            let meta = fs::metadata(&path).unwrap();
            assert!(meta.len() > HEAP as u64);
            meta.blocks() * 512
        };
        let empty = size(&machine, "empty");
        assert!(empty < 2 << 20, "{empty}");
        host.ok(&mut machine, &["fill", "1024", "1"]);
        let filled = size(&machine, "filled");
        assert!(filled > 16 << 20 && filled < 20 << 20, "{filled}");
    });
}

#[test]
fn files_that_were_changed_are_refused() {
    booted(|host, mut machine| {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("original");
        host.ok(&mut machine, &["fill", "8", "3"]);
        machine.checkpoint().unwrap().save(&original).unwrap();
        load(&original).unwrap();

        let altered = |name: &str, alter: &dyn Fn(&fs::File, u64)| {
            let path = dir.path().join(name);
            fs::copy(&original, &path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            let len = file.metadata().unwrap().len();
            alter(&file, len);
            path
        };
        let flip = |file: &fs::File, at: u64| {
            let mut byte = [0];
            file.read_exact_at(&mut byte, at).unwrap();
            file.write_all_at(&[byte[0] ^ 1], at).unwrap();
        };
        // Copies are fine, so that is not what is refused below.
        load(&altered("same", &|_, _| {})).unwrap();
        type Alter<'a> = &'a dyn Fn(&fs::File, u64);
        let cases: [(&str, Alter<'_>); 8] = [
            ("magic", &|f, _| flip(f, 0)),
            ("version", &|f, _| flip(f, 7)),
            ("header length", &|f, _| flip(f, 15)),
            ("header", &|f, _| flip(f, 100)),
            ("last byte of zeroed RAM", &|f, len| flip(f, len - 1)),
            ("first page of RAM", &|f, _| flip(f, 2 * PAGE_SIZE as u64)),
            ("cut off", &|f, len| f.set_len(len - 1).unwrap()),
            ("appended", &|f, len| f.set_len(len + 1).unwrap()),
        ];
        for (what, alter) in cases {
            let result = load(&altered(what, alter));
            let refused = matches!(result, Err(Error::InvalidCheckpoint(_)));
            assert!(refused, "{what}: {:?}", result.err());
            // Also without a machine, for those that only keep it.
            let verified = CheckpointFile::open(&dir.path().join(what)).and_then(|f| f.verify());
            assert!(matches!(verified, Err(Error::InvalidCheckpoint(_))));
        }
        // A file that is damaged after it was opened, too.
        let path = altered("later", &|_, _| {});
        let opened = CheckpointFile::open(&path).unwrap();
        opened.load().unwrap();
        let file = OpenOptions::new().read(true).write(true).open(&path);
        flip(&file.unwrap(), 2 * PAGE_SIZE as u64);
        assert!(matches!(opened.load(), Err(Error::InvalidCheckpoint(_))));
        // Saving never replaces a file.
        let error = machine.checkpoint().unwrap().save(&original).unwrap_err();
        assert!(matches!(error, Error::File(_)), "{error}");
        load(&original).unwrap();
    });
}

#[test]
fn ram_is_handed_over_without_a_copy_and_only_to_whom_it_is_for() {
    booted(|host, mut machine| {
        let pages = PAGES.to_string();
        host.ok(&mut machine, &["fill", &pages, "5"]);
        let exchange = RamExchange::open().unwrap();
        let myself = std::process::id();
        let checkpoint = machine.checkpoint().unwrap();
        let ticket = exchange.offer(&checkpoint, &[myself]).unwrap();
        // What the original does later is not seen by those who come then.
        host.ok(&mut machine, &["fill", "10", "6"]);

        let adopted = adopt(&ticket).unwrap();
        let mut branches = adopted.vm_fork(2).unwrap();
        for branch in &mut branches {
            assert_eq!(branch.identity().authority(), BranchAuthority::Hypothesis);
            assert_eq!(branch.private_bytes().unwrap(), 0);
            assert_eq!(host.ok(branch, &["check", &pages, "5"]), "0\n");
            let private = branch.private_bytes().unwrap();
            assert!(private < HEAP / 32, "reading has copied {private} bytes");
        }
        host.ok(&mut branches[0], &["fill", "3", "9"]);
        assert_eq!(host.ok(&mut branches[1], &["check", &pages, "5"]), "0\n");
        assert_eq!(host.ok(&mut machine, &["check", "10", "6"]), "0\n");

        // Process 1 exists, and is somebody else.
        let foreign = exchange.offer(&checkpoint, &[1]).unwrap();
        assert!(matches!(adopt(&foreign), Err(Error::NotOffered)));
        adopt(&ticket).unwrap();
        exchange.withdraw(ticket.id());
        assert!(matches!(adopt(&ticket), Err(Error::NotOffered)));
        // What was handed over stays.
        assert_eq!(host.ok(&mut branches[1], &["check", &pages, "5"]), "0\n");
        drop(exchange);
        assert!(matches!(adopt(&ticket), Err(Error::Mach { .. })));
    });
}

#[test]
fn machines_from_files_can_be_handed_over_and_saved_again() {
    booted(|host, mut machine| {
        let dir = tempfile::tempdir().unwrap();
        let (first, second) = (dir.path().join("1"), dir.path().join("2"));
        host.ok(&mut machine, &["fill", "100", "1"]);
        machine.checkpoint().unwrap().save(&first).unwrap();
        let mut resumed = load(&first).unwrap().thaw();
        host.ok(&mut resumed, &["fill", "50", "2"]);
        fs::remove_file(&first).unwrap();

        let exchange = RamExchange::open().unwrap();
        let checkpoint = resumed.checkpoint().unwrap();
        let ticket = exchange.offer(&checkpoint, &[std::process::id()]).unwrap();
        let mut adopted = adopt(&ticket).unwrap().vm_fork(1).unwrap().remove(0);
        assert_eq!(host.ok(&mut adopted, &["check", "50", "2"]), "0\n");
        // The other pages still come from the first file.
        assert_eq!(host.exec(&mut adopted, &["check", "100", "2"]).1, "400\n");

        adopted.checkpoint().unwrap().save(&second).unwrap();
        let mut last = load(&second).unwrap().thaw();
        assert_eq!(host.exec(&mut last, &["check", "100", "2"]).1, "400\n");
    });
}

#[test]
fn secrets_of_the_last_command_are_not_saved() {
    booted(|host, mut machine| {
        let dir = tempfile::tempdir().unwrap();
        let secret = "mock_token_that_must_not_be_kept";
        let env = [format!("TOKEN={secret}")];
        submit(&mut machine, &agent::encode(&["echo", "x"], &env).unwrap()).unwrap();
        assert_eq!(host.go(&mut machine).0, Some(0));
        let saved = |machine: &ChildVm, name: &str| {
            let path = dir.path().join(name);
            machine.checkpoint().unwrap().save(&path).unwrap();
            let bytes = fs::read(&path).unwrap();
            bytes.windows(secret.len()).any(|w| w == secret.as_bytes())
        };
        // Otherwise it would be there, so this looks in the right place.
        assert!(saved(&machine, "before"));
        scrub(&mut machine).unwrap();
        assert!(!saved(&machine, "after"));
        assert_eq!(
            host.ok(&mut machine, &["echo", "still works"]),
            "still works\n"
        );
    });
}

#[test]
fn sparse_save_and_compaction_leave_untouched_ram_unallocated() {
    use ivm_vmm::{Perms, Vcpu, Vm};

    let _guard = exclusive();
    const RAM: usize = 128 << 20;
    const WRITTEN: usize = 4 << 20;
    const LIMIT: usize = 16 << 20;
    let footprint = || {
        let mut info = std::mem::MaybeUninit::<libc::rusage_info_v0>::uninit();
        // SAFETY: the buffer matches RUSAGE_INFO_V0 and is used only on success.
        unsafe {
            let pid = std::process::id() as libc::pid_t;
            assert_eq!(
                libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V0, info.as_mut_ptr().cast()),
                0
            );
            info.assume_init().ri_phys_footprint
        }
    };
    let dir = tempfile::tempdir().unwrap();
    let mut vm = Vm::new().unwrap();
    vm.map_ram(common::RAM, RAM, Perms::RW).unwrap();
    let data: Vec<_> = (0..WRITTEN).map(|n| (n % 251 + 1) as u8).collect();
    vm.write(common::RAM, &data).unwrap();
    let vcpu = Vcpu::new(&vm, common::RAM, common::STACK_TOP).unwrap();
    let mut saved = vcpu.checkpoint().unwrap();
    let initial = saved.resident_bytes().unwrap();
    assert_eq!(initial, WRITTEN);
    let baseline = footprint();
    let path = dir.path().join("sparse");
    let id = saved.save(&path).unwrap();
    assert!(saved.resident_bytes().unwrap() < initial + LIMIT);
    let after_save = footprint().saturating_sub(baseline);
    assert!(
        after_save < LIMIT as u64,
        "save grew footprint by {after_save} bytes"
    );
    let before = saved.vm_fork(1).unwrap().remove(0);
    saved.compact().unwrap();
    assert!(before.resident_bytes().unwrap() < initial + LIMIT);
    let after_compact = footprint().saturating_sub(baseline);
    assert!(
        after_compact < LIMIT as u64,
        "save and compact grew footprint by {after_compact} bytes"
    );
    assert_eq!(saved.resident_bytes().unwrap(), WRITTEN);
    assert_eq!(saved.save(&dir.path().join("flat")).unwrap(), id);
    let mut restored = load(&path).unwrap();
    restored.compact().unwrap();
    assert_eq!(restored.resident_bytes().unwrap(), WRITTEN);
    assert_eq!(restored.save(&dir.path().join("restored")).unwrap(), id);
    let mut bytes = vec![0; WRITTEN];
    for offset in (0..RAM).step_by(WRITTEN) {
        restored
            .read(common::RAM + offset as u64, &mut bytes)
            .unwrap();
        if offset == 0 {
            assert_eq!(bytes, data);
        } else {
            assert!(bytes.iter().all(|&b| b == 0));
        }
    }
    // Control: reading the entire anonymous mapping materializes the holes.
    assert!(restored.resident_bytes().unwrap() >= initial + LIMIT);
}
