// SPDX-License-Identifier: Apache-2.0
//! The system call interface of the guest OS, version [`VERSION`]. It is not that of
//! Linux: `docs/M15.md` has the table of what exists and what does not.
//!
//! A program executes `SVC #0` with the number of the call in `X8` and up to six
//! arguments in `X0` to `X5`. The result is in `X0`, and, for a few calls, a second one in
//! `X1`. A negative result is an [`Error`]. All other registers keep their values.
//!
//! A program starts with the address of its arguments in `X0`, their length in `X1`, and a
//! stack. Arguments are a block of bytes; by convention, strings that each end with a zero.
//!
//! Executables are static ELF64 files for ARM64 with a note that names this ABI, see
//! [`crate::elf`].

pub const VERSION: u64 = 1;
pub const PAGE: usize = 4096;

/// Addresses that a program can have something at. The first pages are never mapped, so
/// that null pointers fault.
pub const USER_START: u64 = 0x1_0000;
pub const USER_END: u64 = 0x0000_8000_0000_0000;
/// Where [`MEM_MAP`] puts things.
pub const MAP_START: u64 = 0x0000_1000_0000_0000;
pub const MAP_END: u64 = 0x0000_2000_0000_0000;
/// The first address after the stack. The page of the arguments is right behind it.
pub const STACK_TOP: u64 = 0x0000_7fff_fff0_0000;
/// The page below it is not mapped.
pub const STACK_SIZE: usize = 256 << 10;
pub const ARGS: u64 = STACK_TOP + PAGE as u64;
pub const MAX_ARGS: usize = PAGE;

/// Returns [`VERSION`], and in `X1` the size of a page.
pub const ABI_INFO: u64 = 0;
/// `(code)`. Does not return. All children end, too.
pub const EXIT: u64 = 1;
/// `(address of a Spawn)`. Returns the ID of the new process.
pub const SPAWN: u64 = 2;
/// `(process or 0, address of an Ended or 0, 1 to not wait)`. Waits until a child, or that
/// one, has ended. Returns its ID, or 0 if it was not to wait.
pub const WAIT: u64 = 3;
/// `(child)`. End it, and all of its children.
pub const KILL: u64 = 4;
/// `(child)`. It does not run any more until it is resumed.
pub const SUSPEND: u64 = 5;
/// `(child)`.
pub const RESUME: u64 = 6;
/// Let others run.
pub const YIELD: u64 = 7;
/// `(nanoseconds)`.
pub const SLEEP: u64 = 8;
/// Returns the ID of the process, and in `X1` that of its parent.
pub const GETPID: u64 = 9;

/// `(length, protection)`. Returns the address of new pages, which are zero.
pub const MEM_MAP: u64 = 10;
/// `(address, length)`, of whole pages that [`MEM_MAP`] has returned.
pub const MEM_UNMAP: u64 = 11;
/// `(address, length, protection)`, for the same.
pub const MEM_PROTECT: u64 = 12;

/// `(path, length, flags)`. Returns a descriptor.
pub const OPEN: u64 = 16;
/// `(descriptor)`.
pub const CLOSE: u64 = 17;
/// `(descriptor, buffer, length)`. Returns how much was read, 0 at the end.
pub const READ: u64 = 18;
/// `(descriptor, buffer, length)`. Returns how much was written.
pub const WRITE: u64 = 19;
/// `(descriptor, offset from the start)`.
pub const SEEK: u64 = 20;
/// `(descriptor)`. Returns once everything that was changed before is on the disk.
pub const FSYNC: u64 = 21;
/// `(descriptor, length)`.
pub const TRUNCATE: u64 = 22;
/// `(path, length)`. Remove a file or an empty directory.
pub const UNLINK: u64 = 23;
/// `(path, length)`.
pub const MKDIR: u64 = 24;
/// `(old, length, new, length)`. Replaces a file that is there, as a whole.
pub const RENAME: u64 = 25;
/// `(path, length, address of a Stat)`.
pub const STAT: u64 = 26;
/// `(descriptor of a directory, buffer, length)`. Fills it with [`Entry`]s, and returns
/// how many. 0 at the end.
pub const READDIR: u64 = 27;

/// `(process, buffer, length)`. Send a message to a parent, child or sibling.
pub const IPC_SEND: u64 = 32;
/// `(buffer, length, nanoseconds to wait)`. Returns the length of the message, and in `X1`
/// who has sent it.
pub const IPC_RECEIVE: u64 = 33;

/// `(address of a DeviceCall)`. Ask a device of the host. Returns the length of the answer.
/// If the host refuses, the error is [`Error::Refused`], `X1` is the code of the refusal,
/// and the answer is the reason.
pub const DEVICE_CALL: u64 = 40;
/// `(descriptor, media type, length, address of 32 bytes)`. Have the host store the contents
/// of a file. Returns their length, and their SHA-256 in the bytes.
pub const BLOB_PUT: u64 = 41;
/// `(address of the SHA-256, descriptor)`. Write contents that the host has to a file.
/// Returns their length. After an error, a part of them may be in the file, unless it is
/// [`Error::NoEvidence`]. If the log is full only after the first part, it is [`Error::Io`].
pub const BLOB_GET: u64 = 42;

/// `(0 or a child, address of a Usage)`.
pub const RESOURCE_QUERY: u64 = 48;
/// Returns nanoseconds since the boot, and in `X1` since 1970, or 0 if nobody knows.
pub const CLOCK: u64 = 49;
/// `(buffer, length)`, at most 256 bytes.
pub const RANDOM: u64 = 50;

/// `(buffer, length)`, of [`MAX_IDENTITY`] bytes at least. The name of the execution that the
/// machine is on, which the host knows it by. Returns its length, and in `X1` the epoch.
/// Both can change at any time: a copy of the machine is another execution.
pub const IDENTITY: u64 = 51;
pub const MAX_IDENTITY: usize = 128;

/// Wait for ever.
pub const FOREVER: u64 = u64::MAX;

macro_rules! errors {
    ($($(#[$doc:meta])* $name:ident = $code:literal,)+) => {
        /// Why a call has failed. The result is the negative number.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(i64)]
        pub enum Error {
            $($(#[$doc])* $name = $code,)+
        }

        impl Error {
            pub const ALL: &[Self] = &[$(Self::$name,)+];
        }
    };
}

errors! {
    /// There is no such call.
    NoSuchCall = 1,
    /// An address that is not the caller's.
    BadAddress = 2,
    Invalid = 3,
    /// The process does not have this right, or it is outside of its workspace.
    Denied = 4,
    NotFound = 5,
    Exists = 6,
    /// The quota for memory, storage or processes does not permit this.
    Quota = 7,
    /// There is no memory left, whatever the quota.
    NoMemory = 8,
    /// The disk is full.
    NoSpace = 9,
    BadDescriptor = 10,
    /// There are too many descriptors, messages or processes.
    TooMany = 11,
    NotDirectory = 12,
    IsDirectory = 13,
    NotEmpty = 14,
    /// Somebody has it open.
    Busy = 15,
    /// The disk has failed or contradicts itself. Nothing can be written any more.
    Io = 16,
    /// This is no executable for this ABI.
    NotExecutable = 17,
    /// The process has no such child.
    NoChild = 18,
    TimedOut = 19,
    /// The host has refused.
    Refused = 20,
    /// There is no such device.
    NoDevice = 21,
    TooLong = 22,
    /// The event could not be logged, so it did not happen.
    NoEvidence = 23,
}

impl Error {
    pub fn from_result(result: i64) -> Option<Self> {
        // The lowest number has no positive one, and is no error of ours.
        let code = result.checked_neg()?;
        Self::ALL.iter().copied().find(|&e| e as i64 == code)
    }
}

pub mod prot {
    //! There is nothing that would permit both writing and executing.
    pub const READ: u64 = 1;
    pub const READ_WRITE: u64 = 3;
}

pub mod open {
    pub const READ: u64 = 1;
    pub const WRITE: u64 = 2;
    pub const CREATE: u64 = 4;
    pub const TRUNCATE: u64 = 8;
    /// All writes go to the end.
    pub const APPEND: u64 = 16;
    pub const ALL: u64 = 31;
}

pub mod rights {
    //! What a process may do. A child gets no right that its parent does not have.
    /// Start processes.
    pub const SPAWN: u64 = 1;
    /// Change files in the workspace. Without it, they can be read.
    pub const WRITE: u64 = 1 << 1;
    pub const IPC: u64 = 1 << 2;
    /// See the purpose, the state, and the budget.
    pub const OBSERVE: u64 = 1 << 3;
    /// Use tools of the host, as far as its grant permits.
    pub const CAPABILITY: u64 = 1 << 4;
    /// Have the host store contents, and hand in evidence.
    pub const EVIDENCE: u64 = 1 << 5;
    /// Submit candidates, ask for verdicts, and commit.
    pub const DONE_GATE: u64 = 1 << 6;
    /// Read files in the workspace.
    pub const READ: u64 = 1 << 7;
    pub const ALL: u64 = 0xff;
}

/// Things that programs and the kernel exchange in memory. All of them are little endian
/// 64-bit words.
macro_rules! record {
    ($(#[$doc:meta])* $name:ident { $($(#[$field_doc:meta])* $field:ident,)+ }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        #[repr(C)]
        pub struct $name {
            $($(#[$field_doc])* pub $field: u64,)+
        }

        impl $name {
            pub const WORDS: usize = [$(stringify!($field),)+].len();
            pub const LEN: usize = 8 * Self::WORDS;

            pub fn encode(&self) -> [u8; Self::LEN] {
                let mut bytes = [0; Self::LEN];
                let words = [$(self.$field,)+];
                for (bytes, word) in bytes.as_chunks_mut().0.iter_mut().zip(words) {
                    *bytes = word.to_le_bytes();
                }
                bytes
            }

            pub fn decode(bytes: &[u8; Self::LEN]) -> Self {
                let mut words = bytes.as_chunks().0.iter().map(|&b| u64::from_le_bytes(b));
                Self {
                    $($field: words.next().unwrap_or(0),)+
                }
            }
        }
    };
}

record! {
    /// What a process and all of its children may use in total. What a child may use is
    /// taken from its parent until it has ended.
    Quota {
        cpu_ns,
        /// With page tables.
        memory_bytes,
        /// By how much the process may make files grow.
        storage_bytes,
        /// How many children there can be at a time, with theirs.
        processes,
    }
}

record! {
    Spawn {
        path,
        path_len,
        args,
        args_len,
        /// The only directory that the child can use, inside of that of its parent. An
        /// empty path stands for the same one.
        workspace,
        workspace_len,
        rights,
        cpu_ns,
        memory_bytes,
        storage_bytes,
        processes,
        /// Descriptors of the parent, which become 0 and 1 of the child. [`CONSOLE`]
        /// stands for the console.
        stdin,
        stdout,
    }
}

/// Instead of a descriptor in [`Spawn`].
pub const CONSOLE: u64 = u64::MAX;

impl Spawn {
    pub fn quota(&self) -> Quota {
        Quota {
            cpu_ns: self.cpu_ns,
            memory_bytes: self.memory_bytes,
            storage_bytes: self.storage_bytes,
            processes: self.processes,
        }
    }
}

record! {
    /// How a process has ended, and what it has used.
    Ended {
        /// See [`Reason`].
        reason,
        /// The exit code, the exception class, or the resource.
        code,
        /// The address that the fault was about.
        address,
        /// Of the instruction.
        pc,
        cpu_ns,
        peak_memory_bytes,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Reason {
    /// It has called [`EXIT`].
    Exited = 0,
    /// It has done something that the CPU refuses.
    Fault = 1,
    Killed = 2,
    /// It has used up its CPU time.
    OverQuota = 3,
}

record! {
    Usage {
        cpu_ns,
        cpu_limit_ns,
        memory_bytes,
        memory_limit_bytes,
        /// Bytes that files have grown by. As a signed number: they can also shrink.
        storage_bytes,
        storage_limit_bytes,
        processes,
        processes_limit,
        rights,
        /// How often the timer has taken the CPU away from it.
        preemptions,
        calls,
    }
}

record! {
    Stat {
        /// 1 for files and 2 for directories.
        kind,
        size,
        /// Whether it is one of the files that the host has started the OS with, which
        /// nobody can change.
        is_sealed,
    }
}

/// Of a directory: its name, filled up with zeros. The first byte is the length.
pub const ENTRY_LEN: usize = 64;
pub type Entry = [u8; ENTRY_LEN];
pub const MAX_NAME: usize = 59;
pub const MAX_PATH: usize = 256;
pub const MAX_MESSAGE: usize = 256;

record! {
    DeviceCall {
        /// Numbers of the device and of the function, as in `ivm_proto::bus`.
        device,
        function,
        /// For tools of the host: the name.
        name,
        name_len,
        body,
        body_len,
        answer,
        answer_len,
        /// For tools of the host: the class of effect that the caller knows of.
        class,
    }
}
/// The longest body of a [`DEVICE_CALL`].
pub const MAX_BODY: usize = 2048;
/// The longest contents for the host to store.
pub const MAX_BLOB: usize = 1 << 20;
