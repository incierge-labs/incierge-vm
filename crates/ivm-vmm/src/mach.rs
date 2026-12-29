// SPDX-License-Identifier: Apache-2.0
//! Bindings to the parts of Mach that share memory between processes, from
//! `<mach/mach_vm.h>`, `<mach/message.h>` and `<servers/bootstrap.h>`.
#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_void};
use std::fs::File;
use std::io;
use std::ptr;

use ivm_proto::Sha256Digest;
use rustix::mm::{MapFlags, ProtFlags, mmap};

use crate::error::{Error, Result};
use crate::memory::PAGE_SIZE;
use crate::sys;

type Port = u32;

const VM_PROT_READ: i32 = 1;
const VM_PROT_WRITE: i32 = 2;
/// Make a private copy if the mapping itself may not be written to.
const VM_PROT_COPY: i32 = 0x10;
const VM_FLAGS_ANYWHERE: i32 = 1;
const VM_INHERIT_NONE: u32 = 2;
/// The page is not shared with any other mapping any more.
const VM_PAGE_QUERY_PAGE_COPIED: i32 = 0x20;
const VM_PAGE_QUERY_PAGE_PRESENT: i32 = 0x1;
/// It is in the compressor, or in the swap file.
const VM_PAGE_QUERY_PAGE_PAGED_OUT: i32 = 0x10;

const MACH_PORT_RIGHT_RECEIVE: u32 = 1;
const MACH_MSG_TYPE_MOVE_SEND_ONCE: u32 = 18;
const MACH_MSG_TYPE_COPY_SEND: u32 = 19;
const MACH_MSG_TYPE_MAKE_SEND: u32 = 20;
const MACH_MSG_TYPE_MAKE_SEND_ONCE: u32 = 21;
/// What the kernel turns a send right into on arrival.
const MACH_MSG_TYPE_MOVE_SEND: u8 = 17;
const MACH_MSGH_BITS_COMPLEX: u32 = 0x8000_0000;
const MACH_SEND_MSG: i32 = 1;
const MACH_RCV_MSG: i32 = 2;
const MACH_SEND_TIMEOUT: i32 = 0x10;
const MACH_RCV_TIMEOUT: i32 = 0x100;
/// The message has arrived, but for some of its rights.
const MACH_RCV_BODY_ERROR: i32 = 0x1000_400c;
/// Bits that say more about an error with the header or the body.
const MACH_MSG_MASK: i32 = 0x3e00;
/// `MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT)`: who has sent it.
const MACH_RCV_TRAILER_AUDIT: i32 = 3 << 24;
/// Index of the process ID in an audit token.
const AUDIT_PID: usize = 5;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Header {
    bits: u32,
    size: u32,
    remote: Port,
    local: Port,
    voucher: Port,
    id: i32,
}

/// `mach_msg_port_descriptor_t`, whose last word is three bit fields.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PortDescriptor {
    name: Port,
    pad: u32,
    /// Bits 16 to 23 are the disposition, and 24 to 31 the type, which is zero.
    disposition: u32,
}

/// RAM regions that a machine can have, to be handed over in one message.
pub const MAX_ENTRIES: usize = 16;

/// What a process asks a [`Listener`] for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wanted {
    pub id: u64,
    /// Of the machine that the process takes this to be the RAM of.
    pub machine: Sha256Digest,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Request {
    header: Header,
    /// [`Wanted::id`], as two words, for a layout without padding.
    id: [u32; 2],
    /// [`Wanted::machine`].
    machine: [u8; 32],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RequestBuffer {
    request: Request,
    /// `mach_msg_audit_trailer_t`: type, size, seqno, sender and the audit token.
    trailer: [u32; 5 + 8],
    slack: [u32; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Reply {
    header: Header,
    count: u32,
    ports: [PortDescriptor; MAX_ENTRIES],
    /// The kernel appends a trailer.
    slack: [u32; 24],
}

const REPLY_FIXED: usize = size_of::<Header>() + size_of::<u32>();

unsafe extern "C" {
    safe static mach_task_self_: Port;
    safe static bootstrap_port: Port;

    fn mach_error_string(code: i32) -> *const c_char;
    fn bootstrap_check_in(bootstrap: Port, name: *const c_char, service: *mut Port) -> i32;
    fn bootstrap_look_up(bootstrap: Port, name: *const c_char, service: *mut Port) -> i32;
    fn mach_port_allocate(task: Port, right: u32, name: *mut Port) -> i32;
    fn mach_port_deallocate(task: Port, name: Port) -> i32;
    fn mach_port_mod_refs(task: Port, name: Port, right: u32, delta: i32) -> i32;
    fn mach_msg(
        message: *mut Header,
        option: i32,
        send_size: u32,
        receive_limit: u32,
        receive: Port,
        timeout_ms: u32,
        notify: Port,
    ) -> i32;
    fn mach_msg_destroy(message: *mut Header);
    fn mach_make_memory_entry_64(
        task: Port,
        size: *mut u64,
        offset: u64,
        permission: i32,
        entry: *mut Port,
        parent: Port,
    ) -> i32;
    fn mach_vm_map(
        task: Port,
        address: *mut u64,
        size: u64,
        mask: u64,
        flags: i32,
        object: Port,
        offset: u64,
        copy: u32,
        current: i32,
        maximum: i32,
        inheritance: u32,
    ) -> i32;
    fn mach_vm_protect(task: Port, address: u64, size: u64, set_maximum: u32, new: i32) -> i32;
    fn mach_vm_deallocate(task: Port, address: u64, size: u64) -> i32;
    fn mach_vm_region(
        task: Port,
        address: *mut u64,
        size: *mut u64,
        flavor: i32,
        info: *mut c_void,
        words: *mut u32,
        object: *mut Port,
    ) -> i32;
    fn mach_vm_page_range_query(
        task: Port,
        address: u64,
        size: u64,
        dispositions: u64,
        count: *mut u64,
    ) -> i32;
    fn mach_vm_page_info(
        task: Port,
        address: u64,
        flavor: i32,
        info: *mut c_void,
        words: *mut u32,
    ) -> i32;
}

/// What the system says about an error code.
pub fn describe(code: i32) -> String {
    // SAFETY: this returns a static string for every code.
    let text = unsafe { CStr::from_ptr(mach_error_string(code)) };
    text.to_string_lossy().into_owned()
}

fn check(call: &'static str, code: i32) -> Result<()> {
    match code {
        0 => Ok(()),
        code => Err(Error::Mach { call, code }),
    }
}

/// A send right.
struct SendRight(Port);

impl Drop for SendRight {
    fn drop(&mut self) {
        // SAFETY: this gives up the one reference that this owns.
        unsafe { mach_port_deallocate(mach_task_self_, self.0) };
    }
}

/// Give up everything that a message has brought into this process: the rights in
/// its header, and those and the memory that its descriptors name.
///
/// # Safety
/// `message` must be the start of a buffer with a whole message as the kernel has
/// left it there, or one that was built for sending. None of the rights that the
/// message has moved to this process may be used, or given up, again.
unsafe fn destroy_message(message: *mut Header) {
    // SAFETY: the kernel has checked that the descriptors are within the message.
    unsafe { mach_msg_destroy(message) }
}

/// Clean up after `mach_msg` could not send a message. If that was because of the
/// timeout, the kernel has given all rights in it back, as if it had been received.
///
/// # Safety
/// As for [`destroy_message`].
unsafe fn destroy_unsent(message: *mut Header) {
    // SAFETY: the caller vouches for the message.
    unsafe {
        let Header { bits, local, .. } = *message;
        // Only this one is not covered: messages that arrive have none.
        if bits >> 8 & 0x1f == MACH_MSG_TYPE_MOVE_SEND_ONCE && local != 0 {
            mach_port_deallocate(mach_task_self_, local);
        }
        destroy_message(message);
    }
}

/// A port that this process receives messages on.
struct ReceiveRight(Port);

impl Drop for ReceiveRight {
    fn drop(&mut self) {
        // SAFETY: this destroys the port, which nothing refers to any more.
        unsafe { mach_port_mod_refs(mach_task_self_, self.0, MACH_PORT_RIGHT_RECEIVE, -1) };
    }
}

/// A right to map memory of some process, wherever it is held, for reading.
pub struct MemoryEntry(SendRight);

impl MemoryEntry {
    /// Returns `None` for memory that consists of several objects, each of which would
    /// need an entry.
    ///
    /// # Safety
    /// `address` must be page-aligned, and the `len` bytes there mapped. Nobody
    /// may write to them any more, as whoever maps the entry relies on that.
    pub unsafe fn new(address: *const c_void, len: usize) -> Result<Option<Self>> {
        let (mut size, mut entry) = (len as u64, 0);
        // SAFETY: the kernel only takes references to the pages.
        check("mach_make_memory_entry_64", unsafe {
            mach_make_memory_entry_64(
                mach_task_self_,
                &mut size,
                address as u64,
                VM_PROT_READ,
                &mut entry,
                0,
            )
        })?;
        let entry = Self(SendRight(entry));
        Ok((size == len as u64).then_some(entry))
    }

    /// Map a private, writable copy at an address the kernel picks. The pages
    /// remain shared until they are written to.
    pub fn map_copy(&self, len: usize) -> Result<*mut u8> {
        let (task, size) = (mach_task_self_, len as u64);
        let mut shared = 0;
        // SAFETY: a new mapping cannot affect existing memory. The kernel checks
        // that the entry is as long as this.
        check("mach_vm_map", unsafe {
            mach_vm_map(
                task,
                &mut shared,
                size,
                0,
                VM_FLAGS_ANYWHERE,
                self.0.0,
                0,
                0,
                VM_PROT_READ,
                VM_PROT_READ,
                VM_INHERIT_NONE,
            )
        })?;
        // SAFETY: that was just mapped, page-aligned.
        let copy = unsafe { crate::sys::clone_pages(shared as *const c_void, len) };
        // SAFETY: nothing refers to this mapping. The copy does not need it.
        let released = check("mach_vm_deallocate", unsafe {
            mach_vm_deallocate(task, shared, size)
        });
        let copy = copy.map_err(Error::Snapshot)?;
        // SAFETY: the copy is a mapping of its own, which nothing refers to yet.
        // Its pages come from a read-only one, so writing needs to be permitted.
        let writable = released.and_then(|()| {
            check("mach_vm_protect", unsafe {
                let access = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY;
                mach_vm_protect(task, copy as u64, size, 0, access)
            })
        });
        if let Err(error) = writable {
            // SAFETY: as above.
            unsafe { mach_vm_deallocate(task, copy as u64, size) };
            return Err(error);
        }
        Ok(copy)
    }
}

/// Map `len` bytes at `offset` of a file, privately and writable. A page is only
/// read when it is accessed, and what is written never gets into the file.
///
/// Nobody may change the file as long as the mapping exists, or as copies of it do.
pub fn map_file(file: &File, offset: u64, len: usize) -> Result<*mut u8> {
    let access = ProtFlags::READ | ProtFlags::WRITE;
    // SAFETY: a new mapping at an address the kernel picks cannot affect existing
    // memory.
    let address = unsafe {
        mmap(
            ptr::null_mut(),
            len,
            access,
            MapFlags::PRIVATE,
            file,
            offset,
        )
    };
    address
        .map(|a| a.cast())
        .map_err(|errno| Error::File(errno.into()))
}

/// How much the pages of a mapping take up.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PageCounts {
    /// Belong to this mapping alone, because it has written to them.
    pub private: usize,
    /// Are in RAM, or were written out of it to make room. This includes pages that
    /// only a guest has accessed, which the footprint of the process does not.
    pub resident: usize,
}

/// What the kernel knows about each page in `len` bytes at `address`.
///
/// # Safety
/// `address` must be page-aligned, and the `len` bytes there mapped.
unsafe fn query_pages(address: *const c_void, len: usize) -> Result<Vec<i32>> {
    let mut dispositions = vec![0i32; len / PAGE_SIZE];
    let mut count = dispositions.len() as u64;
    // SAFETY: the kernel writes at most `count` elements.
    check("mach_vm_page_range_query", unsafe {
        mach_vm_page_range_query(
            mach_task_self_,
            address as u64,
            len as u64,
            dispositions.as_mut_ptr() as u64,
            &mut count,
        )
    })?;
    if count != dispositions.len() as u64 {
        return Err(Error::InvalidCheckpoint(
            "incomplete Mach page query".into(),
        ));
    }
    Ok(dispositions)
}

const RESIDENT: i32 = VM_PAGE_QUERY_PAGE_PRESENT | VM_PAGE_QUERY_PAGE_PAGED_OUT;

/// Count the pages in `len` bytes at `address`.
///
/// # Safety
/// As for [`query_pages`].
pub unsafe fn count_pages(address: *const c_void, len: usize) -> Result<PageCounts> {
    // SAFETY: up to the caller.
    let dispositions = unsafe { query_pages(address, len) }?;
    let with = |bits: i32| dispositions.iter().filter(|d| **d & bits != 0).count();
    Ok(PageCounts {
        private: with(VM_PAGE_QUERY_PAGE_COPIED),
        resident: with(RESIDENT),
    })
}

/// For each page in `len` bytes at `address`, whether there is one, be it in RAM or
/// written out of it.
///
/// # Safety
/// As for [`query_pages`].
pub unsafe fn resident_pages(address: *const c_void, len: usize) -> Result<Vec<bool>> {
    // SAFETY: up to the caller.
    let dispositions = unsafe { query_pages(address, len) }?;
    Ok(dispositions.iter().map(|d| d & RESIDENT != 0).collect())
}

/// `vm_page_info_basic_data_t`
#[repr(C)]
#[derive(Default)]
struct PageInfo {
    disposition: i32,
    references: i32,
    object: u64,
    offset: u64,
    depth: i32,
    padding: i32,
}

const VM_PAGE_INFO_BASIC: i32 = 1;
const PAGE_INFO_WORDS: u32 = (size_of::<PageInfo>() / 4) as u32;

/// Where the kernel finds each page in `len` bytes at `address`: a number for the memory
/// object that has it, and how many layers that is below the mapping. The numbers only say
/// which pages are in the same object.
pub fn origins(address: *const c_void, len: usize) -> Result<Vec<(u64, u32)>> {
    let origin = |page: usize| {
        let mut info = PageInfo::default();
        let mut words = PAGE_INFO_WORDS;
        // SAFETY: the pointers are valid, and `words` says how large `info` is. Nothing is
        // read at the address itself, which the kernel checks.
        check("mach_vm_page_info", unsafe {
            mach_vm_page_info(
                mach_task_self_,
                address as u64 + (page * PAGE_SIZE) as u64,
                VM_PAGE_INFO_BASIC,
                (&raw mut info).cast(),
                &mut words,
            )
        })?;
        Ok((info.object, info.depth.max(0).cast_unsigned()))
    };
    (0..len / PAGE_SIZE).map(origin).collect()
}

/// `vm_region_top_info_data_t`
#[repr(C)]
#[derive(Default)]
struct TopInfo {
    object: u32,
    references: u32,
    private_pages: u32,
    shared_pages: u32,
    share_mode: u8,
}

const VM_REGION_TOP_INFO: i32 = 12;
const TOP_INFO_WORDS: u32 = (size_of::<TopInfo>() / 4) as u32;

/// How many pages the `len` bytes mapped at `address` have in RAM, themselves or in what
/// they share, without looking at each. A page that was copied counts twice.
pub fn estimate_resident(address: *const c_void, len: usize) -> Result<usize> {
    let end = address as u64 + len as u64;
    let (mut start, mut pages) = (address as u64, 0);
    // They are several mappings if parts were replaced.
    while start < end {
        let (mut size, mut unused) = (0, 0);
        let mut info = TopInfo::default();
        let mut words = TOP_INFO_WORDS;
        // SAFETY: all pointers are valid, and `words` says how large `info` is.
        check("mach_vm_region", unsafe {
            mach_vm_region(
                mach_task_self_,
                &mut start,
                &mut size,
                VM_REGION_TOP_INFO,
                (&raw mut info).cast(),
                &mut words,
                &mut unused,
            )
        })?;
        let resident = info.private_pages as usize + info.shared_pages as usize;
        pages += resident.min(size as usize / PAGE_SIZE);
        start += size;
    }
    Ok(pages)
}

const REQUEST: i32 = 0x4956_0001;
const STOP: i32 = 0x4956_0002;
const GRANTED: i32 = 0x4956_0003;
const REFUSED: i32 = 0x4956_0004;

/// Sends messages to a [`Listener`] of this process.
pub struct Stopper(Port);

impl Stopper {
    /// Make [`Listener::serve`] return.
    pub fn stop(&self) -> Result<()> {
        let mut message = Request {
            header: Header {
                bits: MACH_MSG_TYPE_MAKE_SEND,
                size: size_of::<Request>() as u32,
                remote: self.0,
                id: STOP,
                ..Header::default()
            },
            ..Request::default()
        };
        // SAFETY: the message has the size it says, and is only read.
        check("mach_msg", unsafe {
            mach_msg(
                (&raw mut message).cast(),
                MACH_SEND_MSG,
                message.header.size,
                0,
                0,
                0,
                0,
            )
        })
    }
}

/// A service that other processes of the same user session can find by its name.
pub struct Listener(ReceiveRight);

impl Listener {
    pub fn open(name: &str) -> Result<Self> {
        let name = CString::new(name).expect("names of services have no NUL");
        let mut service = 0;
        // SAFETY: the name outlives the call.
        check("bootstrap_check_in", unsafe {
            bootstrap_check_in(bootstrap_port, name.as_ptr(), &mut service)
        })?;
        Ok(Self(ReceiveRight(service)))
    }

    pub fn stopper(&self) -> Stopper {
        Stopper(self.0.0)
    }

    /// Answer requests until [`Stopper::stop`]. `find` gets the ID of the process
    /// that asks, which the kernel vouches for, and what it asks for. It passes
    /// what the process may have to its last argument.
    pub fn serve(&self, find: impl Fn(u32, &Wanted, &mut dyn FnMut(&[MemoryEntry]))) -> Result<()> {
        loop {
            let mut buffer = RequestBuffer::default();
            let options = MACH_RCV_MSG | MACH_RCV_TRAILER_AUDIT;
            // SAFETY: the kernel writes at most as much as fits into the buffer.
            let status = unsafe {
                mach_msg(
                    (&raw mut buffer).cast(),
                    options,
                    0,
                    size_of::<RequestBuffer>() as u32,
                    self.0.0,
                    0,
                    0,
                )
            };
            const MACH_RCV_TOO_LARGE: i32 = 0x1000_4004;
            const MACH_RCV_INTERRUPTED: i32 = 0x1000_4005;
            const MACH_RCV_HEADER_ERROR: i32 = 0x1000_400b;
            match status & !MACH_MSG_MASK {
                0 => {}
                // The kernel has destroyed it.
                MACH_RCV_TOO_LARGE | MACH_RCV_INTERRUPTED | MACH_RCV_HEADER_ERROR => continue,
                // It has arrived but for some of its rights. That is the fault of
                // whoever has sent it, and must not end the service for others.
                MACH_RCV_BODY_ERROR => {
                    // SAFETY: the kernel has left a message, which nobody has used.
                    unsafe { destroy_message((&raw mut buffer).cast()) };
                    continue;
                }
                _ => return check("mach_msg", status),
            }
            let header = buffer.request.header;
            // Anything else is not from `request`. This process owns whatever came
            // with it, and any process of the same user can send it.
            if header.size as usize != size_of::<Request>()
                || header.bits & MACH_MSGH_BITS_COMPLEX != 0
            {
                // SAFETY: as above.
                unsafe { destroy_message((&raw mut buffer).cast()) };
                continue;
            }
            let reply_to = SendOnce(header.remote);
            let sender = buffer.trailer[5 + AUDIT_PID];
            match header.id {
                STOP if sender == std::process::id() => return Ok(()),
                REQUEST => {}
                _ => continue,
            }
            let [low, high] = buffer.request.id;
            let wanted = Wanted {
                id: u64::from(low) | u64::from(high) << 32,
                machine: Sha256Digest(buffer.request.machine),
            };
            let mut reply_to = Some(reply_to);
            find(sender, &wanted, &mut |entries| {
                if let Some(port) = reply_to.take() {
                    port.reply(entries);
                }
            });
            if let Some(port) = reply_to {
                port.reply(&[]);
            }
        }
    }
}

/// The right to answer one message.
struct SendOnce(Port);

impl SendOnce {
    /// Hand over `entries`, or refuse if there are none. That the other side is
    /// gone is its own problem.
    fn reply(self, entries: &[MemoryEntry]) {
        let entries = entries.get(..MAX_ENTRIES).unwrap_or(entries);
        let mut reply = Reply::default();
        for (descriptor, entry) in reply.ports.iter_mut().zip(entries) {
            descriptor.name = entry.0.0;
            descriptor.disposition = MACH_MSG_TYPE_COPY_SEND << 16;
        }
        reply.count = entries.len() as u32;
        let (complex, id, size) = match entries.len() {
            0 => (0, REFUSED, REPLY_FIXED),
            n => (
                MACH_MSGH_BITS_COMPLEX,
                GRANTED,
                REPLY_FIXED + n * size_of::<PortDescriptor>(),
            ),
        };
        reply.header = Header {
            bits: MACH_MSG_TYPE_MOVE_SEND_ONCE | complex,
            size: size as u32,
            remote: self.0,
            id,
            ..Header::default()
        };
        // The message has the right now, and either the kernel or
        // `destroy_unsent` consumes it.
        std::mem::forget(self);
        // SAFETY: the message is as long as it says, and the ports it names are
        // live. If it is not sent, nothing else refers to the rights that it moves.
        unsafe {
            let options = MACH_SEND_MSG | MACH_SEND_TIMEOUT;
            if mach_msg((&raw mut reply).cast(), options, size as u32, 0, 0, 1000, 0) != 0 {
                destroy_unsent((&raw mut reply).cast());
            }
        }
    }
}

impl Drop for SendOnce {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: the right was received with a message and is not used again.
            unsafe { mach_port_deallocate(mach_task_self_, self.0) };
        }
    }
}

/// Ask the service `name` for `wanted`. Fails with [`Error::NotOffered`] if it says
/// no.
pub fn request(name: &str, wanted: &Wanted, timeout_ms: u32) -> Result<Vec<MemoryEntry>> {
    let name = CString::new(name).map_err(|_| {
        Error::File(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a name with NUL",
        ))
    })?;
    let mut service = 0;
    // SAFETY: the name outlives the call.
    check("bootstrap_look_up", unsafe {
        bootstrap_look_up(bootstrap_port, name.as_ptr(), &mut service)
    })?;
    let service = SendRight(service);
    let mut port = 0;
    // SAFETY: this makes a new port.
    check("mach_port_allocate", unsafe {
        mach_port_allocate(mach_task_self_, MACH_PORT_RIGHT_RECEIVE, &mut port)
    })?;
    let port = ReceiveRight(port);
    let mut message = Request {
        header: Header {
            bits: MACH_MSG_TYPE_COPY_SEND | MACH_MSG_TYPE_MAKE_SEND_ONCE << 8,
            size: size_of::<Request>() as u32,
            remote: service.0,
            local: port.0,
            voucher: 0,
            id: REQUEST,
        },
        id: [wanted.id as u32, (wanted.id >> 32) as u32],
        machine: wanted.machine.0,
    };
    let size = message.header.size;
    let options = MACH_SEND_MSG | MACH_SEND_TIMEOUT;
    // SAFETY: the message has the size it says. It only moves rights to this
    // process if the kernel returns it.
    check("mach_msg", unsafe {
        let status = mach_msg(
            (&raw mut message).cast(),
            options,
            size,
            0,
            0,
            timeout_ms,
            0,
        );
        if status != 0 {
            destroy_unsent((&raw mut message).cast());
        }
        status
    })?;

    let mut reply = Reply::default();
    // SAFETY: the kernel writes at most as much as fits into the buffer.
    let status = unsafe {
        mach_msg(
            (&raw mut reply).cast(),
            MACH_RCV_MSG | MACH_RCV_TIMEOUT,
            0,
            size_of::<Reply>() as u32,
            port.0,
            timeout_ms,
            0,
        )
    };
    if status & !MACH_MSG_MASK == MACH_RCV_BODY_ERROR {
        // SAFETY: the kernel has left a message, which nobody has used.
        unsafe { destroy_message((&raw mut reply).cast()) };
    }
    check("mach_msg", status)?;
    let is_send_right =
        |d: &PortDescriptor| d.disposition >> 16 == u32::from(MACH_MSG_TYPE_MOVE_SEND);
    let count = reply.count as usize;
    // A listener sends no right to answer it. Nobody would give up one that came along.
    let is_granted = reply.header.id == GRANTED
        && reply.header.remote == 0
        && reply.header.bits & MACH_MSGH_BITS_COMPLEX != 0
        // There can be room for more, where the trailer would be.
        && count <= MAX_ENTRIES
        && reply.header.size as usize == REPLY_FIXED + count * size_of::<PortDescriptor>()
        && reply.ports.iter().take(count).all(is_send_right);
    if !is_granted {
        // SAFETY: the kernel has left a message, which nobody has used.
        unsafe { destroy_message((&raw mut reply).cast()) };
        return Err(Error::NotOffered);
    }
    // These rights belong to this process now.
    let entries = reply.ports.iter().take(count);
    Ok(entries.map(|d| MemoryEntry(SendRight(d.name))).collect())
}

/// `thread_time_constraint_policy_data_t`, in ticks of `mach_absolute_time`.
#[repr(C)]
struct TimeConstraint {
    period: u32,
    computation: u32,
    constraint: u32,
    preemptible: i32,
}

const THREAD_TIME_CONSTRAINT_POLICY: u32 = 2;

unsafe extern "C" {
    fn pthread_self() -> *mut c_void;
    fn pthread_mach_thread_np(thread: *mut c_void) -> Port;
    fn thread_policy_set(thread: Port, flavor: u32, info: *const TimeConstraint, count: u32)
    -> i32;
}

/// Have the timers of this thread expire when they should. For others, the system may wait
/// until there is more to do at once, which can take more than 100 ms. This is for threads
/// that wait, and do next to nothing after that.
///
/// Returns whether the system has agreed. If not, everything is as before.
pub fn be_punctual() -> bool {
    let (numer, denom) = sys::timebase();
    let ticks = |us: u64| (us * 1000 * u64::from(denom) / u64::from(numer)) as u32;
    let policy = TimeConstraint {
        period: 0,
        computation: ticks(500),
        constraint: ticks(2000),
        preemptible: 1,
    };
    let count = (size_of::<TimeConstraint>() / size_of::<u32>()) as u32;
    // SAFETY: this thread exists while it runs, its port is not a new reference, and the
    // policy has as many words as `count` says.
    let result = unsafe {
        let thread = pthread_mach_thread_np(pthread_self());
        thread_policy_set(
            thread,
            THREAD_TIME_CONSTRAINT_POLICY,
            &raw const policy,
            count,
        )
    };
    result == 0
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    use ivm_proto::random_hex;

    use super::*;

    const MACH_PORT_RIGHT_SEND: u32 = 0;
    const MACH_MSG_TYPE_MOVE_RECEIVE: u32 = 16;

    unsafe extern "C" {
        fn mach_port_get_refs(task: Port, name: Port, right: u32, refs: *mut u32) -> i32;
        fn mach_port_insert_right(task: Port, name: Port, right: Port, kind: u32) -> i32;
        fn mach_port_type(task: Port, name: Port, kind: *mut u32) -> i32;
    }

    fn wanted(id: u64) -> Wanted {
        Wanted {
            id,
            machine: Sha256Digest::ZERO,
        }
    }

    fn allocate() -> ReceiveRight {
        let mut port = 0;
        // SAFETY: this makes a new port.
        let status =
            unsafe { mach_port_allocate(mach_task_self_, MACH_PORT_RIGHT_RECEIVE, &mut port) };
        check("mach_port_allocate", status).unwrap();
        ReceiveRight(port)
    }

    /// How many send rights this process has to a port.
    fn send_rights(port: Port) -> u32 {
        let mut refs = 0;
        // SAFETY: this only counts.
        let status =
            unsafe { mach_port_get_refs(mach_task_self_, port, MACH_PORT_RIGHT_SEND, &mut refs) };
        check("mach_port_get_refs", status).unwrap();
        refs
    }

    /// Send something that is not a request, with one right in its body.
    fn send_junk(service: Port, count: usize, name: Port, disposition: u32) {
        let mut junk = Reply {
            count: count as u32,
            ..Reply::default()
        };
        for descriptor in &mut junk.ports[..count] {
            *descriptor = PortDescriptor {
                name,
                pad: 0,
                disposition: disposition << 16,
            };
        }
        let size = (REPLY_FIXED + count * size_of::<PortDescriptor>()) as u32;
        junk.header = Header {
            bits: MACH_MSG_TYPE_COPY_SEND | MACH_MSGH_BITS_COMPLEX,
            size,
            remote: service,
            id: REQUEST,
            ..Header::default()
        };
        // SAFETY: the message is as long as it says, and its ports are live.
        let status = unsafe { mach_msg((&raw mut junk).cast(), MACH_SEND_MSG, size, 0, 0, 0, 0) };
        check("mach_msg", status).unwrap();
    }

    #[test]
    fn request_body_and_all_reply_descriptors_cross_the_port() {
        let name = format!("jp.incierge.ivm.test.{}", random_hex());
        let listener = Listener::open(&name).unwrap();
        let stopper = listener.stopper();
        let mut page = crate::memory::HostPages::new(PAGE_SIZE).unwrap();
        page.write(0, b"ram");
        let entries: Vec<_> = (0..MAX_ENTRIES).map(|_| page.entry().unwrap()).collect();
        let expected = Wanted {
            id: u64::MAX - 3,
            machine: Sha256Digest::of(b"checkpoint"),
        };
        let mut changed = expected;
        changed.machine.0[31] ^= 1;
        let (allowed, refused) = thread::scope(|scope| {
            let serving = scope.spawn(|| {
                listener.serve(|_, asked, grant| {
                    if *asked == expected {
                        grant(&entries);
                    }
                })
            });
            let allowed = request(&name, &expected, 5000);
            let refused = request(&name, &changed, 5000);
            stopper.stop().unwrap();
            serving.join().unwrap().unwrap();
            (allowed, refused)
        });
        assert!(matches!(refused, Err(Error::NotOffered)));
        let received = allowed.unwrap();
        assert_eq!(received.len(), MAX_ENTRIES);
        let last =
            crate::memory::HostPages::from_entry(received.last().unwrap(), PAGE_SIZE).unwrap();
        let mut buf = [0; 3];
        last.read(0, &mut buf);
        assert_eq!(buf, *b"ram");
    }

    #[test]
    fn rights_in_messages_that_are_not_requests_are_given_up() {
        const REPEATS: u32 = 200;
        let name = format!("jp.incierge.ivm.test.{}", random_hex());
        let listener = Listener::open(&name).unwrap();
        let stopper = listener.stopper();
        let mut service = 0;
        let c_name = CString::new(name.clone()).unwrap();
        // SAFETY: the name outlives the call.
        let found = unsafe { bootstrap_look_up(bootstrap_port, c_name.as_ptr(), &mut service) };
        check("bootstrap_look_up", found).unwrap();
        let service = SendRight(service);
        // The sender is this process as well, so what leaks shows up here.
        let sent = allocate();
        // SAFETY: this makes a send right to a port of this process.
        let inserted = unsafe {
            mach_port_insert_right(mach_task_self_, sent.0, sent.0, MACH_MSG_TYPE_MAKE_SEND)
        };
        check("mach_port_insert_right", inserted).unwrap();
        let page = crate::memory::HostPages::new(PAGE_SIZE).unwrap();
        let ram = [page.entry().unwrap()];

        let mut moved = Vec::new();
        // Checked after the end of the service, which a panic would not end.
        let (first, before, refused, after, last) = thread::scope(|scope| {
            let serving = scope.spawn(|| {
                listener.serve(|_, asked, hand_over| {
                    if *asked == wanted(7) {
                        hand_over(&ram);
                    }
                })
            });
            // An answer also tells that everything before it was dealt with.
            let first = request(&name, &wanted(7), 5000);
            let before = send_rights(sent.0);
            for _ in 0..REPEATS {
                // One fits into the buffer, and the other does not.
                send_junk(service.0, 1, sent.0, MACH_MSG_TYPE_COPY_SEND);
                send_junk(service.0, MAX_ENTRIES, sent.0, MACH_MSG_TYPE_COPY_SEND);
                let port = allocate();
                moved.push(port.0);
                send_junk(service.0, 1, port.0, MACH_MSG_TYPE_MOVE_RECEIVE);
                // It is gone, and the name can be of another port already.
                std::mem::forget(port);
            }
            let refused = request(&name, &wanted(8), 5000);
            let after = send_rights(sent.0);
            let last = request(&name, &wanted(7), 5000);
            stopper.stop().unwrap();
            serving.join().unwrap().unwrap();
            (first, before, refused, after, last)
        });
        assert_eq!(first.unwrap().len(), 1);
        assert!(matches!(refused, Err(Error::NotOffered)));
        assert_eq!(after, before);
        let is_receiver = |port: &&Port| {
            let mut kind = 0;
            // SAFETY: this only asks.
            let status = unsafe { mach_port_type(mach_task_self_, **port, &mut kind) };
            status == 0 && kind & 1 << (16 + MACH_PORT_RIGHT_RECEIVE) != 0
        };
        // Other tests can have been given some of these names since.
        let left = moved.iter().filter(is_receiver).count();
        assert!(left < REPEATS as usize / 4, "{left} ports are left");
        // Whoever asks properly is still served.
        assert_eq!(last.unwrap().len(), 1);
    }

    /// Answer one message with rights of these kinds, and one of the kind `local` to answer
    /// that if it is not 0, which is not what was asked for.
    fn answer_with(kinds: &[u32], local: u32) {
        let name = format!("jp.incierge.ivm.test.{}", random_hex());
        let listener = Listener::open(&name).unwrap();
        let sent = allocate();
        // SAFETY: this makes a send right to a port of this process.
        let inserted = unsafe {
            mach_port_insert_right(mach_task_self_, sent.0, sent.0, MACH_MSG_TYPE_MAKE_SEND)
        };
        check("mach_port_insert_right", inserted).unwrap();
        let before = send_rights(sent.0);
        thread::scope(|scope| {
            let asking = scope.spawn(|| request(&name, &wanted(0), 5000).is_err());
            let mut buffer = RequestBuffer::default();
            // SAFETY: the kernel writes at most as much as fits into the buffer.
            let status = unsafe {
                mach_msg(
                    (&raw mut buffer).cast(),
                    MACH_RCV_MSG | MACH_RCV_TIMEOUT,
                    0,
                    size_of::<RequestBuffer>() as u32,
                    listener.0.0,
                    5000,
                    0,
                )
            };
            check("mach_msg", status).unwrap();
            let mut reply = Reply {
                count: kinds.len() as u32,
                ..Reply::default()
            };
            let descriptor = |kind: u32| PortDescriptor {
                name: sent.0,
                pad: 0,
                disposition: kind << 16,
            };
            for (n, &kind) in kinds.iter().enumerate() {
                match reply.ports.get_mut(n) {
                    Some(port) => *port = descriptor(kind),
                    // One more ends up in the words behind them.
                    None => {
                        let last = descriptor(kind);
                        let words = [last.name, last.pad, last.disposition];
                        reply.slack[..3].copy_from_slice(&words);
                    }
                }
            }
            let size = (REPLY_FIXED + kinds.len() * size_of::<PortDescriptor>()) as u32;
            reply.header = Header {
                bits: MACH_MSG_TYPE_MOVE_SEND_ONCE | local << 8 | MACH_MSGH_BITS_COMPLEX,
                size,
                remote: buffer.request.header.remote,
                local: if local == 0 { 0 } else { sent.0 },
                id: GRANTED,
                ..Header::default()
            };
            // SAFETY: the message is as long as it says, and its ports are live.
            let status =
                unsafe { mach_msg((&raw mut reply).cast(), MACH_SEND_MSG, size, 0, 0, 0, 0) };
            check("mach_msg", status).unwrap();
            assert!(asking.join().unwrap());
        });
        assert_eq!(send_rights(sent.0), before);
    }

    #[test]
    fn rights_in_answers_that_are_not_grants_are_given_up() {
        answer_with(&[MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE], 0);
    }

    #[test]
    fn a_grant_with_a_right_in_its_header_is_none_and_that_is_given_up() {
        answer_with(&[MACH_MSG_TYPE_COPY_SEND], MACH_MSG_TYPE_COPY_SEND);
    }

    #[test]
    fn an_answer_with_more_rights_than_there_can_be_is_no_grant() {
        answer_with(&[MACH_MSG_TYPE_COPY_SEND; MAX_ENTRIES + 1], 0);
    }

    #[test]
    fn a_punctual_thread_wakes_up_in_time() {
        const WAIT: Duration = Duration::from_millis(20);
        let late = thread::spawn(|| {
            assert!(be_punctual());
            let mut late: Vec<_> = (0..15)
                .map(|_| {
                    let (_sender, receiver) = mpsc::channel::<()>();
                    let start = Instant::now();
                    assert!(receiver.recv_timeout(WAIT).is_err());
                    start.elapsed().checked_sub(WAIT).expect("not too early")
                })
                .collect();
            late.sort();
            late
        });
        let late = late.join().unwrap();
        assert!(late[7] < Duration::from_millis(5), "{late:?}");
    }
}
