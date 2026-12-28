// SPDX-License-Identifier: Apache-2.0
//! Lv.5-B freestanding ARM64 guest kernel for `ivm-vmm`.
//!
//! `boot.s` sets up the stack, the exception vectors and `.bss`, and enters
//! [`kernel_main`]. If the VMM has set `X5`, the kernel is a verifier, does nothing but judge
//! one case, and powers off. See [`verifier`]. Otherwise it checks that exceptions work and
//! attests its boot to the host's log. What follows depends on `X0`:
//!
//! * If it is zero, the kernel makes one tool call it expects to be granted and
//!   one it does not, and powers off.
//! * Otherwise it is the address of a mailbox, and the kernel runs the commands
//!   that the host puts there. See [`agent`].
//!
//! It reports each step on the console and does not judge the host's decisions.
//!
//! The MMU stays off, so all of memory is device memory to the CPU: accesses
//! must be aligned, which the `strict-align` feature of the target ensures.
#![no_std]
#![no_main]

mod agent;
mod bus;
mod control;
mod exception;
mod generation;
mod heap;
mod hvc;
mod interrupts;
mod probe;
mod uart;
mod verifier;
mod work;

use core::arch::global_asm;
use core::fmt;
use core::panic::PanicInfo;

use hvc::{psci, tap, wag};
use ivm_guest_core::sha256;

global_asm!(include_str!("boot.s"));

/// What to add to a physical address to get a virtual one.
const LINEAR_OFFSET: usize = 0;
/// The longest payload of a call of the bus.
const MAX_PAYLOAD: usize = 3072;

/// The address that the host knows something in RAM by.
fn physical(address: usize) -> u64 {
    address as u64
}

const BOOT_EVENT: &str = concat!("boot ivm-guest-kernel ", env!("CARGO_PKG_VERSION"));

#[unsafe(no_mangle)]
extern "C" fn kernel_main(
    mailbox: u64,
    heap: u64,
    heap_len: u64,
    generation: u64,
    controller: u64,
    oracle: u64,
    case: u64,
) -> ! {
    if oracle != 0 {
        // SAFETY: the VMM vouches for the addresses it has passed.
        unsafe { verifier::run(oracle, case, generation::Page::at(generation)) }
    }
    uart::init();
    println!("ivm-guest-kernel {} (Lv.5-B)", env!("CARGO_PKG_VERSION"));

    exception::unmask_interrupts();
    exception::breakpoint();
    println!(
        "vectors at {:#x}, exceptions resumed: {}",
        exception::vector_base(),
        exception::resumed()
    );

    if tap::present() {
        match tap::emit(tap::Kind::Exec, BOOT_EVENT.as_bytes()) {
            Ok(seq) => println!("tap: event {seq}, head {}", Hex(&tap::head())),
            Err(error) => println!("tap: error {error}"),
        }
    } else {
        println!("tap: no device");
    }

    if mailbox != 0 {
        println!("agent: mailbox at {mailbox:#x}");
        // SAFETY: the VMM vouches for the addresses it has passed.
        unsafe {
            let machine = agent::Machine {
                heap: heap::Heap::new(heap, heap_len),
                generation: generation::Page::at(generation),
                controller: interrupts::Controller::at(controller),
            };
            agent::run(mailbox, machine)
        }
    }

    call("http.get", b"/boot");
    call("mail.send", b"unsolicited");

    println!("power off");
    psci::system_off()
}

/// Announce a call of `tool` in the log, make it, and print the outcome.
fn call(tool: &str, request: &[u8]) {
    if let Err(error) = tap::emit(tap::Kind::Egress, tool.as_bytes()) {
        println!("tap: error {error}");
    }
    let mut buffer = [0; 128];
    match wag::call(tool.as_bytes(), request, &mut buffer) {
        Ok(response) => println!("wag: {tool}: ok: {}", response.escape_ascii()),
        Err(error) => println!("wag: {tool}: error {error}"),
    }
}

struct Hex<'a>(&'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    println!("{info}");
    psci::system_reset()
}
