// SPDX-License-Identifier: Apache-2.0
//! How the host gives commands to a guest kernel in agent mode.
//!
//! The VMM maps [`MAILBOX_SIZE`] bytes of RAM at [`MAILBOX`], which the guest
//! can only read, and passes the address in `X0` when it powers the guest on.
//! Whenever the guest is ready, it executes `HVC #`[`HVC_IMM`] with [`NEXT`] in
//! `X0` and in `X1` the exit code of the command it has completed, or zero after
//! its boot. The host pauses it there. To go on, the host puts an [`encode`]d
//! command into the mailbox and its length into `X0`.
//!
//! What a command prints goes to the [`Uart`](crate::Uart). None of this is a
//! boundary: exit code and output are claims of the guest.

/// The immediate of the `HVC` instruction with which the guest asks for work.
pub const HVC_IMM: u16 = 0xa9e;
/// The only function there is.
pub const NEXT: u64 = 1;

/// Guest physical address of the mailbox.
pub const MAILBOX: u64 = 0x4800_0000;
/// Size of the mailbox, and so of the longest encoded command, in bytes.
pub const MAILBOX_SIZE: usize = 0x8000;

/// Guest physical address of the heap, if the host gives the guest any. It is
/// ordinary RAM that the kernel itself does not depend on. The host passes this
/// address in `X1` and the size in `X2` when it powers the guest on.
pub const HEAP: u64 = 0x6000_0000;
/// The heap cannot be larger than this, in bytes.
pub const MAX_HEAP: u64 = 0x4000_0000;

/// Encode a command: the numbers of arguments, including the name, and of
/// environment variables, and then all of these strings, each after its length.
/// All numbers are 32 bits. Returns `None` if it does not fit into the mailbox.
pub fn encode(argv: &[impl AsRef<[u8]>], env: &[impl AsRef<[u8]>]) -> Option<Vec<u8>> {
    let mut command = Vec::new();
    command.extend(u32::try_from(argv.len()).ok()?.to_le_bytes());
    command.extend(u32::try_from(env.len()).ok()?.to_le_bytes());
    let args = argv.iter().map(AsRef::as_ref);
    for string in args.chain(env.iter().map(AsRef::as_ref)) {
        if command.len().checked_add(4)?.checked_add(string.len())? > MAILBOX_SIZE {
            return None;
        }
        command.extend((string.len() as u32).to_le_bytes());
        command.extend(string);
    }
    Some(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizing_and_copying_observe_one_slice_per_string() {
        struct Changing(std::cell::Cell<bool>);
        impl AsRef<[u8]> for Changing {
            fn as_ref(&self) -> &[u8] {
                if self.0.replace(true) {
                    &[0; MAILBOX_SIZE]
                } else {
                    b"x"
                }
            }
        }
        let args = [Changing(false.into())];
        let env = [Changing(false.into())];
        assert_eq!(
            encode(&args, &env).unwrap(),
            encode(&["x"], &["x"]).unwrap()
        );
        assert_eq!(encode(&args, &env), None);
    }

    #[test]
    fn commands_encode_up_to_exactly_the_size_of_the_mailbox() {
        let encoded = encode(&["ab", ""], &["K=V"]).unwrap();
        assert_eq!(
            encoded,
            *b"\x02\0\0\0\x01\0\0\0\x02\0\0\0ab\0\0\0\0\x03\0\0\0K=V"
        );
        let none: [&str; 0] = [];
        let longest = "x".repeat(MAILBOX_SIZE - 12);
        assert_eq!(encode(&[&longest], &none).unwrap().len(), MAILBOX_SIZE);
        assert_eq!(encode(&[longest + "x"], &none), None);
        // Many empty strings take up space as well.
        assert_eq!(encode(&vec![""; MAILBOX_SIZE / 4], &none), None);
    }
}
