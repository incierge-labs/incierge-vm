// C ABI of the Virtualization.framework bridge.
//
// The Swift sources implement these declarations with `@c @implementation`, so
// the compiler rejects any mismatch with this header. The Rust side is
// `crates/ivm-driver/src/vz/sys.rs`.
//
// Conventions:
// * Functions returning `int32_t` return an `IVM_VZ_*` status. If it is not
//   `IVM_VZ_OK` and `error` is not NULL, `*error` receives a message that the
//   caller frees with `ivm_vz_string_free`. Otherwise `*error` is untouched.
// * All functions may be called from any thread. Those that act on a machine
//   block until the framework has completed the operation.
// * Pointers passed in are only borrowed for the duration of the call.

#ifndef IVM_VZ_BRIDGE_H
#define IVM_VZ_BRIDGE_H

#include <stdbool.h>
#include <stdint.h>

#define IVM_VZ_OK 0
/// The arguments are unusable: a NULL pointer or an unsuitable descriptor.
#define IVM_VZ_INVALID_ARGUMENT 1
/// Virtualization.framework rejected the configuration.
#define IVM_VZ_INVALID_CONFIGURATION 2
/// The operation is not possible in the machine's current state.
#define IVM_VZ_INVALID_STATE 3
/// The framework failed to carry out the operation.
#define IVM_VZ_OPERATION_FAILED 4

/// The machine has not stopped since it was last started.
#define IVM_VZ_NOT_STOPPED 0
/// The guest powered itself off.
#define IVM_VZ_STOPPED_BY_GUEST 1
/// `ivm_vz_machine_stop` ended it.
#define IVM_VZ_STOPPED_BY_HOST 2
/// It failed to start or was terminated by an error.
#define IVM_VZ_STOPPED_BY_ERROR 3

typedef struct {
    uint32_t min_vcpus;
    uint32_t max_vcpus;
    uint64_t min_memory_bytes;
    uint64_t max_memory_bytes;
} ivm_vz_limits;

typedef struct {
    /// Uncompressed Linux kernel image.
    const char *kernel_path;
    /// NULL for none.
    const char *initrd_path;
    const char *command_line;
    /// Raw disk image attached as a virtio block device; NULL for none.
    const char *disk_path;
    bool disk_read_only;
    uint32_t vcpus;
    /// Must be a multiple of 1 MiB.
    uint64_t memory_bytes;
    /// Ends of two pipes (or sockets) wired to a virtio console port. What is
    /// readable from the first is guest input; guest output goes to the second.
    /// The bridge duplicates both, so the caller keeps ownership of these.
    int32_t serial_read_fd;
    int32_t serial_write_fd;
    /// File with the identity of the machine, or NULL for one that nobody needs to
    /// know. If there is no such file, it is created with a new identity. A saved
    /// machine can only be restored into one with the same identity.
    const char *identity_path;
} ivm_vz_spec;

/// Opaque handle to a machine.
typedef struct ivm_vz_machine ivm_vz_machine;

/// Whether this host can run virtual machines at all.
bool ivm_vz_is_supported(void);

/// The resource limits enforced by validation.
ivm_vz_limits ivm_vz_get_limits(void);

/// Build and validate a configuration and create a stopped machine from it.
/// `*machine` is only written on success; free it with
/// `ivm_vz_machine_destroy`. The process needs the
/// `com.apple.security.virtualization` entitlement.
int32_t ivm_vz_machine_create(const ivm_vz_spec *spec, ivm_vz_machine **machine, char **error);

int32_t ivm_vz_machine_start(ivm_vz_machine *machine, char **error);
int32_t ivm_vz_machine_pause(ivm_vz_machine *machine, char **error);
int32_t ivm_vz_machine_resume(ivm_vz_machine *machine, char **error);
/// Terminate the guest without giving it a chance to shut down.
int32_t ivm_vz_machine_stop(ivm_vz_machine *machine, char **error);

/// Write the state of a paused machine to a new file. Requires macOS 14.
int32_t ivm_vz_machine_save(ivm_vz_machine *machine, const char *path, char **error);
/// Replace the state of a stopped machine by a saved one. It is paused then. The
/// configuration, including the identity, must be the one it was saved with.
int32_t ivm_vz_machine_restore(ivm_vz_machine *machine, const char *path, char **error);

/// The current `VZVirtualMachineState`.
int32_t ivm_vz_machine_state(ivm_vz_machine *machine);

/// Wait up to `timeout_ms` for the machine to stop and return why it did, or
/// `IVM_VZ_NOT_STOPPED`, also if it stops after that time but before this returns.
/// Time spent acquiring the machine lock counts against the timeout.
/// `error` is only set for `IVM_VZ_STOPPED_BY_ERROR`.
int32_t ivm_vz_machine_wait(ivm_vz_machine *machine, uint64_t timeout_ms, char **error);

/// As above, with an optional notification once the wait is registered. The
/// callback runs synchronously on the calling thread, outside the machine lock,
/// only if there was no current stop. Its time counts against the deadline.
/// The callback may operate on the machine but must not destroy it.
typedef void (*ivm_vz_registered)(void *context);
int32_t ivm_vz_machine_wait_registered(ivm_vz_machine *machine, uint64_t timeout_ms,
                                      ivm_vz_registered registered, void *context, char **error);

/// As above, with a second observation point to exercise delayed registration.
/// `before_lock` runs after the deadline is fixed and before taking the lock,
/// even for an already stopped machine. Both callbacks follow the rules above.
int32_t ivm_vz_machine_wait_observed(ivm_vz_machine *machine, uint64_t timeout_ms,
                                    ivm_vz_registered before_lock, ivm_vz_registered registered,
                                    void *context, char **error);

/// Terminate the machine if necessary and free it, closing the bridge's copies
/// of the serial descriptors. NULL is ignored. No other call on this machine
/// may be in progress or follow.
void ivm_vz_machine_destroy(ivm_vz_machine *machine);

/// Free a message returned through an `error` parameter. NULL is ignored.
void ivm_vz_string_free(char *string);

#endif
