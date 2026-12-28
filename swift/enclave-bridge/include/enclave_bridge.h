// C ABI of the Secure Enclave bridge.
//
// The Swift sources implement these declarations with `@c @implementation`, so
// the compiler rejects any mismatch with this header. The Rust side is
// `crates/ivm-attest/src/enclave/sys.rs`.
//
// Conventions:
// * Functions returning `int32_t` return an `IVM_SE_*` status. If it is not
//   `IVM_SE_OK` and `error` is not NULL, `*error` receives a message that the
//   caller frees with `ivm_se_string_free`. Otherwise `*error` is untouched.
// * An `ivm_se_buffer` is memory of the caller. `len` is its size on entry and
//   what was written to it on success.
// * All functions may be called from any thread.
// * Pointers passed in are only borrowed for the duration of the call.

#ifndef IVM_ENCLAVE_BRIDGE_H
#define IVM_ENCLAVE_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IVM_SE_OK 0
/// A NULL pointer, or a buffer that is too short.
#define IVM_SE_INVALID_ARGUMENT 1
/// This computer has no Secure Enclave, or does not let this process use it.
#define IVM_SE_UNAVAILABLE 2
/// The enclave does not accept this. It was altered, or is of another computer.
#define IVM_SE_REJECTED 3

/// A public key: 0x04, X, Y.
#define IVM_SE_PUBLIC_KEY_LEN 65
/// A signature: R, S.
#define IVM_SE_SIGNATURE_LEN 64

typedef struct {
    uint8_t *bytes;
    size_t len;
} ivm_se_buffer;

typedef struct {
    const uint8_t *bytes;
    size_t len;
} ivm_se_bytes;

/// Two P-256 keys in the Secure Enclave, one that signs and one that opens.
/// Neither can be exported.
typedef struct ivm_se_keys ivm_se_keys;

/// Whether this computer has a Secure Enclave.
bool ivm_se_is_available(void);

/// Have the enclave generate two keys.
int32_t ivm_se_keys_create(ivm_se_keys **keys, char **error);

/// Find the keys again that `ivm_se_keys_handles` has named.
int32_t ivm_se_keys_load(ivm_se_bytes signing, ivm_se_bytes opening, ivm_se_keys **keys,
                         char **error);

/// What to load the keys with. The keys are in there, but encrypted by the
/// enclave for itself: nothing else can use them.
int32_t ivm_se_keys_handles(ivm_se_keys *keys, ivm_se_buffer *signing, ivm_se_buffer *opening,
                            char **error);

/// The public keys, of `IVM_SE_PUBLIC_KEY_LEN` bytes each.
int32_t ivm_se_keys_public(ivm_se_keys *keys, uint8_t *signing, uint8_t *opening, char **error);

/// Sign the SHA-256 digest of `message` with ECDSA. This happens in the enclave.
int32_t ivm_se_sign(ivm_se_keys *keys, ivm_se_bytes message, uint8_t *signature, char **error);

/// Encrypt `secret` for the holder of the second key, and authenticate `context`:
/// an ephemeral key agreement, HKDF-SHA256 and AES-256-GCM. The result is
/// 65 + 12 + 16 bytes longer than the secret.
int32_t ivm_se_seal(ivm_se_keys *keys, ivm_se_bytes secret, ivm_se_bytes context,
                    ivm_se_buffer *sealed, char **error);

/// The inverse of `ivm_se_seal`. The key agreement happens in the enclave.
int32_t ivm_se_open(ivm_se_keys *keys, ivm_se_bytes sealed, ivm_se_bytes context,
                    ivm_se_buffer *secret, char **error);

/// Free the handle. The keys are not affected. NULL is ignored.
void ivm_se_keys_destroy(ivm_se_keys *keys);

/// Free a message returned through an `error` parameter. NULL is ignored.
void ivm_se_string_free(char *string);

#endif
