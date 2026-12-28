// SPDX-License-Identifier: Apache-2.0
// The functions declared in `enclave_bridge.h`, which documents them.

import CryptoKit
import EnclaveBridgeC
import Foundation

public typealias ErrorOut = UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?
public typealias BufferOut = UnsafeMutablePointer<ivm_se_buffer>?

@c @implementation
public func ivm_se_is_available() -> Bool {
    SecureEnclave.isAvailable
}

@c @implementation
public func ivm_se_keys_create(
    _ keys: UnsafeMutablePointer<OpaquePointer?>?, _ error: ErrorOut
) -> Int32 {
    report(to: error) { try hand(over: Keys(), to: keys) }
}

@c @implementation
public func ivm_se_keys_load(
    _ signing: ivm_se_bytes, _ opening: ivm_se_bytes,
    _ keys: UnsafeMutablePointer<OpaquePointer?>?, _ error: ErrorOut
) -> Int32 {
    report(to: error) {
        try hand(over: Keys(signing: copy(signing), opening: copy(opening)), to: keys)
    }
}

@c @implementation
public func ivm_se_keys_handles(
    _ keys: OpaquePointer?, _ signing: BufferOut, _ opening: BufferOut, _ error: ErrorOut
) -> Int32 {
    report(to: error) {
        let handles = try borrow(keys).handles
        try write(handles.signing, to: signing)
        try write(handles.opening, to: opening)
    }
}

@c @implementation
public func ivm_se_keys_public(
    _ keys: OpaquePointer?, _ signing: UnsafeMutablePointer<UInt8>?,
    _ opening: UnsafeMutablePointer<UInt8>?, _ error: ErrorOut
) -> Int32 {
    report(to: error) {
        let publicKeys = try borrow(keys).publicKeys
        try write(publicKeys.signing, to: signing, len: Int(IVM_SE_PUBLIC_KEY_LEN))
        try write(publicKeys.opening, to: opening, len: Int(IVM_SE_PUBLIC_KEY_LEN))
    }
}

@c @implementation
public func ivm_se_sign(
    _ keys: OpaquePointer?, _ message: ivm_se_bytes,
    _ signature: UnsafeMutablePointer<UInt8>?, _ error: ErrorOut
) -> Int32 {
    report(to: error) {
        let signed = try borrow(keys).sign(copy(message))
        try write(signed, to: signature, len: Int(IVM_SE_SIGNATURE_LEN))
    }
}

@c @implementation
public func ivm_se_seal(
    _ keys: OpaquePointer?, _ secret: ivm_se_bytes, _ context: ivm_se_bytes,
    _ sealed: BufferOut, _ error: ErrorOut
) -> Int32 {
    report(to: error) {
        try write(borrow(keys).seal(copy(secret), context: copy(context)), to: sealed)
    }
}

@c @implementation
public func ivm_se_open(
    _ keys: OpaquePointer?, _ sealed: ivm_se_bytes, _ context: ivm_se_bytes,
    _ secret: BufferOut, _ error: ErrorOut
) -> Int32 {
    report(to: error) {
        var opened = try borrow(keys).open(copy(sealed), context: copy(context))
        defer { opened.resetBytes(in: 0..<opened.count) }
        try write(opened, to: secret)
    }
}

@c @implementation
public func ivm_se_keys_destroy(_ keys: OpaquePointer?) {
    guard let keys else { return }
    Unmanaged<Keys>.fromOpaque(UnsafeRawPointer(keys)).release()
}

@c @implementation
public func ivm_se_string_free(_ string: UnsafeMutablePointer<CChar>?) {
    free(string)
}

private func hand(
    over keys: Keys, to out: UnsafeMutablePointer<OpaquePointer?>?
) throws {
    guard let out else { throw BridgeError(IVM_SE_INVALID_ARGUMENT, "keys must not be NULL") }
    out.pointee = OpaquePointer(Unmanaged.passRetained(keys).toOpaque())
}

private func borrow(_ keys: OpaquePointer?) throws -> Keys {
    guard let keys else { throw BridgeError(IVM_SE_INVALID_ARGUMENT, "keys must not be NULL") }
    return Unmanaged<Keys>.fromOpaque(UnsafeRawPointer(keys)).takeUnretainedValue()
}

private func copy(_ bytes: ivm_se_bytes) throws -> Data {
    if bytes.len == 0 { return Data() }
    guard let start = bytes.bytes else {
        throw BridgeError(IVM_SE_INVALID_ARGUMENT, "bytes must not be NULL")
    }
    return Data(bytes: start, count: bytes.len)
}

private func write(_ data: Data, to buffer: BufferOut) throws {
    guard let buffer else {
        throw BridgeError(IVM_SE_INVALID_ARGUMENT, "the buffer must not be NULL")
    }
    guard let start = buffer.pointee.bytes, data.count <= buffer.pointee.len else {
        throw BridgeError(IVM_SE_INVALID_ARGUMENT, "the buffer needs \(data.count) bytes")
    }
    data.copyBytes(to: start, count: data.count)
    buffer.pointee.len = data.count
}

private func write(_ data: Data, to start: UnsafeMutablePointer<UInt8>?, len: Int) throws {
    guard let start, data.count == len else {
        throw BridgeError(IVM_SE_INVALID_ARGUMENT, "expected \(len) bytes, not \(data.count)")
    }
    data.copyBytes(to: start, count: len)
}

/// Run `body`, translating what it throws to a status and a message.
private func report(to error: ErrorOut, _ body: () throws -> Void) -> Int32 {
    do {
        try body()
        return IVM_SE_OK
    } catch let failure {
        let failure = failure as? BridgeError ?? BridgeError.rejected("unexpected", failure)
        error?.pointee = strdup(failure.message)
        return failure.status
    }
}
