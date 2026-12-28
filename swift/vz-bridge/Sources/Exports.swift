// SPDX-License-Identifier: Apache-2.0
// The functions declared in `vz_bridge.h`, which documents them.

import Foundation
import VZBridgeC
import Virtualization

public typealias ErrorOut = UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?

@c @implementation
public func ivm_vz_is_supported() -> Bool {
    VZVirtualMachine.isSupported
}

@c @implementation
public func ivm_vz_get_limits() -> ivm_vz_limits {
    typealias Configuration = VZVirtualMachineConfiguration
    return ivm_vz_limits(
        min_vcpus: UInt32(Configuration.minimumAllowedCPUCount),
        max_vcpus: UInt32(Configuration.maximumAllowedCPUCount),
        min_memory_bytes: Configuration.minimumAllowedMemorySize,
        max_memory_bytes: Configuration.maximumAllowedMemorySize)
}

@c @implementation
public func ivm_vz_machine_create(
    _ spec: UnsafePointer<ivm_vz_spec>?,
    _ machine: UnsafeMutablePointer<OpaquePointer?>?,
    _ error: ErrorOut
) -> Int32 {
    report(to: error) {
        guard let spec, let machine else {
            throw BridgeError(IVM_VZ_INVALID_ARGUMENT, "spec and machine must not be NULL")
        }
        let created = Machine(try makeConfiguration(spec.pointee))
        machine.pointee = OpaquePointer(Unmanaged.passRetained(created).toOpaque())
    }
}

@c @implementation
public func ivm_vz_machine_start(
    _ machine: OpaquePointer?, _ error: ErrorOut
) -> Int32 {
    report(to: error) { try borrow(machine).start() }
}

@c @implementation
public func ivm_vz_machine_pause(
    _ machine: OpaquePointer?, _ error: ErrorOut
) -> Int32 {
    report(to: error) { try borrow(machine).pause() }
}

@c @implementation
public func ivm_vz_machine_resume(
    _ machine: OpaquePointer?, _ error: ErrorOut
) -> Int32 {
    report(to: error) { try borrow(machine).resume() }
}

@c @implementation
public func ivm_vz_machine_stop(
    _ machine: OpaquePointer?, _ error: ErrorOut
) -> Int32 {
    report(to: error) { try borrow(machine).stop() }
}

@c @implementation
public func ivm_vz_machine_save(
    _ machine: OpaquePointer?, _ path: UnsafePointer<CChar>?, _ error: ErrorOut
) -> Int32 {
    report(to: error) {
        guard let path else {
            throw BridgeError(IVM_VZ_INVALID_ARGUMENT, "path must not be NULL")
        }
        try borrow(machine).save(to: fileURL(path))
    }
}

@c @implementation
public func ivm_vz_machine_restore(
    _ machine: OpaquePointer?, _ path: UnsafePointer<CChar>?, _ error: ErrorOut
) -> Int32 {
    report(to: error) {
        guard let path else {
            throw BridgeError(IVM_VZ_INVALID_ARGUMENT, "path must not be NULL")
        }
        try borrow(machine).restore(from: fileURL(path))
    }
}

@c @implementation
public func ivm_vz_machine_state(_ machine: OpaquePointer?) -> Int32 {
    guard let machine = try? borrow(machine) else { return -1 }
    return Int32(machine.state.rawValue)
}

@c @implementation
public func ivm_vz_machine_wait(
    _ machine: OpaquePointer?, _ timeout_ms: UInt64,
    _ error: ErrorOut
) -> Int32 {
    ivm_vz_machine_wait_registered(machine, timeout_ms, nil, nil, error)
}

@c @implementation
public func ivm_vz_machine_wait_registered(
    _ machine: OpaquePointer?, _ timeout_ms: UInt64,
    _ registered: ivm_vz_registered?, _ context: UnsafeMutableRawPointer?,
    _ error: ErrorOut
) -> Int32 {
    ivm_vz_machine_wait_observed(machine, timeout_ms, nil, registered, context, error)
}

@c @implementation
public func ivm_vz_machine_wait_observed(
    _ machine: OpaquePointer?, _ timeout_ms: UInt64,
    _ before_lock: ivm_vz_registered?, _ registered: ivm_vz_registered?,
    _ context: UnsafeMutableRawPointer?, _ error: ErrorOut
) -> Int32 {
    guard let machine = try? borrow(machine) else { return IVM_VZ_NOT_STOPPED }
    let reason = machine.waitUntilStopped(
        timeout: TimeInterval(timeout_ms) / 1000,
        registered: { registered?(context) },
        beforeLock: { before_lock?(context) })
    switch reason {
    case nil: return IVM_VZ_NOT_STOPPED
    case .guest: return IVM_VZ_STOPPED_BY_GUEST
    case .host: return IVM_VZ_STOPPED_BY_HOST
    case .error(let message):
        error?.pointee = strdup(message)
        return IVM_VZ_STOPPED_BY_ERROR
    }
}

@c @implementation
public func ivm_vz_machine_destroy(_ machine: OpaquePointer?) {
    guard let machine else { return }
    let owned = Unmanaged<Machine>.fromOpaque(UnsafeRawPointer(machine)).takeRetainedValue()
    // Fails if it is not running, which is just as well.
    try? owned.stop()
}

@c @implementation
public func ivm_vz_string_free(_ string: UnsafeMutablePointer<CChar>?) {
    free(string)
}

private func borrow(_ machine: OpaquePointer?) throws -> Machine {
    guard let machine else {
        throw BridgeError(IVM_VZ_INVALID_ARGUMENT, "machine must not be NULL")
    }
    return Unmanaged<Machine>.fromOpaque(UnsafeRawPointer(machine)).takeUnretainedValue()
}

/// Run `body`, translating what it throws to a status and a message.
private func report(to error: ErrorOut, _ body: () throws -> Void) -> Int32 {
    do {
        try body()
        return IVM_VZ_OK
    } catch let failure {
        let failure = failure as? BridgeError ?? BridgeError(IVM_VZ_OPERATION_FAILED, failure)
        error?.pointee = strdup(failure.message)
        return failure.status
    }
}
