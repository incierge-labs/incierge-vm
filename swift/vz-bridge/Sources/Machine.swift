// SPDX-License-Identifier: Apache-2.0
import Foundation
import VZBridgeC
import Virtualization

/// A virtual machine and the queue that all access to it goes through.
///
/// `@unchecked Sendable`: `vm` is only touched on `queue`, and `currentStop` and
/// `waiters` only while holding `lock`.
final class Machine: NSObject, VZVirtualMachineDelegate, @unchecked Sendable {
    enum StopReason {
        case guest
        case host
        case error(String)
    }

    /// Sample uptime once under the lock for both current and future waiters.
    private struct Stop {
        let reason: StopReason
        let time = DispatchTime.now().uptimeNanoseconds

        func reason(by deadline: UInt64) -> StopReason? {
            time <= deadline ? reason : nil
        }
    }

    /// A thread that waits for the machine to stop. `reason` is only touched while
    /// holding `lock`.
    private final class Waiter {
        let stopped = DispatchSemaphore(value: 0)
        /// In nanoseconds of uptime. A stop after that is not one it has waited for.
        let deadline: UInt64
        /// Why the execution ended that it has waited for, whatever was started since.
        var reason: StopReason?

        init(deadline: UInt64) {
            self.deadline = deadline
        }
    }

    private let queue = DispatchQueue(label: "ivm.vz-bridge.machine")
    private let vm: VZVirtualMachine
    private let lock = NSLock()
    /// A restart clears this, while each admitted waiter keeps its own first stop.
    private var currentStop: Stop?
    /// Those that have no reason yet.
    private var waiters: [ObjectIdentifier: Waiter] = [:]

    init(_ configuration: VZVirtualMachineConfiguration) {
        vm = VZVirtualMachine(configuration: configuration, queue: queue)
        super.init()
        queue.sync { vm.delegate = self }
    }

    var state: VZVirtualMachine.State {
        queue.sync { vm.state }
    }

    func start() throws {
        try perform("start", if: \.canStart) { vm, done in
            self.setStopReason(nil)
            vm.start { result in
                // Here on the queue, so that it comes before anything that a later start does.
                if case .failure(let error) = result {
                    self.setStopReason(
                        .error(BridgeError(IVM_VZ_OPERATION_FAILED, error).message))
                }
                done(result)
            }
        }
    }

    func pause() throws {
        try perform("pause", if: \.canPause) { $0.pause(completionHandler: $1) }
    }

    func resume() throws {
        try perform("resume", if: \.canResume) { $0.resume(completionHandler: $1) }
    }

    func stop() throws {
        guard #available(macOS 12, *) else {
            throw BridgeError(IVM_VZ_OPERATION_FAILED, "stopping a machine requires macOS 12")
        }
        try perform("stop", if: \.canStop) { vm, done in
            vm.stop { error in
                if error == nil {
                    self.setStopReason(.host)
                }
                done(error.map(Result.failure) ?? .success(()))
            }
        }
    }

    func save(to url: URL) throws {
        guard #available(macOS 14, *) else {
            throw BridgeError(IVM_VZ_OPERATION_FAILED, "saving a machine requires macOS 14")
        }
        try perform("save", if: \.isPaused) { vm, done in
            vm.saveMachineStateTo(url: url) { done($0.map(Result.failure) ?? .success(())) }
        }
    }

    func restore(from url: URL) throws {
        guard #available(macOS 14, *) else {
            throw BridgeError(IVM_VZ_OPERATION_FAILED, "restoring a machine requires macOS 14")
        }
        try perform("restore", if: \.isStopped) { vm, done in
            vm.restoreMachineStateFrom(url: url) { error in
                // If it fails, the machine is still stopped, for the same reason.
                if error == nil {
                    self.setStopReason(nil)
                }
                done(error.map(Result.failure) ?? .success(()))
            }
        }
    }

    /// Lock contention counts against the timeout. Observing the current stop or
    /// registering for the next one is atomic with respect to changes of state.
    func waitUntilStopped(
        timeout: TimeInterval, registered: () -> Void = {}, beforeLock: () -> Void = {}
    ) -> StopReason? {
        let deadline = Self.deadline(timeout, after: DispatchTime.now().uptimeNanoseconds)
        beforeLock()
        lock.lock()
        if let stop = currentStop {
            lock.unlock()
            return stop.reason(by: deadline)
        }
        let waiter = Waiter(deadline: deadline)
        waiters[ObjectIdentifier(waiter)] = waiter
        lock.unlock()

        registered()
        Self.wait(for: waiter.stopped, until: deadline)
        lock.lock()
        defer { lock.unlock() }
        waiters[ObjectIdentifier(waiter)] = nil
        // `setStopReason` has compared the time of the stop with the deadline. Whether the
        // semaphore timed out says less: the stop may have come in time even so.
        return waiter.reason
    }

    /// In nanoseconds of uptime, not a `Date`, which moves with the clock of the host.
    /// What does not fit, which is after centuries, is `UInt64.max`.
    private static func deadline(_ timeout: TimeInterval, after start: UInt64) -> UInt64 {
        let nanoseconds = (timeout * 1e9).rounded(.up)
        guard nanoseconds < 0x1p64 else { return .max }
        let (deadline, overflow) = start.addingReportingOverflow(UInt64(nanoseconds))
        return overflow ? .max : deadline
    }

    /// Wait in steps of at most a day, as the kernel counts the seconds of one wait with
    /// 32 bits.
    private static func wait(for semaphore: DispatchSemaphore, until deadline: UInt64) {
        let day: UInt64 = 86_400_000_000_000
        while true {
            let now = DispatchTime.now().uptimeNanoseconds
            let left = deadline > now ? deadline - now : 0
            let step = DispatchTime(uptimeNanoseconds: now + min(left, day))
            if semaphore.wait(timeout: step) == .success || left == 0 { return }
        }
    }

    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        setStopReason(.guest)
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: any Error) {
        setStopReason(.error(BridgeError(IVM_VZ_OPERATION_FAILED, error).message))
    }

    /// Record that the machine has stopped, or with `nil`, that it is stopped no more.
    private func setStopReason(_ reason: StopReason?) {
        lock.lock()
        defer { lock.unlock() }
        guard let reason else {
            currentStop = nil
            return
        }
        let stop = Stop(reason: reason)
        currentStop = stop
        for waiter in waiters.values {
            waiter.reason = stop.reason(by: waiter.deadline)
            waiter.stopped.signal()
        }
        waiters.removeAll()
    }

    /// Begin an operation on the queue and block until it has completed.
    ///
    /// The framework raises an uncatchable Objective-C exception for operations
    /// that the state does not permit, so `allowed` is checked in the same block.
    private func perform(
        _ name: String,
        if allowed: KeyPath<VZVirtualMachine, Bool>,
        _ operation: (VZVirtualMachine, @escaping (Result<Void, any Error>) -> Void) -> Void
    ) throws {
        let finished = DispatchSemaphore(value: 0)
        // Written once before the semaphore is signalled and read after.
        nonisolated(unsafe) var result: Result<Void, any Error> = .success(())
        try queue.sync {
            guard vm[keyPath: allowed] else {
                throw BridgeError(
                    IVM_VZ_INVALID_STATE,
                    "cannot \(name) a machine in state \(vm.state.rawValue)")
            }
            operation(vm) {
                result = $0
                finished.signal()
            }
        }
        finished.wait()
        do {
            try result.get()
        } catch {
            throw BridgeError(IVM_VZ_OPERATION_FAILED, error)
        }
    }
}

extension VZVirtualMachine {
    fileprivate var isPaused: Bool { state == .paused }
    fileprivate var isStopped: Bool { state == .stopped }
}
