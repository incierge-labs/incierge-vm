// SPDX-License-Identifier: Apache-2.0
import Foundation
import VZBridgeC
import Virtualization

/// A failure to report through the C ABI.
struct BridgeError: Error {
    let status: Int32
    let message: String

    init(_ status: Int32, _ message: String) {
        self.status = status
        self.message = message
    }

    init(_ status: Int32, _ error: any Error) {
        let error = error as NSError
        self.init(status, "\(error.localizedDescription) (\(error.domain) \(error.code))")
    }
}

/// Translate `spec` and have the framework validate the result.
func makeConfiguration(_ spec: ivm_vz_spec) throws -> VZVirtualMachineConfiguration {
    guard let kernelPath = spec.kernel_path, let commandLine = spec.command_line else {
        throw BridgeError(IVM_VZ_INVALID_ARGUMENT, "kernel_path and command_line are required")
    }
    // The framework only notices unreadable boot files when starting.
    for path in [kernelPath, spec.initrd_path].compactMap({ $0 }) where access(path, R_OK) != 0 {
        throw BridgeError(
            IVM_VZ_INVALID_CONFIGURATION,
            "\(String(cString: path)): \(String(cString: strerror(errno)))")
    }
    let bootLoader = VZLinuxBootLoader(kernelURL: fileURL(kernelPath))
    bootLoader.commandLine = String(cString: commandLine)
    bootLoader.initialRamdiskURL = spec.initrd_path.map(fileURL)

    let configuration = VZVirtualMachineConfiguration()
    configuration.bootLoader = bootLoader
    configuration.cpuCount = Int(spec.vcpus)
    configuration.memorySize = spec.memory_bytes
    if let identityPath = spec.identity_path {
        guard #available(macOS 14, *) else {
            throw BridgeError(
                IVM_VZ_INVALID_CONFIGURATION, "a machine with an identity requires macOS 14")
        }
        let platform = VZGenericPlatformConfiguration()
        platform.machineIdentifier = try identity(at: fileURL(identityPath))
        configuration.platform = platform
    }
    configuration.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
    configuration.serialPorts = [
        try makeSerialPort(readFrom: spec.serial_read_fd, writeTo: spec.serial_write_fd)
    ]
    do {
        if let diskPath = spec.disk_path {
            guard #available(macOS 12, *) else {
                throw BridgeError(IVM_VZ_INVALID_CONFIGURATION, "disk caching requires macOS 12")
            }
            // Only writable images have guest writes to flush.
            let sync: VZDiskImageSynchronizationMode = spec.disk_read_only ? .none : .full
            let disk = try VZDiskImageStorageDeviceAttachment(
                url: fileURL(diskPath), readOnly: spec.disk_read_only,
                cachingMode: .cached, synchronizationMode: sync)
            guard disk.isReadOnly == spec.disk_read_only, disk.cachingMode == .cached,
                disk.synchronizationMode == sync
            else {
                throw BridgeError(
                    IVM_VZ_INVALID_CONFIGURATION, "disk access, cache or flush policy mismatch")
            }
            configuration.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: disk)]
        }
        try configuration.validate()
    } catch let error as BridgeError {
        throw error
    } catch {
        throw BridgeError(IVM_VZ_INVALID_CONFIGURATION, error)
    }
    return configuration
}

/// The identity in a file, which is created if it is not there. Whoever does so at the same
/// time gets the same one: a complete file is linked to its name, which only one can do.
@available(macOS 14, *)
private func identity(at url: URL) throws -> VZGenericMachineIdentifier {
    do {
        if !FileManager.default.fileExists(atPath: url.path) {
            let draft = url.deletingLastPathComponent()
                .appendingPathComponent(".ivm-identity-\(UUID().uuidString)")
            defer { unlink(draft) }
            let new = VZGenericMachineIdentifier()
            try new.dataRepresentation.write(to: draft)
            switch link(draft, to: url) {
            case 0: return new
            case EEXIST: break
            case let code:
                throw BridgeError(
                    IVM_VZ_INVALID_CONFIGURATION,
                    "\(url.path): \(String(cString: strerror(code)))")
            }
        }
        guard
            let known = VZGenericMachineIdentifier(dataRepresentation: try Data(contentsOf: url))
        else {
            throw BridgeError(IVM_VZ_INVALID_CONFIGURATION, "\(url.path) has no identity")
        }
        return known
    } catch let error as BridgeError {
        throw error
    } catch {
        throw BridgeError(IVM_VZ_INVALID_CONFIGURATION, error)
    }
}

/// Give a file another name, unless that is taken. Returns 0 or the error number.
private func link(_ from: URL, to: URL) -> Int32 {
    from.withUnsafeFileSystemRepresentation { from in
        to.withUnsafeFileSystemRepresentation { to in
            guard let from, let to else { return EINVAL }
            return Darwin.link(from, to) == 0 ? 0 : errno
        }
    }
}

private func unlink(_ url: URL) {
    url.withUnsafeFileSystemRepresentation { path in
        if let path { _ = Darwin.unlink(path) }
    }
}

private func makeSerialPort(
    readFrom input: Int32, writeTo output: Int32
) throws -> VZVirtioConsoleDeviceSerialPortConfiguration {
    // Both, before a copy of the first can get the number of a second that is not open.
    try check(input, unusableMode: O_WRONLY, name: "serial_read_fd")
    try check(output, unusableMode: O_RDONLY, name: "serial_write_fd")
    let port = VZVirtioConsoleDeviceSerialPortConfiguration()
    port.attachment = VZFileHandleSerialPortAttachment(
        fileHandleForReading: try duplicate(input, name: "serial_read_fd"),
        fileHandleForWriting: try duplicate(output, name: "serial_write_fd"))
    return port
}

/// The framework raises an Objective-C exception, which Swift cannot catch,
/// for a bad descriptor, so that must be ruled out here.
private func check(_ fd: Int32, unusableMode: Int32, name: String) throws {
    let flags = fcntl(fd, F_GETFL)
    guard flags >= 0 else {
        let code = errno
        throw BridgeError(
            IVM_VZ_INVALID_ARGUMENT,
            "\(name): F_GETFL (errno \(code)): \(String(cString: strerror(code)))")
    }
    guard flags & O_ACCMODE != unusableMode else {
        throw BridgeError(
            IVM_VZ_INVALID_ARGUMENT, "\(name) is the wrong end of a pipe for its direction")
    }
    var status = stat()
    guard fstat(fd, &status) == 0 else {
        let code = errno
        throw BridgeError(
            IVM_VZ_INVALID_ARGUMENT,
            "\(name): fstat (errno \(code)): \(String(cString: strerror(code)))")
    }
    let kind = status.st_mode & S_IFMT
    guard kind == S_IFIFO || kind == S_IFSOCK else {
        throw BridgeError(
            IVM_VZ_INVALID_ARGUMENT, "\(name) is neither a pipe nor a socket")
    }
}

/// Duplicate a borrowed descriptor into a handle that closes the copy when it
/// is released.
private func duplicate(_ fd: Int32, name: String) throws -> FileHandle {
    let copy = fcntl(fd, F_DUPFD_CLOEXEC, 0)
    guard copy >= 0 else {
        let code = errno
        throw BridgeError(
            IVM_VZ_INVALID_ARGUMENT,
            "\(name): F_DUPFD_CLOEXEC (errno \(code)): \(String(cString: strerror(code)))")
    }
    return FileHandle(fileDescriptor: copy, closeOnDealloc: true)
}

/// Paths are bytes, not necessarily valid UTF-8.
func fileURL(_ path: UnsafePointer<CChar>) -> URL {
    URL(fileURLWithFileSystemRepresentation: path, isDirectory: false, relativeTo: nil)
}
