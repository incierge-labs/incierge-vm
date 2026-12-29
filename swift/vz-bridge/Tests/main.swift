// SPDX-License-Identifier: Apache-2.0
// Run by ivm-driver's VZ tests. Inspect the framework's attachment directly,
// before either the machine or its C handle hides the configuration.
import Foundation
import VZBridgeC
import Virtualization

let image = URL(fileURLWithPath: CommandLine.arguments[1])
let kernel = CommandLine.arguments[2]
try Data(repeating: 0, count: 1 << 20).write(to: image)

func attachment(readOnly: Bool) throws -> VZDiskImageStorageDeviceAttachment {
    let input = Pipe()
    let output = Pipe()
    return try kernel.withCString { kernelPath in
        try image.path.withCString { diskPath in
            try "".withCString { commandLine in
                var spec = ivm_vz_spec()
                spec.kernel_path = kernelPath
                spec.command_line = commandLine
                spec.disk_path = diskPath
                spec.disk_read_only = readOnly
                spec.vcpus = 1
                spec.memory_bytes = 128 << 20
                spec.serial_read_fd = input.fileHandleForReading.fileDescriptor
                spec.serial_write_fd = output.fileHandleForWriting.fileDescriptor
                let config = try makeConfiguration(spec)
                let device = config.storageDevices[0] as! VZVirtioBlockDeviceConfiguration
                return device.attachment as! VZDiskImageStorageDeviceAttachment
            }
        }
    }
}

let readOnly = try attachment(readOnly: true)
precondition(readOnly.isReadOnly)
precondition(readOnly.cachingMode == .cached && readOnly.synchronizationMode == .none)
let writable = try attachment(readOnly: false)
precondition(!writable.isReadOnly)
precondition(writable.cachingMode == .cached && writable.synchronizationMode == .full)
try FileManager.default.removeItem(at: image)
for mode in [true, false] {
    do {
        _ = try attachment(readOnly: mode)
        fatalError("missing image was accepted")
    } catch let error as BridgeError {
        precondition(error.status == IVM_VZ_INVALID_CONFIGURATION)
    }
}
