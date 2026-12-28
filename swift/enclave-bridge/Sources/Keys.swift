// SPDX-License-Identifier: Apache-2.0
// Two keys that never leave the Secure Enclave.

import CryptoKit
import EnclaveBridgeC
import Foundation
import Security

struct BridgeError: Error {
    let status: Int32
    let message: String

    init(_ status: Int32, _ message: String) {
        self.status = status
        self.message = message
    }

    /// The enclave did not do what it was asked for.
    static func rejected(_ what: String, _ error: Error) -> Self {
        Self(IVM_SE_REJECTED, "\(what): \(error)")
    }
}

final class Keys: Sendable {
    private let signing: SecureEnclave.P256.Signing.PrivateKey
    private let opening: SecureEnclave.P256.KeyAgreement.PrivateKey

    /// Binds keys that are derived here to their purpose.
    private static let sealInfo = Data("incierge-vm.enclave.seal.v1".utf8)

    init() throws {
        try Self.checkAvailable()
        // The daemon also runs while nobody is logged in at the screen, but not on
        // another computer, nor before the disk was unlocked for the first time.
        var problem: Unmanaged<CFError>?
        guard
            let access = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, &problem)
        else {
            let why = problem.map { "\($0.takeRetainedValue())" } ?? "unknown"
            throw BridgeError(IVM_SE_UNAVAILABLE, "access control: \(why)")
        }
        do {
            signing = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
            opening = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        } catch {
            throw BridgeError(IVM_SE_UNAVAILABLE, "generating keys: \(error)")
        }
    }

    init(signing: Data, opening: Data) throws {
        try Self.checkAvailable()
        do {
            self.signing = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: signing)
            self.opening = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                dataRepresentation: opening)
        } catch {
            throw BridgeError.rejected("loading keys", error)
        }
    }

    private static func checkAvailable() throws {
        guard SecureEnclave.isAvailable else {
            throw BridgeError(IVM_SE_UNAVAILABLE, "this computer has no Secure Enclave")
        }
    }

    var handles: (signing: Data, opening: Data) {
        (signing.dataRepresentation, opening.dataRepresentation)
    }

    var publicKeys: (signing: Data, opening: Data) {
        (signing.publicKey.x963Representation, opening.publicKey.x963Representation)
    }

    func sign(_ message: Data) throws -> Data {
        do {
            return try signing.signature(for: message).rawRepresentation
        } catch {
            throw BridgeError.rejected("signing", error)
        }
    }

    func seal(_ secret: Data, context: Data) throws -> Data {
        do {
            let ephemeral = P256.KeyAgreement.PrivateKey()
            let shared = try ephemeral.sharedSecretFromKeyAgreement(with: opening.publicKey)
            let sender = ephemeral.publicKey.x963Representation
            let box = try AES.GCM.seal(secret, using: key(shared, sender), authenticating: context)
            // Not nil: the nonce has the default size.
            return sender + box.combined!
        } catch {
            throw BridgeError.rejected("sealing", error)
        }
    }

    func open(_ sealed: Data, context: Data) throws -> Data {
        do {
            let sender = Data(sealed.prefix(Int(IVM_SE_PUBLIC_KEY_LEN)))
            let box = try AES.GCM.SealedBox(combined: sealed.dropFirst(sender.count))
            let shared = try opening.sharedSecretFromKeyAgreement(
                with: P256.KeyAgreement.PublicKey(x963Representation: sender))
            return try AES.GCM.open(box, using: key(shared, sender), authenticating: context)
        } catch {
            throw BridgeError.rejected("opening", error)
        }
    }

    private func key(_ shared: SharedSecret, _ sender: Data) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(
            using: SHA256.self, salt: sender + opening.publicKey.x963Representation,
            sharedInfo: Self.sealInfo, outputByteCount: 32)
    }
}
