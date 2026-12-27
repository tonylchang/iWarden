import CryptoKit
import Foundation

/// Builds the WebAuthn `authenticatorData` byte string (§6.1):
///
///     rpIdHash (SHA-256 of rpId, 32B)
///       ‖ flags (1B)
///       ‖ signCount (4B big-endian)
///       ‖ [attestedCredentialData]
///
/// `attestedCredentialData` (§6.5.1) is present only when the AT flag is set:
///
///     aaguid (16B) ‖ credentialIdLength (2B big-endian) ‖ credentialId ‖ COSEPublicKey
public enum AuthenticatorData {
    /// authenticatorData flag bits (WebAuthn §6.1, table of flags).
    public struct Flags: OptionSet, Sendable {
        public let rawValue: UInt8
        public init(rawValue: UInt8) { self.rawValue = rawValue }

        /// UP — user present.
        public static let userPresence = Flags(rawValue: 0x01)
        /// UV — user verified.
        public static let userVerification = Flags(rawValue: 0x04)
        /// BE — backup eligible.
        public static let backupEligible = Flags(rawValue: 0x08)
        /// BS — backup state (currently backed up).
        public static let backupState = Flags(rawValue: 0x10)
        /// AT — attested credential data included.
        public static let attestedCredentialData = Flags(rawValue: 0x40)
    }

    /// Assembles authenticatorData.
    ///
    /// The AT flag is derived from `attestedCredentialData` rather than trusting
    /// the caller: it is forced on when attested data is supplied and off when
    /// it is not, so the flag can never disagree with the payload.
    public static func build(
        rpId: String,
        flags: Flags,
        signCount: UInt32,
        attestedCredentialData: Data? = nil
    ) -> Data {
        var resolvedFlags = flags
        if attestedCredentialData != nil {
            resolvedFlags.insert(.attestedCredentialData)
        } else {
            resolvedFlags.remove(.attestedCredentialData)
        }

        var out = Data()
        out.append(Data(SHA256.hash(data: Data(rpId.utf8))))
        out.append(resolvedFlags.rawValue)
        out.append(bigEndian32(signCount))
        if let attested = attestedCredentialData {
            out.append(attested)
        }
        return out
    }

    /// Builds the attested credential data block embedded in registration
    /// authenticatorData.
    ///
    /// - Parameters:
    ///   - aaguid: the authenticator's 16-byte AAGUID.
    ///   - credentialId: 1…65535 bytes.
    ///   - cosePublicKey: the credential public key as COSE_Key CBOR.
    public static func attestedCredentialData(
        aaguid: Data,
        credentialId: Data,
        cosePublicKey: Data
    ) throws -> Data {
        guard aaguid.count == 16 else { throw PasskeyError.invalidAAGUIDLength(actual: aaguid.count) }
        guard (1...0xFFFF).contains(credentialId.count) else {
            throw PasskeyError.invalidCredentialIdLength(actual: credentialId.count)
        }
        var out = Data()
        out.append(aaguid)
        out.append(bigEndian16(UInt16(credentialId.count)))
        out.append(credentialId)
        out.append(cosePublicKey)
        return out
    }

    private static func bigEndian16(_ value: UInt16) -> Data {
        Data([UInt8(value >> 8), UInt8(value & 0xFF)])
    }

    private static func bigEndian32(_ value: UInt32) -> Data {
        Data([
            UInt8((value >> 24) & 0xFF),
            UInt8((value >> 16) & 0xFF),
            UInt8((value >> 8) & 0xFF),
            UInt8(value & 0xFF),
        ])
    }
}
