import CryptoKit
import Foundation

/// Generates a fresh SSH key and formats it into the exact artifacts a
/// Bitwarden `sshKey` cipher stores: the unencrypted `openssh-key-v1` private
/// PEM, the `authorized_keys` public line, and the `SHA256:` fingerprint.
///
/// This is the write-side counterpart of ``SshKey`` (which deliberately never
/// emits private bytes): generation *must* emit the private PEM once, so the
/// caller can encrypt it into the vault. The key is CryptoKit-generated; the
/// SSH-level cipher/KDF are `none` because the vault — not an SSH passphrase —
/// is the custody boundary, exactly like the keys Bitwarden clients generate.
public enum SshKeyGenerator {
    /// One freshly generated key, in the three shapes the cipher stores.
    /// `privateKeyPEM` is a secret — hold it only as long as needed.
    public struct Generated: Sendable {
        public let privateKeyPEM: String
        public let publicKeyAuthorizedLine: String
        public let fingerprintSHA256: String
    }

    /// Generates an Ed25519 key. The comment defaults to empty for parity with
    /// the official clients' generated keys (the item name is the display
    /// name; the agent lists it as the comment at serve time).
    public static func ed25519(comment: String = "") -> Generated {
        format(Curve25519.Signing.PrivateKey(), comment: comment)
    }

    /// Converts an unencrypted PKCS#8 Ed25519 key (`BEGIN PRIVATE KEY`, the
    /// form 1Password exports) to the OpenSSH form a cipher stores. Nil for any
    /// other key type or a malformed key, so the caller can keep the original.
    public static func ed25519(pkcs8PEM pem: String) -> Generated? {
        let begin = "-----BEGIN PRIVATE KEY-----", end = "-----END PRIVATE KEY-----"
        guard let b = pem.range(of: begin), let e = pem.range(of: end), b.upperBound <= e.lowerBound,
              var der = Data(base64Encoded: String(pem[b.upperBound..<e.lowerBound].filter { !$0.isWhitespace }))
        else { return nil }
        defer { der.zeroize() }
        // RFC 8410 fixes everything before the 32-byte seed: the outer SEQUENCE,
        // the version (0, or 1 when the public key follows), the Ed25519 OID,
        // and the nested OCTET STRING headers.
        let algorithm: [UInt8] = [0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]
        let v1 = Data([0x30, 0x2E, 0x02, 0x01, 0x00] + algorithm)
        let v2 = Data([0x30, 0x51, 0x02, 0x01, 0x01] + algorithm)
        guard (der.count == 48 && der.starts(with: v1)) || (der.count == 83 && der.starts(with: v2)) else { return nil }
        var seed = Data(der[(der.startIndex + 16)..<(der.startIndex + 48)])
        defer { seed.zeroize() }
        guard let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed) else { return nil }
        return format(key, comment: "")
    }

    private static func format(_ key: Curve25519.Signing.PrivateKey, comment: String) -> Generated {
        var seed = key.rawRepresentation                              // 32 bytes
        defer { seed.zeroize() }
        let publicKey = key.publicKey.rawRepresentation               // 32 bytes

        let publicBlob = SshWire.string(SshKey.Algorithm.ed25519.rawValue)
            + SshWire.string(publicKey)

        // Private section: checkint ×2 (same random value, as OpenSSH writes
        // it), key type, public key, seed||public, comment, then padding
        // 1,2,3… to the 8-byte block size of cipher "none".
        let check = UInt32.random(in: UInt32.min...UInt32.max)
        var secret = seed + publicKey                                 // 64 bytes
        defer { secret.zeroize() }
        var section = SshWire.uint32(check) + SshWire.uint32(check)
            + SshWire.string(SshKey.Algorithm.ed25519.rawValue)
            + SshWire.string(publicKey)
            + SshWire.string(secret)
            + SshWire.string(comment)
        defer { section.zeroize() }
        var pad: UInt8 = 1
        while !section.count.isMultiple(of: 8) {
            section.append(pad)
            pad += 1
        }

        var blob = Data("openssh-key-v1\u{0}".utf8)
            + SshWire.string("none")                                  // cipher
            + SshWire.string("none")                                  // kdf
            + SshWire.string(Data())                                  // kdfoptions
            + SshWire.uint32(1)                                       // key count
            + SshWire.string(publicBlob)
            + SshWire.string(section)
        defer { blob.zeroize() }

        let digest = SHA256.hash(data: publicBlob)
        let fingerprint = "SHA256:" + Data(digest).base64EncodedString()
            .replacingOccurrences(of: "=", with: "")

        return Generated(
            privateKeyPEM: SshKey.armoredPEM(blob),
            publicKeyAuthorizedLine: "\(SshKey.Algorithm.ed25519.rawValue) \(publicBlob.base64EncodedString())",
            fingerprintSHA256: fingerprint
        )
    }
}
