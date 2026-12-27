import CryptoKit
import Foundation

/// P-256 keypair handling for passkeys: generation, PKCS#8 import/export (the
/// Bitwarden `keyValue`), and ECDSA-SHA256 assertion signing.
///
/// CryptoKit's `P256.Signing.PrivateKey.derRepresentation` *is* the PKCS#8
/// `PrivateKeyInfo` DER (verified by round-trip: the DER carries the
/// `id-ecPublicKey` algorithm OID that only PKCS#8 — not bare SEC1 — includes,
/// and `init(derRepresentation:)` reads it back to an identical key). So no
/// hand-rolled PKCS#8 wrapping is needed.
public enum P256Credential {
    /// Generates a fresh P-256 signing keypair.
    public static func generate() -> P256.Signing.PrivateKey {
        P256.Signing.PrivateKey()
    }

    /// Exports the private key as PKCS#8 DER — Bitwarden's `keyValue` (before
    /// base64url encoding).
    public static func exportPKCS8(_ key: P256.Signing.PrivateKey) -> Data {
        key.derRepresentation
    }

    /// Imports a private key from PKCS#8 DER. Throws
    /// ``PasskeyError/invalidPrivateKey(reason:)`` on malformed input.
    public static func importPKCS8(_ der: Data) throws -> P256.Signing.PrivateKey {
        do {
            return try P256.Signing.PrivateKey(derRepresentation: der)
        } catch {
            throw PasskeyError.invalidPrivateKey(reason: String(describing: error))
        }
    }

    /// Imports a private key from a base64url-encoded PKCS#8 blob (the wire
    /// form of Bitwarden's `keyValue`).
    public static func importPKCS8(base64URL string: String) throws -> P256.Signing.PrivateKey {
        try importPKCS8(try Data(base64URLEncoded: string))
    }

    /// Signs `message` with ECDSA-SHA256, returning the DER-encoded signature
    /// WebAuthn expects. CryptoKit hashes the message internally.
    public static func sign(_ message: Data, with key: P256.Signing.PrivateKey) throws -> Data {
        do {
            return try key.signature(for: message).derRepresentation
        } catch {
            throw PasskeyError.signingFailed(reason: String(describing: error))
        }
    }
}
