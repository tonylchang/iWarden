import CryptoKit
import Foundation

/// Ed25519 keypair handling for passkeys: generation, PKCS#8 import/export
/// (the Bitwarden `keyValue`), and EdDSA assertion signing.
///
/// Unlike P-256, CryptoKit's `Curve25519.Signing.PrivateKey` does **not**
/// expose `derRepresentation` — only the 32-byte raw seed. The PKCS#8
/// wrapping is therefore hand-rolled per RFC 8410 §7:
///
///     PrivateKeyInfo ::= SEQUENCE {
///       version                   INTEGER (0),
///       privateKeyAlgorithm       SEQUENCE { OID id-Ed25519 (1.3.101.112) },
///       privateKey                OCTET STRING {
///         CurvePrivateKey         OCTET STRING (32-byte seed)
///       }
///     }
///
/// Which is the fixed 48-byte prefix `30 2e 02 01 00 30 05 06 03 2b 65 70
/// 04 22 04 20` followed by the 32-byte seed. Parsing validates the prefix
/// before extracting the seed, so a P-256 key (or garbage) is rejected rather
/// than silently misimported.
public enum Ed25519Credential {
    /// The fixed DER prefix for an Ed25519 PKCS#8 PrivateKeyInfo (RFC 8410).
    /// `30 2e` SEQUENCE(46) · `02 01 00` INTEGER 0 · `30 05` SEQUENCE(5) ·
    /// `06 03 2b 65 70` OID 1.3.101.112 · `04 22` OCTET STRING(34) ·
    /// `04 20` OCTET STRING(32).
    private static let pkcs8Prefix = Data([
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
        0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    ])

    /// Generates a fresh Ed25519 signing keypair.
    public static func generate() -> Curve25519.Signing.PrivateKey {
        Curve25519.Signing.PrivateKey()
    }

    /// Exports the private key as PKCS#8 DER — Bitwarden's `keyValue` (before
    /// base64url encoding). 48 bytes: 16-byte prefix + 32-byte seed.
    public static func exportPKCS8(_ key: Curve25519.Signing.PrivateKey) -> Data {
        var der = pkcs8Prefix
        der.append(key.rawRepresentation)
        return der
    }

    /// Imports a private key from PKCS#8 DER. Throws
    /// ``PasskeyError/invalidPrivateKey(reason:)`` when the DER is not a
    /// well-formed Ed25519 PrivateKeyInfo — including when it is actually a
    /// P-256 key, which has a different algorithm OID and structure.
    public static func importPKCS8(_ der: Data) throws -> Curve25519.Signing.PrivateKey {
        guard der.count == pkcs8Prefix.count + 32,
              der.prefix(pkcs8Prefix.count) == pkcs8Prefix else {
            throw PasskeyError.invalidPrivateKey(
                reason: "not an Ed25519 PKCS#8 PrivateKeyInfo (expected 48 bytes with RFC 8410 prefix, got \(der.count))"
            )
        }
        let seed = der.suffix(32)
        do {
            return try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        } catch {
            throw PasskeyError.invalidPrivateKey(reason: String(describing: error))
        }
    }

    /// Imports a private key from a base64url-encoded PKCS#8 blob (the wire
    /// form of Bitwarden's `keyValue`).
    public static func importPKCS8(base64URL string: String) throws -> Curve25519.Signing.PrivateKey {
        try importPKCS8(try Data(base64URLEncoded: string))
    }

    /// Signs `message` with Ed25519, returning the 64-byte raw signature
    /// WebAuthn expects. Ed25519 signs the message directly (no pre-hash);
    /// CryptoKit returns the signature as `Data` rather than a type with
    /// `rawRepresentation`.
    public static func sign(_ message: Data, with key: Curve25519.Signing.PrivateKey) throws -> Data {
        do {
            return try key.signature(for: message)
        } catch {
            throw PasskeyError.signingFailed(reason: String(describing: error))
        }
    }

    /// Whether a PKCS#8 DER blob is an Ed25519 key (as opposed to P-256).
    /// Used for algorithm detection at assertion time — the stored `keyValue`
    /// is self-describing via its algorithm OID, so no metadata field needs
    /// to be trusted for dispatch.
    public static func isEd25519PKCS8(_ der: Data) -> Bool {
        der.count == pkcs8Prefix.count + 32 && der.prefix(pkcs8Prefix.count) == pkcs8Prefix
    }
}
