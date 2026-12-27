import Foundation
import Security

/// The account's RSA-2048 private key, delivered at login as an EncString
/// (`privateKey`) wrapping a PKCS#8 DER blob under the user key.
///
/// Its only job in the Bitwarden model is unwrapping symmetric keys that
/// were shared *to* this account — organization/collection keys arrive as
/// RSA EncStrings (type 4 OAEP-SHA-1 in practice, type 3 OAEP-SHA-256 also
/// valid). Nothing in v1 consumes those yet, so callers should construct
/// this on demand rather than holding it for the session.
///
/// `SecKey` is an immutable, thread-safe CF object, hence the unchecked
/// Sendable conformance.
public struct RsaPrivateKey: @unchecked Sendable {
    private let key: SecKey

    private init(key: SecKey) { self.key = key }

    /// Generates a fresh RSA-2048 keypair for a new account (account creation).
    /// Draws from the system CSPRNG via `SecKeyCreateRandomKey`.
    public static func generate() throws -> RsaPrivateKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            let reason = (error?.takeRetainedValue()).map(String.init(describing:)) ?? "SecKeyCreateRandomKey failed"
            throw CryptoError.invalidRsaKey(reason: reason)
        }
        return RsaPrivateKey(key: key)
    }

    /// The private key as PKCS#8 `PrivateKeyInfo` DER — Bitwarden's wire format,
    /// which the account's protected private key wraps under the user key.
    /// `SecKeyCopyExternalRepresentation` yields the bare PKCS#1 `RSAPrivateKey`,
    /// so it's wrapped in the PKCS#8 envelope.
    public func privateKeyPKCS8() throws -> Data {
        var error: Unmanaged<CFError>?
        guard let pkcs1 = SecKeyCopyExternalRepresentation(key, &error) as Data? else {
            let reason = (error?.takeRetainedValue()).map(String.init(describing:)) ?? "could not export the private key"
            throw CryptoError.invalidRsaKey(reason: reason)
        }
        return Self.pkcs8(fromPkcs1: pkcs1)
    }

    /// Parses an RSA private key in PKCS#8 DER (Bitwarden's wire format).
    /// A bare PKCS#1 `RSAPrivateKey` is accepted too, for robustness.
    public init(der: Data) throws {
        // SecKeyCreateWithData wants PKCS#1; unwrap the PKCS#8 envelope if
        // present, otherwise try the bytes as-is. A PKCS#8 parse failure that
        // isn't simply "not PKCS#8" is surfaced rather than silently retried
        // as raw PKCS#1 — the previous `try?` masked real format errors.
        let pkcs1: Data
        if let unwrapped = try? Self.pkcs1(fromPkcs8: der) {
            pkcs1 = unwrapped
        } else {
            // Not valid PKCS#8 — could be bare PKCS#1 or garbage. Let
            // SecKeyCreateWithData make the final determination.
            pkcs1 = der
        }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(pkcs1 as CFData, attributes as CFDictionary, &error) else {
            // The CFError's description can include lengths but no key bytes.
            let reason = (error?.takeRetainedValue()).map(String.init(describing:)) ?? "SecKeyCreateWithData failed"
            throw CryptoError.invalidRsaKey(reason: reason)
        }
        self.key = key
    }

    /// Unwraps the protected private key delivered at login with the user
    /// key, scrubbing the transient plaintext DER afterwards.
    public init(protectedPrivateKey: EncString, userKey: SymmetricCryptoKey) throws {
        var der = try userKey.decrypt(protectedPrivateKey)
        defer { der.zeroize() }
        try self.init(der: der)
    }

    /// Decrypts an RSA EncString (a shared symmetric key). The caller owns
    /// the returned plaintext and should capture it into a
    /// ``SymmetricCryptoKey`` and `zeroize()` its copy.
    public func decrypt(_ encString: EncString) throws -> Data {
        let ciphertext: Data
        let algorithm: SecKeyAlgorithm
        switch encString {
        case .rsa2048OaepSha256(let payload):
            ciphertext = payload
            algorithm = .rsaEncryptionOAEPSHA256
        case .rsa2048OaepSha1(let payload):
            ciphertext = payload
            algorithm = .rsaEncryptionOAEPSHA1
        case .rsa2048OaepSha256Hmac, .rsa2048OaepSha1Hmac:
            // Deprecated by Bitwarden and unsupported by its SDK; refusing
            // matches the reference behavior.
            throw CryptoError.unsupportedOperation("HMAC RSA EncStrings (types 5/6) are not supported")
        case .aesCbc256, .aesCbc128Hmac, .aesCbc256Hmac:
            throw CryptoError.keyTypeMismatch
        }
        var error: Unmanaged<CFError>?
        guard let plaintext = SecKeyCreateDecryptedData(key, algorithm, ciphertext as CFData, &error) else {
            throw CryptoError.decryptionFailed
        }
        return plaintext as Data
    }

    /// Convenience for the primary use case: unwraps a shared symmetric
    /// (organization) key, scrubbing the intermediate plaintext.
    public func decryptSharedKey(_ encString: EncString) throws -> SymmetricCryptoKey {
        var material = try decrypt(encString)
        defer { material.zeroize() }
        return try SymmetricCryptoKey(keyMaterial: material)
    }

    /// The matching public key, primarily so tests (and a future key
    /// health-check) can round-trip without server participation.
    public func publicKey() throws -> SecKey {
        guard let publicKey = SecKeyCopyPublicKey(key) else {
            throw CryptoError.invalidRsaKey(reason: "could not derive the public key")
        }
        return publicKey
    }

    /// The public key as `SubjectPublicKeyInfo` (SPKI) DER — the form
    /// Bitwarden exports and feeds to the account-fingerprint derivation.
    /// `SecKeyCopyExternalRepresentation` yields the bare PKCS#1
    /// `RSAPublicKey`, so it's wrapped in the rsaEncryption SPKI envelope.
    public func publicKeySPKI() throws -> Data {
        var error: Unmanaged<CFError>?
        guard let pkcs1 = SecKeyCopyExternalRepresentation(try publicKey(), &error) as Data? else {
            throw CryptoError.invalidRsaKey(reason: "could not export the public key")
        }
        return Self.spki(fromPkcs1: pkcs1)
    }

    /// Wraps a PKCS#1 `RSAPublicKey` in an SPKI `SubjectPublicKeyInfo`:
    ///
    ///     SEQUENCE {
    ///         SEQUENCE { OID 1.2.840.113549.1.1.1 (rsaEncryption), NULL },
    ///         BIT STRING { <PKCS#1 RSAPublicKey> }
    ///     }
    static func spki(fromPkcs1 pkcs1: Data) -> Data {
        // Fixed rsaEncryption AlgorithmIdentifier (OID + NULL params).
        let algorithmIdentifier = Data([
            0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
        ])
        // BIT STRING carries a leading "unused bits" octet, always 0 here.
        let subjectPublicKey = derElement(tag: 0x03, body: Data([0x00]) + pkcs1)
        return derElement(tag: 0x30, body: algorithmIdentifier + subjectPublicKey)
    }

    /// `tag || DER-length || body`.
    static func derElement(tag: UInt8, body: Data) -> Data {
        Data([tag]) + derLength(body.count) + body
    }

    /// Definite-form DER length: short form under 128, else long form.
    static func derLength(_ count: Int) -> Data {
        if count < 0x80 { return Data([UInt8(count)]) }
        var value = count
        var bytes: [UInt8] = []
        while value > 0 {
            bytes.insert(UInt8(value & 0xFF), at: 0)
            value >>= 8
        }
        return Data([UInt8(0x80 | bytes.count)] + bytes)
    }

    // MARK: PKCS#8 unwrapping

    /// Extracts the inner PKCS#1 `RSAPrivateKey` from a PKCS#8
    /// `PrivateKeyInfo`:
    ///
    ///     SEQUENCE {
    ///         INTEGER 0,
    ///         SEQUENCE { OID 1.2.840.113549.1.1.1 (rsaEncryption), NULL },
    ///         OCTET STRING { RSAPrivateKey }
    ///     }
    ///
    /// Only the DER subset this fixed shape needs is implemented.
    static func pkcs1(fromPkcs8 der: Data) throws -> Data {
        var outer = DerReader(der)
        var body = DerReader(try outer.read(tag: 0x30)) // PrivateKeyInfo
        let version = try body.read(tag: 0x02)
        guard version == Data([0x00]) else {
            throw CryptoError.invalidRsaKey(reason: "unsupported PKCS#8 version")
        }
        let algorithm = try body.read(tag: 0x30)
        let rsaEncryptionOID = Data([0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01])
        guard algorithm.starts(with: rsaEncryptionOID) else {
            throw CryptoError.invalidRsaKey(reason: "not an rsaEncryption key")
        }
        return try body.read(tag: 0x04) // the PKCS#1 payload
    }

    /// Wraps a PKCS#1 `RSAPrivateKey` in a PKCS#8 `PrivateKeyInfo` — the inverse
    /// of ``pkcs1(fromPkcs8:)``.
    static func pkcs8(fromPkcs1 pkcs1: Data) -> Data {
        let version = Data([0x02, 0x01, 0x00]) // INTEGER 0
        let algorithmIdentifier = Data([
            0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
        ])
        let privateKeyOctet = derElement(tag: 0x04, body: pkcs1)
        return derElement(tag: 0x30, body: version + algorithmIdentifier + privateKeyOctet)
    }

}

/// An RSA-2048 public key — a *peer's*, parsed from SPKI DER — for encrypting
/// a small payload TO that peer. This is the granting half of Bitwarden key
/// sharing (emergency access, org invites); the receiving half is
/// ``RsaPrivateKey``. `SecKey` is thread-safe, hence unchecked Sendable.
public struct RsaPublicKey: @unchecked Sendable {
    /// OAEP digest → Bitwarden RSA EncString type: SHA-1 is type 4 (the
    /// format shared org/emergency keys use in practice); SHA-256 is type 3.
    public enum OAEPHash: Sendable { case sha1, sha256 }

    private let key: SecKey

    /// Parses a public key in SPKI DER (`SubjectPublicKeyInfo`) — the form
    /// Bitwarden distributes public keys in — into a usable RSA key.
    public init(spki der: Data) throws {
        let pkcs1 = try Self.pkcs1(fromSPKI: der)
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(pkcs1 as CFData, attributes as CFDictionary, &error) else {
            let reason = (error?.takeRetainedValue()).map(String.init(describing:)) ?? "SecKeyCreateWithData failed"
            throw CryptoError.invalidRsaKey(reason: reason)
        }
        self.key = key
    }

    /// RSA-OAEP-encrypts `plaintext` to this key, returning the matching
    /// Bitwarden RSA `EncString`. A 2048-bit key admits up to ~214 bytes
    /// (SHA-1), ample for a 64-byte symmetric key.
    public func encrypt(_ plaintext: Data, using oaep: OAEPHash = .sha1) throws -> EncString {
        let algorithm: SecKeyAlgorithm = oaep == .sha1 ? .rsaEncryptionOAEPSHA1 : .rsaEncryptionOAEPSHA256
        guard SecKeyIsAlgorithmSupported(key, .encrypt, algorithm) else {
            throw CryptoError.unsupportedOperation("RSA-OAEP encryption is unsupported for this key")
        }
        var error: Unmanaged<CFError>?
        guard let ciphertext = SecKeyCreateEncryptedData(key, algorithm, plaintext as CFData, &error) as Data? else {
            throw CryptoError.encryptionFailed
        }
        return oaep == .sha1
            ? .rsa2048OaepSha1(ciphertext: ciphertext)
            : .rsa2048OaepSha256(ciphertext: ciphertext)
    }

    /// Extracts the inner PKCS#1 `RSAPublicKey` from an SPKI
    /// `SubjectPublicKeyInfo`:
    ///
    ///     SEQUENCE {
    ///         SEQUENCE { OID 1.2.840.113549.1.1.1 (rsaEncryption), NULL },
    ///         BIT STRING { RSAPublicKey }   // leading 0x00 unused-bits octet
    ///     }
    static func pkcs1(fromSPKI der: Data) throws -> Data {
        var outer = DerReader(der)
        var body = DerReader(try outer.read(tag: 0x30)) // SubjectPublicKeyInfo
        _ = try body.read(tag: 0x30)                     // algorithmIdentifier (skipped)
        let bitString = try body.read(tag: 0x03)         // subjectPublicKey
        guard bitString.first == 0x00 else {
            throw CryptoError.invalidRsaKey(reason: "unexpected BIT STRING padding")
        }
        return Data(bitString.dropFirst())
    }
}

/// Minimal DER cursor: reads one `tag || length || value` element at a time,
/// supporting short- and long-form definite lengths. File-scoped so both
/// ``RsaPrivateKey`` and ``RsaPublicKey`` can walk DER.
private struct DerReader {
    private let data: Data
    private var index: Data.Index

    init(_ data: Data) {
        self.data = data
        self.index = data.startIndex
    }

    mutating func read(tag expected: UInt8) throws -> Data {
        guard index < data.endIndex, data[index] == expected else {
            throw CryptoError.invalidRsaKey(reason: "unexpected DER structure")
        }
        index = data.index(after: index)
        let length = try readLength()
        guard length <= data.distance(from: index, to: data.endIndex) else {
            throw CryptoError.invalidRsaKey(reason: "DER length exceeds input")
        }
        let end = data.index(index, offsetBy: length)
        defer { index = end }
        return data.subdata(in: index..<end)
    }

    private mutating func readLength() throws -> Int {
        guard index < data.endIndex else {
            throw CryptoError.invalidRsaKey(reason: "truncated DER length")
        }
        let first = data[index]
        index = data.index(after: index)
        if first & 0x80 == 0 { return Int(first) }
        let byteCount = Int(first & 0x7F)
        guard byteCount > 0, byteCount <= 4,
              data.distance(from: index, to: data.endIndex) >= byteCount else {
            throw CryptoError.invalidRsaKey(reason: "invalid DER length")
        }
        var length = 0
        for _ in 0..<byteCount {
            length = length << 8 | Int(data[index])
            index = data.index(after: index)
        }
        return length
    }
}
