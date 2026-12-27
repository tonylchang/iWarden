import CryptoKit
import Foundation
import Security

/// A Bitwarden symmetric vault key.
///
/// Current-format keys are 64 bytes: a 32-byte AES-256 encryption key
/// followed by a 32-byte HMAC-SHA-256 key (encrypt-then-MAC). Legacy 32-byte
/// keys carry no MAC key and can only handle unauthenticated type-0
/// EncStrings. AES-128 keys are not supported, matching Bitwarden's SDK.
///
/// Key bytes live in ``SecureBytes`` so they are zeroed when the key is
/// released (e.g. on vault lock) instead of lingering in freed heap memory.
public struct SymmetricCryptoKey: Equatable, Sendable {
    let encryptionKeyBytes: SecureBytes
    let macKeyBytes: SecureBytes?

    /// Accepts the raw 32- or 64-byte key blob produced by unwrapping a
    /// protected key. The caller keeps ownership of `keyMaterial` and should
    /// `zeroize()` it if it owns the buffer.
    public init(keyMaterial: Data) throws {
        switch keyMaterial.count {
        case 32:
            encryptionKeyBytes = SecureBytes(keyMaterial)
            macKeyBytes = nil
        case 64:
            encryptionKeyBytes = SecureBytes(keyMaterial.prefix(32))
            macKeyBytes = SecureBytes(keyMaterial.suffix(32))
        default:
            throw CryptoError.invalidKeyLength(actual: keyMaterial.count)
        }
    }

    init(encryptionKeyBytes: SecureBytes, macKeyBytes: SecureBytes?) {
        self.encryptionKeyBytes = encryptionKeyBytes
        self.macKeyBytes = macKeyBytes
    }

    /// Unscrubbed `Data` copy of the AES key; tests only.
    public var encryptionKey: Data { encryptionKeyBytes.data }

    /// Unscrubbed `Data` copy of the MAC key; tests only.
    public var macKey: Data? { macKeyBytes?.data }

    /// The concatenated raw key bytes, as carried inside a protected key
    /// blob. An unscrubbed `Data` copy — tests and ciphertext-producing
    /// paths only; anything handing the plaintext key to another API
    /// (keychain enrollment, PIN wrapping) must use ``withKeyMaterial(_:)``
    /// so the copy is scrubbed afterwards.
    public var keyMaterial: Data { concatenatedKeyMaterial() }

    /// Runs `body` with a transient `Data` copy of the concatenated key
    /// bytes and scrubs that copy before returning. For paths that must hand
    /// the key to `Data`-taking APIs without leaving it in unscrubbed heap
    /// memory. `body` must not retain the value past its return — an escaped
    /// reference would be CoW-detached from the buffer being scrubbed.
    public func withKeyMaterial<R>(_ body: (Data) throws -> R) rethrows -> R {
        var material = concatenatedKeyMaterial()
        defer { material.zeroize() }
        return try body(material)
    }

    /// Builds the 32/64-byte blob in a single allocation, so scrubbing it
    /// leaves no intermediate part-copies behind.
    private func concatenatedKeyMaterial() -> Data {
        var material = Data(capacity: encryptionKeyBytes.count + (macKeyBytes?.count ?? 0))
        encryptionKeyBytes.withUnsafeBytes { material.append(contentsOf: $0) }
        macKeyBytes?.withUnsafeBytes { material.append(contentsOf: $0) }
        return material
    }

    /// Timing-safe equality: comparing secret key bytes must not leak the
    /// length of a matching prefix. Whether a MAC key is present is a
    /// structural (non-secret) property, so it may be branched on directly.
    public static func == (lhs: SymmetricCryptoKey, rhs: SymmetricCryptoKey) -> Bool {
        let encryptionEqual = lhs.encryptionKeyBytes == rhs.encryptionKeyBytes
        let macEqual: Bool
        switch (lhs.macKeyBytes, rhs.macKeyBytes) {
        case (nil, nil): macEqual = true
        case let (left?, right?): macEqual = left == right
        default: macEqual = false
        }
        return encryptionEqual && macEqual
    }

    /// Generates a fresh 64-byte authenticated key from the system CSPRNG.
    public static func generate() throws -> SymmetricCryptoKey {
        var material = try Data(randomBytes: 64)
        defer { material.zeroize() }
        return try SymmetricCryptoKey(keyMaterial: material)
    }
}

extension SymmetricCryptoKey {
    /// Resolves an item's optional wrapped content key. A present but invalid
    /// key must fail closed; treating corruption as an absent key can orphan
    /// fields on the next write or silently omit them from a backup.
    public func contentKey(wrappedKey: String?) throws -> SymmetricCryptoKey {
        guard let wrappedKey else { return self }
        return try unwrapKey(EncString(parsing: wrappedKey))
    }

    /// Decrypts a symmetric EncString, verifying its MAC before touching the
    /// ciphertext.
    public func decrypt(_ encString: EncString) throws -> Data {
        switch encString {
        case let .aesCbc256(iv, ciphertext):
            // Only legacy MAC-less keys may decrypt unauthenticated payloads;
            // pairing an authenticated key with type 0 is a downgrade signal.
            guard macKeyBytes == nil else { throw CryptoError.keyTypeMismatch }
            return try AesCbc.decrypt(key: encryptionKeyBytes, iv: iv, ciphertext: ciphertext)
        case let .aesCbc256Hmac(iv, ciphertext, mac):
            guard let macKeyBytes else { throw CryptoError.keyTypeMismatch }
            var authenticated = iv
            authenticated.append(ciphertext)
            guard HMAC<SHA256>.isValidAuthenticationCode(
                mac,
                authenticating: authenticated,
                using: SymmetricKey(data: macKeyBytes)
            ) else {
                throw CryptoError.macValidationFailed
            }
            return try AesCbc.decrypt(key: encryptionKeyBytes, iv: iv, ciphertext: ciphertext)
        case .aesCbc128Hmac:
            throw CryptoError.unsupportedOperation("AES-128 EncStrings (type 1) are not supported")
        case .rsa2048OaepSha256, .rsa2048OaepSha1, .rsa2048OaepSha256Hmac, .rsa2048OaepSha1Hmac:
            throw CryptoError.keyTypeMismatch
        }
    }

    /// Decrypts and UTF-8 decodes, for the string fields vault items use.
    public func decryptUTF8(_ encString: EncString) throws -> String {
        guard let string = String(data: try decrypt(encString), encoding: .utf8) else {
            throw CryptoError.decryptionFailed
        }
        return string
    }

    /// Unwraps a wrapped symmetric key (a per-cipher key, attachment key, …)
    /// that was encrypted under *this* key into a fresh `SymmetricCryptoKey`.
    /// The intermediate key material is zeroed before returning.
    public func unwrapKey(_ encString: EncString) throws -> SymmetricCryptoKey {
        var material = try decrypt(encString)
        defer { material.zeroize() }
        return try SymmetricCryptoKey(keyMaterial: material)
    }

    /// Encrypts to the standard type-2 format with a fresh random IV.
    public func encrypt(_ plaintext: Data) throws -> EncString {
        try encrypt(plaintext, iv: Data(randomBytes: 16))
    }

    /// Fixed-IV variant, internal so compatibility tests can replay fixtures.
    func encrypt(_ plaintext: Data, iv: Data) throws -> EncString {
        guard let macKeyBytes else { throw CryptoError.keyTypeMismatch }
        let ciphertext = try AesCbc.encrypt(key: encryptionKeyBytes, iv: iv, plaintext: plaintext)
        var authenticated = iv
        authenticated.append(ciphertext)
        let mac = Data(HMAC<SHA256>.authenticationCode(for: authenticated, using: SymmetricKey(data: macKeyBytes)))
        return .aesCbc256Hmac(iv: iv, ciphertext: ciphertext, mac: mac)
    }
}

extension Data {
    /// Fills from the system CSPRNG (Security framework).
    init(randomBytes count: Int) throws {
        var bytes = [UInt8](repeating: 0, count: count)
        guard SecRandomCopyBytes(kSecRandomDefault, count, &bytes) == errSecSuccess else {
            throw CryptoError.randomGenerationFailed
        }
        self.init(bytes)
    }
}
