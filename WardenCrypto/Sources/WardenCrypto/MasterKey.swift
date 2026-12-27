import CryptoKit
import Foundation

/// Bitwarden KDF configuration, reported per user by the server's prelogin
/// endpoint.
public enum KdfConfiguration: Equatable, Sendable {
    case pbkdf2(iterations: UInt32)
    case argon2id(iterations: UInt32, memoryMiB: UInt32, parallelism: UInt32)

    /// Whether this configuration derives a *weaker* key than `pinned` —
    /// used to reject a post-login downgrade. Prelogin is unauthenticated,
    /// so a MITM can report weaker-but-still-in-bounds parameters on a later
    /// login to capture a cheaper-to-crack authorization hash; comparing
    /// against the parameters cached at first login closes that gap above
    /// the absolute `KdfBounds` floor (enforced in WardenAPI's `Models.swift`,
    /// which owns the server-facing parameter validation; WardenCrypto itself
    /// applies no floor — callers must validate before deriving).
    ///
    /// A same-type parameter reduction is a downgrade. A KDF *type* change is
    /// strength-orderable in one direction: Argon2id is memory-hard and PBKDF2
    /// is not, so **Argon2id → PBKDF2 is a downgrade** and is refused (a MITM
    /// could otherwise strip a hardened account down to PBKDF2 to capture a
    /// cheaper-to-crack authorization hash — the very accounts this protects).
    /// PBKDF2 → Argon2id is a strengthening and is allowed. A genuine
    /// user-initiated downgrade can be re-established by signing out and back
    /// in (which re-pins), so refusing it at login is the safe default.
    public func isWeaker(than pinned: KdfConfiguration) -> Bool {
        switch (self, pinned) {
        case let (.pbkdf2(new), .pbkdf2(old)):
            return new < old
        case let (.argon2id(newIter, newMem, _), .argon2id(oldIter, oldMem, _)):
            // Iterations (time) and memory both bound brute-force cost;
            // parallelism does not, so it is not compared.
            return newIter < oldIter || newMem < oldMem
        case (.pbkdf2, .argon2id):
            return true
        case (.argon2id, .pbkdf2):
            return false
        }
    }
}

/// The key derived from the user's email and master password.
///
/// The master key never leaves the device: it unwraps the user's vault key
/// and produces the authorization hash sent to the identity server at login.
/// Its bytes live in ``SecureBytes`` so they are zeroed when the key is
/// released instead of lingering in freed heap memory.
public struct MasterKey: Equatable, Sendable {
    /// 32 bytes of derived key material.
    let keyBytes: SecureBytes

    /// Unscrubbed `Data` copy of the key; cold paths and tests only.
    public var keyMaterial: Data { keyBytes.data }

    /// Timing-safe equality so verifying a re-derived key against a stored one
    /// cannot leak a matching-prefix length through comparison timing.
    public static func == (lhs: MasterKey, rhs: MasterKey) -> Bool {
        lhs.keyBytes == rhs.keyBytes
    }

    /// Accepts previously derived key material, e.g. restored from secure
    /// storage for biometric unlock. The caller keeps ownership of
    /// `keyMaterial` and should `zeroize()` it if it owns the buffer.
    public init(keyMaterial: Data) throws {
        guard keyMaterial.count == 32 else {
            throw CryptoError.invalidKeyLength(actual: keyMaterial.count)
        }
        self.keyBytes = SecureBytes(keyMaterial)
    }

    /// Derives the master key. Bitwarden salts the KDF with the normalized
    /// (trimmed, lowercased) email address.
    public static func derive(masterPassword: String, email: String, kdf: KdfConfiguration) throws -> MasterKey {
        let salt = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return try derive(masterPassword: masterPassword, salt: salt, kdf: kdf)
    }

    /// Current password prelogin can provide an explicit salt. It is used
    /// verbatim, unlike an email address; Argon2 hashes its UTF-8 bytes first.
    public static func derive(masterPassword: String, salt: String, kdf: KdfConfiguration) throws -> MasterKey {
        switch kdf {
        case .pbkdf2(let iterations):
            var key = try Pbkdf2.deriveKey(
                password: Data(masterPassword.utf8),
                salt: Data(salt.utf8),
                iterations: iterations,
                outputByteCount: 32
            )
            defer { key.zeroize() }
            return try MasterKey(keyMaterial: key)
        case let .argon2id(iterations, memoryMiB, parallelism):
            guard memoryMiB >= 1, memoryMiB <= UInt32.max / 1024 else {
                throw CryptoError.invalidKdfParameters(reason: "Argon2 memory out of range")
            }
            // Bitwarden salts Argon2id with SHA-256 of the normalized email.
            let saltHash = Data(SHA256.hash(data: Data(salt.utf8)))
            var key = try Argon2id.hash(
                password: Data(masterPassword.utf8),
                salt: saltHash,
                iterations: iterations,
                memoryKiB: memoryMiB * 1024,
                parallelism: parallelism,
                outputByteCount: 32
            )
            defer { key.zeroize() }
            return try MasterKey(keyMaterial: key)
        }
    }

    /// Derives a master key from a password and an explicit PBKDF2 salt
    /// string, as used by Bitwarden's password-protected vault export — whose
    /// salt is a random per-file value rather than the account email. The salt
    /// is used verbatim as UTF-8 bytes (it is NOT base64-decoded), matching
    /// Bitwarden's format. Combine with ``stretched()`` to get the export key.
    public static func derive(masterPassword: String, pbkdf2Salt salt: String, iterations: UInt32) throws -> MasterKey {
        var key = try Pbkdf2.deriveKey(
            password: Data(masterPassword.utf8),
            salt: Data(salt.utf8),
            iterations: iterations,
            outputByteCount: 32
        )
        defer { key.zeroize() }
        return try MasterKey(keyMaterial: key)
    }

    /// Expands the 32-byte master key into a 64-byte authenticated key via
    /// HKDF-SHA-256 (expand-only, infos "enc" and "mac"), matching
    /// Bitwarden's key stretching.
    public func stretched() -> SymmetricCryptoKey {
        SymmetricCryptoKey(encryptionKeyBytes: hkdfExpand(info: "enc"), macKeyBytes: hkdfExpand(info: "mac"))
    }

    private func hkdfExpand(info: String) -> SecureBytes {
        // CryptoKit's SymmetricKey scrubs its own storage; SecureBytes takes
        // the only other copy.
        SecureBytes(HKDF<SHA256>.expand(
            pseudoRandomKey: keyBytes,
            info: Data(info.utf8),
            outputByteCount: 32
        ))
    }

    /// The base64 hash sent to the identity server at login: PBKDF2-SHA-256
    /// over the master key, salted with the password, one round.
    public func serverAuthorizationHash(masterPassword: String) throws -> String {
        try authorizationHash(masterPassword: masterPassword, iterations: 1)
    }

    /// The variant stored locally for offline master-password verification
    /// (two rounds, so the server hash can never be replayed from disk).
    public func localAuthorizationHash(masterPassword: String) throws -> String {
        try authorizationHash(masterPassword: masterPassword, iterations: 2)
    }

    private func authorizationHash(masterPassword: String, iterations: UInt32) throws -> String {
        var derived = try Pbkdf2.deriveKey(
            password: keyBytes,
            salt: Data(masterPassword.utf8),
            iterations: iterations,
            outputByteCount: 32
        )
        defer { derived.zeroize() }
        return derived.base64EncodedString()
    }

    /// Unwraps the protected user vault key delivered at login/sync.
    ///
    /// Current accounts wrap the 64-byte user key with the stretched master
    /// key (type 2); legacy accounts wrap it with the unstretched master key
    /// (type 0).
    public func decryptUserKey(_ protectedUserKey: EncString) throws -> SymmetricCryptoKey {
        switch protectedUserKey {
        case .aesCbc256Hmac:
            var material = try stretched().decrypt(protectedUserKey)
            defer { material.zeroize() }
            return try SymmetricCryptoKey(keyMaterial: material)
        case .aesCbc256:
            let legacyKey = SymmetricCryptoKey(encryptionKeyBytes: keyBytes, macKeyBytes: nil)
            var material = try legacyKey.decrypt(protectedUserKey)
            defer { material.zeroize() }
            return try SymmetricCryptoKey(keyMaterial: material)
        default:
            throw CryptoError.keyTypeMismatch
        }
    }

    /// Wraps a user key under the stretched master key — the "protected user
    /// key" (`key` field). Inverse of ``decryptUserKey(_:)``; used by key
    /// rotation to re-wrap a freshly generated user key. Always produces the
    /// current (type-2, stretched) form.
    public func encryptUserKey(_ userKey: SymmetricCryptoKey) throws -> EncString {
        var material = userKey.keyMaterial
        defer { material.zeroize() }
        return try stretched().encrypt(material)
    }
}
