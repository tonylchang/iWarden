import CryptoKit
import Foundation
import Security
import WardenCrypto

/// Wraps the vault user key under a PIN-derived key so PIN unlock never
/// stores the vault key in cleartext: Argon2id turns the PIN into a
/// key-encryption key, and AES-GCM provides authenticated wrapping — a
/// failed tag check means a wrong PIN.
///
/// A short numeric PIN is inherently brute-forceable offline, which is why
/// the KDF is deliberately memory-hard and the wrapped blob lives in the
/// Keychain marked this-device-only (never in backups).
public enum PinKeyWrapper {
    public struct WrappedKey: Codable, Equatable, Sendable {
        public let salt: Data
        public let iterations: UInt32
        public let memoryKiB: UInt32
        public let parallelism: UInt32
        /// AES-GCM combined representation (nonce, ciphertext, tag).
        public let sealedBox: Data
    }

    /// KDF parameters for new PIN wraps. 32 MiB / t=3 / p=4 — above OWASP's
    /// 19 MiB Argon2id minimum (the previous 16 MiB was below it). Existing
    /// wrapped blobs store their own parameters and `unwrap` reads them from
    /// the blob, so this only affects newly enrolled PINs; older wraps remain
    /// unlockable and are transparently re-wrapped at the next PIN change.
    static let iterations: UInt32 = 3
    static let memoryKiB: UInt32 = 32 * 1024
    static let parallelism: UInt32 = 4

    /// Upper bounds on parameters read back from a stored (hence untrusted, in
    /// case of tampering) blob. Generous enough to allow future parameter
    /// upgrades, tight enough that a corrupted blob can't drive a
    /// multi-gigabyte Argon2 allocation and crash the app on every unlock.
    static let maxIterations: UInt32 = 100
    static let maxMemoryKiB: UInt32 = 1024 * 1024 // 1 GiB
    static let maxParallelism: UInt32 = 16

    public static func wrap(userKeyMaterial: Data, pin: String) throws -> WrappedKey {
        guard !pin.isEmpty else { throw WardenSecurityError.invalidPin }
        var saltBytes = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, saltBytes.count, &saltBytes) == errSecSuccess else {
            throw WardenSecurityError.keyWrappingFailed
        }
        let salt = Data(saltBytes)
        let wrappingKey = try wrappingKey(
            pin: pin, salt: salt,
            iterations: iterations, memoryKiB: memoryKiB, parallelism: parallelism
        )
        let sealed = try AES.GCM.seal(userKeyMaterial, using: wrappingKey)
        guard let combined = sealed.combined else { throw WardenSecurityError.keyWrappingFailed }
        return WrappedKey(
            salt: salt,
            iterations: iterations,
            memoryKiB: memoryKiB,
            parallelism: parallelism,
            sealedBox: combined
        )
    }

    public static func unwrap(_ wrapped: WrappedKey, pin: String) throws -> Data {
        guard wrapped.iterations >= 1, wrapped.iterations <= maxIterations,
              wrapped.memoryKiB <= maxMemoryKiB,
              wrapped.parallelism >= 1, wrapped.parallelism <= maxParallelism,
              wrapped.memoryKiB >= 8 * wrapped.parallelism,
              wrapped.salt.count >= 8 else {
            // Out-of-range parameters mean a tampered/corrupt blob, not a
            // wrong PIN — reject before running the KDF.
            throw WardenSecurityError.corruptWrappedKey
        }
        // A structurally malformed sealed box is corruption, not a wrong PIN,
        // so it must not count against the attempt limit; only an
        // authentication-tag failure on a well-formed box means the PIN was
        // wrong.
        let box: AES.GCM.SealedBox
        do {
            box = try AES.GCM.SealedBox(combined: wrapped.sealedBox)
        } catch {
            throw WardenSecurityError.corruptWrappedKey
        }
        let wrappingKey = try wrappingKey(
            pin: pin, salt: wrapped.salt,
            iterations: wrapped.iterations, memoryKiB: wrapped.memoryKiB, parallelism: wrapped.parallelism
        )
        do {
            return try AES.GCM.open(box, using: wrappingKey)
        } catch {
            throw WardenSecurityError.invalidPin
        }
    }

    private static func wrappingKey(
        pin: String,
        salt: Data,
        iterations: UInt32,
        memoryKiB: UInt32,
        parallelism: UInt32
    ) throws -> SymmetricKey {
        var derived = try Argon2id.hash(
            password: Data(pin.utf8),
            salt: salt,
            iterations: iterations,
            memoryKiB: memoryKiB,
            parallelism: parallelism,
            outputByteCount: 32
        )
        defer { derived.zeroize() }
        return SymmetricKey(data: derived)
    }
}
