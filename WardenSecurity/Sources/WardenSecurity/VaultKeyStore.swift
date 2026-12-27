import Foundation
import CryptoKit
import LocalAuthentication
import WardenCrypto

/// Custody of the vault user key for quick unlock. Two mechanisms, both of
/// which unwrap rather than expose the key:
///
/// - Biometric: the key lives in a Keychain item whose access control
///   requires the currently enrolled biometrics (and a device passcode);
///   the Keychain's hardware-backed encryption is the wrap.
/// - PIN: the key is wrapped by ``PinKeyWrapper`` (Argon2id + AES-GCM) and
///   only the wrapped blob is stored.
public struct VaultKeyStore: Sendable {
    private let keychain: KeychainClient
    private let coordinationDirectory: URL?
    private let requiresCoordination: Bool
    public enum Failure: Error, LocalizedError {
        case coordinationUnavailable, busy
        public var errorDescription: String? {
            switch self {
            case .coordinationUnavailable:
                return "PIN security state is unavailable. Unlock with your master password."
            case .busy:
                return "Another PIN operation is still running. Try again or use your master password."
            }
        }
    }

    // Per-account quick-unlock slots, keyed by profileId so no account can
    // read another's wrapped key. See docs/design/ACCOUNT_SWITCHING.md.
    private static func biometricKey(_ profileId: String) -> KeychainKey {
        KeychainKey(account: "vault-key.biometric.\(profileId)", policy: .biometryCurrentSet)
    }
    private static func pinKey(_ profileId: String) -> KeychainKey {
        KeychainKey(account: "vault-key.pin.\(profileId)", policy: .whenUnlockedThisDeviceOnly)
    }
    private static func pinFailureCountKey(_ profileId: String) -> KeychainKey {
        KeychainKey(account: "vault-key.pin.failures.\(profileId)", policy: .whenUnlockedThisDeviceOnly)
    }

    // Pre-multi-account fixed slots, migrated on first launch after the upgrade.
    private static let legacyBiometricKey = KeychainKey(account: "vault-key.biometric", policy: .biometryCurrentSet)
    private static let legacyPinKey = KeychainKey(account: "vault-key.pin", policy: .whenUnlockedThisDeviceOnly)
    private static let legacyPinFailureCountKey = KeychainKey(account: "vault-key.pin.failures", policy: .whenUnlockedThisDeviceOnly)

    /// Consecutive wrong-PIN attempts allowed before PIN unlock is disabled
    /// and the user must fall back to their master password. Matches the
    /// official Bitwarden clients' behavior.
    public static let maxPinAttempts = 5

    /// Production app/extension instances require their shared App Group
    /// directory. Only unshared test backends may omit coordination.
    public init(keychain: KeychainClient, coordinationDirectory: URL? = nil, requiresCoordination: Bool = false) {
        self.keychain = keychain
        self.coordinationDirectory = coordinationDirectory
        self.requiresCoordination = requiresCoordination
    }

    private func pinTransaction<T>(profileId: String?, _ body: () throws -> T) throws -> T {
        if let directory = coordinationDirectory {
            let name = profileId.map { SHA256.hash(data: Data($0.utf8)).map { String(format: "%02x", $0) }.joined() } ?? "legacy"
            do {
                return try ProcessFileLock.withLock(at: directory.appendingPathComponent("pin-" + name + ".lock"),
                                                    timeout: .seconds(10), body)
            } catch ProcessFileLock.Failure.timeout { throw Failure.busy }
            catch ProcessFileLock.Failure.unavailable { throw Failure.coordinationUnavailable }
        }
        guard !requiresCoordination else { throw Failure.coordinationUnavailable }
        return try body()
    }

    // MARK: Biometric unlock

    public func enableBiometricUnlock(userKeyMaterial: Data, profileId: String) throws {
        try keychain.set(userKeyMaterial, for: Self.biometricKey(profileId))
    }

    public func isBiometricUnlockEnabled(profileId: String) -> Bool {
        (try? keychain.containsItem(for: Self.biometricKey(profileId))) ?? false
    }

    /// Reads the key through a biometry-gated Keychain item. Pass a context
    /// that already evaluated `.deviceOwnerAuthenticationWithBiometrics` to
    /// avoid a second prompt.
    public func userKeyWithBiometrics(context: LAContext, profileId: String) throws -> Data {
        guard let data = try keychain.data(for: Self.biometricKey(profileId), context: context) else {
            throw WardenSecurityError.biometricsUnavailable
        }
        return data
    }

    public func disableBiometricUnlock(profileId: String) throws {
        try keychain.removeItem(for: Self.biometricKey(profileId))
    }

    // MARK: PIN unlock

    public func enablePinUnlock(userKeyMaterial: Data, pin: String, profileId: String) throws {
        let wrapped = try PinKeyWrapper.wrap(userKeyMaterial: userKeyMaterial, pin: pin)
        try pinTransaction(profileId: profileId) {
            // Do not install a new wrap if its attempt state cannot be reset.
            try keychain.removeItem(for: Self.pinFailureCountKey(profileId))
            try keychain.set(try JSONEncoder().encode(wrapped), for: Self.pinKey(profileId))
        }
    }

    public func isPinUnlockEnabled(profileId: String) -> Bool {
        guard coordinationDirectory != nil || !requiresCoordination else { return false }
        // Advisory UI reads never wait for a KDF. Actual unlock rechecks the
        // wrap and counter together under the shared lease.
        return (try? keychain.containsItem(for: Self.pinKey(profileId))) ?? false
    }

    /// Attempts left before PIN unlock disables itself; a persistent counter
    /// so it cannot be reset by killing the app between guesses.
    public func remainingPinAttempts(profileId: String) -> Int {
        guard coordinationDirectory != nil || !requiresCoordination,
              let failures = try? pinFailureCount(profileId: profileId) else { return 0 }
        return max(0, Self.maxPinAttempts - failures)
    }

    /// Unwraps the vault key with the PIN, enforcing a persistent attempt
    /// limit. A wrong PIN increments the counter; the `maxPinAttempts`-th
    /// consecutive failure disables PIN unlock entirely and throws
    /// ``WardenSecurityError/pinLockedOut``. A successful unlock (or a
    /// successful unlock by another method calling ``resetPinFailureCount()``)
    /// clears the counter.
    public func userKeyWithPin(_ pin: String, profileId: String) throws -> Data {
        try pinTransaction(profileId: profileId) {
            try Task.checkCancellation()
            return try unwrapPin(pin, profileId: profileId)
        }
    }

    /// The wrap, reservation, KDF and reset share one lease: another process
    /// cannot overwrite the reservation, reset it or replace/remove this wrap
    /// while a guess is being evaluated. Process death releases the OS lease
    /// while leaving the already persisted reservation intact.
    private func unwrapPin(_ pin: String, profileId: String) throws -> Data {
        guard try keychain.containsItem(for: Self.pinKey(profileId)) else {
            throw WardenSecurityError.pinUnlockNotEnabled
        }
        let previousFailures = try pinFailureCount(profileId: profileId)
        guard previousFailures < Self.maxPinAttempts else {
            // Safety net: the counter should have disabled PIN on the last
            // failure, but if the wrap somehow survived, refuse and clear it.
            try? removePinUnlock(profileId: profileId)
            throw WardenSecurityError.pinLockedOut
        }
        guard let blob = try keychain.data(for: Self.pinKey(profileId), context: nil) else {
            throw WardenSecurityError.corruptWrappedKey
        }
        guard let wrapped = try? JSONDecoder().decode(PinKeyWrapper.WrappedKey.self, from: blob) else {
            throw WardenSecurityError.corruptWrappedKey
        }
        // Persist a reserved attempt BEFORE testing the PIN. If the Keychain
        // cannot record it, no guess is evaluated and no key can be released.
        let failures = previousFailures + 1
        try setPinFailureCount(failures, profileId: profileId)
        do {
            var key = try PinKeyWrapper.unwrap(wrapped, pin: pin)
            do {
                try Task.checkCancellation()
                try keychain.removeItem(for: Self.pinFailureCountKey(profileId))
                return key
            } catch {
                key.zeroize()
                throw error
            }
        } catch WardenSecurityError.invalidPin {
            if failures >= Self.maxPinAttempts {
                // If deletion fails, the persisted exhausted counter still
                // refuses all future attempts before the KDF is evaluated.
                try? removePinUnlock(profileId: profileId)
                throw WardenSecurityError.pinLockedOut
            }
            throw WardenSecurityError.invalidPin
        } catch WardenSecurityError.corruptWrappedKey {
            // Structural corruption is not a guess. Restore the reservation;
            // failure to restore is surfaced rather than silently ignored.
            try setPinFailureCount(previousFailures, profileId: profileId)
            throw WardenSecurityError.corruptWrappedKey
        }
    }

    public func disablePinUnlock(profileId: String) throws {
        try pinTransaction(profileId: profileId) { try removePinUnlock(profileId: profileId) }
    }

    private func removePinUnlock(profileId: String) throws {
        try keychain.removeItem(for: Self.pinKey(profileId))
        try keychain.removeItem(for: Self.pinFailureCountKey(profileId))
    }

    /// Clears the consecutive-failure counter, e.g. after a successful unlock
    /// by biometrics or master password.
    public func resetPinFailureCount(profileId: String) {
        try? pinTransaction(profileId: profileId) { try keychain.removeItem(for: Self.pinFailureCountKey(profileId)) }
    }

    private func pinFailureCount(profileId: String) throws -> Int {
        guard let data = try keychain.data(for: Self.pinFailureCountKey(profileId), context: nil) else { return 0 }
        guard let string = String(data: data, encoding: .utf8), let value = Int(string), value >= 0 else {
            throw WardenSecurityError.corruptWrappedKey
        }
        return value
    }

    private func setPinFailureCount(_ value: Int, profileId: String) throws {
        if value == 0 {
            try keychain.removeItem(for: Self.pinFailureCountKey(profileId))
        } else {
            try keychain.set(Data(String(value).utf8), for: Self.pinFailureCountKey(profileId))
        }
    }

    /// Per-account sign-out: no quick-unlock material for this account survives.
    public func removeAll(profileId: String) throws {
        try disableBiometricUnlock(profileId: profileId)
        try disablePinUnlock(profileId: profileId)
    }

    /// One-time migration of pre-multi-account quick-unlock material to the
    /// given account. The PIN wrap and failure counter move silently; the
    /// biometric key cannot be read without a biometric prompt, so it is
    /// cleared (the user re-enables biometric unlock once). Idempotent.
    public func migrateLegacyQuickUnlock(toProfileId profileId: String) {
        // All migrations take the legacy lease before the destination lease.
        // Retain legacy state on failure and never replace a newer enrollment.
        try? pinTransaction(profileId: nil) {
            try pinTransaction(profileId: profileId) {
                if let pin = try keychain.data(for: Self.legacyPinKey, context: nil) {
                    if try !keychain.containsItem(for: Self.pinKey(profileId)) {
                        if let count = try keychain.data(for: Self.legacyPinFailureCountKey, context: nil) {
                            try keychain.set(count, for: Self.pinFailureCountKey(profileId))
                        } else { try keychain.removeItem(for: Self.pinFailureCountKey(profileId)) }
                        try keychain.set(pin, for: Self.pinKey(profileId))
                    }
                    try keychain.removeItem(for: Self.legacyPinKey)
                    try keychain.removeItem(for: Self.legacyPinFailureCountKey)
                }
            }
        }
        try? keychain.removeItem(for: Self.legacyBiometricKey)
    }
}
