import Foundation
import CryptoKit

/// Keychain-backed storage for session credentials that must survive app
/// restarts: the OAuth refresh token and the per-install device identifier.
/// Both are this-device-only and readable after first unlock so future
/// background refresh can use them.
public struct TokenVault: Sendable {
    private let keychain: KeychainClient
    private let coordinationDirectory: URL?
    private let requiresCoordination: Bool
    public enum Failure: Error { case coordinationUnavailable }

    /// The pre-multi-account refresh-token slot, migrated to a per-account slot
    /// on first launch after the upgrade (see ``migrateLegacyRefreshToken``).
    private static let legacyRefreshTokenKey = KeychainKey(account: "auth.refresh-token", policy: .afterFirstUnlockThisDeviceOnly)
    private static let deviceIdentifierKey = KeychainKey(account: "auth.device-identifier", policy: .afterFirstUnlockThisDeviceOnly)

    /// Per-account refresh-token slot. Keyed by profileId so multiple accounts
    /// keep independent sessions and no path can read one account's token with
    /// another's id.
    private static func refreshTokenKey(profileId: String) -> KeychainKey {
        KeychainKey(account: "auth.refresh-token.\(profileId)", policy: .afterFirstUnlockThisDeviceOnly)
    }

    public init(keychain: KeychainClient, coordinationDirectory: URL? = nil, requiresCoordination: Bool = false) {
        self.keychain = keychain
        self.coordinationDirectory = coordinationDirectory
        self.requiresCoordination = requiresCoordination
    }

    private func transaction<T>(profileId: String, _ body: () throws -> T) throws -> T {
        if let directory = coordinationDirectory {
            let name = SHA256.hash(data: Data(profileId.utf8)).map { String(format: "%02x", $0) }.joined()
            return try ProcessFileLock.withLock(at: directory.appendingPathComponent("token-" + name + ".lock"), body)
        }
        guard !requiresCoordination else { throw Failure.coordinationUnavailable }
        return try body()
    }

    public func refreshLockURL(scope: String) throws -> URL {
        guard coordinationDirectory != nil || !requiresCoordination else { throw Failure.coordinationUnavailable }
        // An unshared/test backend can omit a directory. Production always
        // supplies the App Group directory via VaultConfiguration.
        let directory = coordinationDirectory ?? FileManager.default.temporaryDirectory
            .appendingPathComponent("iwarden-unshared-\(ProcessInfo.processInfo.processIdentifier)")
        let name = SHA256.hash(data: Data(scope.utf8)).map { String(format: "%02x", $0) }.joined()
        return directory.appendingPathComponent("refresh-" + name + ".lock")
    }

    /// Rotation commits atomically with login/sign-out writes from cooperating
    /// processes. A stale result cannot restore a deleted or newer token.
    public func replaceRefreshToken(_ token: String, profileId: String, ifCurrent expected: String) throws -> Bool {
        try transaction(profileId: profileId) {
            guard try refreshToken(profileId: profileId) == expected else { return false }
            try keychain.set(Data(token.utf8), for: Self.refreshTokenKey(profileId: profileId))
            return true
        }
    }

    public func removeRefreshToken(profileId: String, ifCurrent expected: String) throws {
        try transaction(profileId: profileId) {
            guard try refreshToken(profileId: profileId) == expected else { return }
            try keychain.removeItem(for: Self.refreshTokenKey(profileId: profileId))
        }
    }

    public func refreshToken(profileId: String) throws -> String? {
        guard let data = try keychain.data(for: Self.refreshTokenKey(profileId: profileId), context: nil) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public func setRefreshToken(_ token: String, profileId: String) throws {
        try transaction(profileId: profileId) { try keychain.set(Data(token.utf8), for: Self.refreshTokenKey(profileId: profileId)) }
    }

    public func removeRefreshToken(profileId: String) throws {
        try transaction(profileId: profileId) { try keychain.removeItem(for: Self.refreshTokenKey(profileId: profileId)) }
    }

    /// One-time migration: moves a pre-multi-account refresh token from the
    /// unkeyed slot to the given account's per-account slot, then removes the
    /// legacy item. A no-op once the legacy slot is empty. Idempotent.
    public func migrateLegacyRefreshToken(toProfileId profileId: String) {
        guard let data = try? keychain.data(for: Self.legacyRefreshTokenKey, context: nil) else { return }
        do {
            try transaction(profileId: profileId) {
                if try refreshToken(profileId: profileId) == nil { try keychain.set(data, for: Self.refreshTokenKey(profileId: profileId)) }
                try keychain.removeItem(for: Self.legacyRefreshTokenKey)
            }
        } catch { /* retain the legacy slot when migration cannot commit */ }
    }

    /// Long-lived two-factor bypass token ("remember this device"), keyed
    /// per account email.
    public func twoFactorRememberToken(email: String) throws -> String? {
        guard let data = try keychain.data(for: Self.twoFactorKey(email: email), context: nil) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public func setTwoFactorRememberToken(_ token: String, email: String) throws {
        try keychain.set(Data(token.utf8), for: Self.twoFactorKey(email: email))
    }

    public func removeTwoFactorRememberToken(email: String) throws {
        try keychain.removeItem(for: Self.twoFactorKey(email: email))
    }

    private static func twoFactorKey(email: String) -> KeychainKey {
        KeychainKey(
            account: "auth.two-factor-remember.\(email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())",
            policy: .afterFirstUnlockThisDeviceOnly
        )
    }

    /// Stable per-install identifier sent as the device id at login;
    /// created on first use.
    public func deviceIdentifier() throws -> String {
        if let data = try keychain.data(for: Self.deviceIdentifierKey, context: nil),
           let existing = String(data: data, encoding: .utf8) {
            return existing
        }
        let fresh = UUID().uuidString
        try keychain.set(Data(fresh.utf8), for: Self.deviceIdentifierKey)
        return fresh
    }
}
