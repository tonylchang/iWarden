import Foundation
import XCTest
@testable import WardenSecurity

final class TokenVaultTests: XCTestCase {
    func testRefreshTokenLifecycle() throws {
        let vault = TokenVault(keychain: FakeKeychain())
        XCTAssertNil(try vault.refreshToken(profileId: "p1"))
        try vault.setRefreshToken("token-1", profileId: "p1")
        XCTAssertEqual(try vault.refreshToken(profileId: "p1"), "token-1")
        try vault.setRefreshToken("token-2", profileId: "p1")
        XCTAssertEqual(try vault.refreshToken(profileId: "p1"), "token-2")
        try vault.removeRefreshToken(profileId: "p1")
        XCTAssertNil(try vault.refreshToken(profileId: "p1"))
    }

    /// The load-bearing isolation invariant: one account's refresh token is
    /// never readable (or removable) under another account's id.
    func testRefreshTokensAreIsolatedPerAccount() throws {
        let vault = TokenVault(keychain: FakeKeychain())
        try vault.setRefreshToken("token-A", profileId: "A")
        try vault.setRefreshToken("token-B", profileId: "B")
        XCTAssertEqual(try vault.refreshToken(profileId: "A"), "token-A")
        XCTAssertEqual(try vault.refreshToken(profileId: "B"), "token-B")
        // Removing A leaves B intact.
        try vault.removeRefreshToken(profileId: "A")
        XCTAssertNil(try vault.refreshToken(profileId: "A"))
        XCTAssertEqual(try vault.refreshToken(profileId: "B"), "token-B")
        // A never-seen id resolves to nothing (no unkeyed fallback).
        XCTAssertNil(try vault.refreshToken(profileId: "C"))
    }

    func testLegacyRefreshTokenMigratesOnce() throws {
        let keychain = FakeKeychain()
        // Seed a pre-multi-account token in the legacy unkeyed slot.
        try keychain.set(Data("legacy-token".utf8),
                         for: KeychainKey(account: "auth.refresh-token", policy: .afterFirstUnlockThisDeviceOnly))
        let vault = TokenVault(keychain: keychain)

        vault.migrateLegacyRefreshToken(toProfileId: "p1")
        XCTAssertEqual(try vault.refreshToken(profileId: "p1"), "legacy-token")
        XCTAssertNil(keychain.policy(forAccount: "auth.refresh-token"), "legacy slot cleared")
        // Idempotent: a second run doesn't clobber the migrated token.
        vault.migrateLegacyRefreshToken(toProfileId: "p1")
        XCTAssertEqual(try vault.refreshToken(profileId: "p1"), "legacy-token")
    }

    func testConditionalRotationNeverRestoresSignedOutOrNewerLoginToken() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("token-cas-\(UUID())")
        defer { try? FileManager.default.removeItem(at: directory) }
        let keychain = FakeKeychain()
        let first = TokenVault(keychain: keychain, coordinationDirectory: directory)
        let second = TokenVault(keychain: keychain, coordinationDirectory: directory)
        try first.setRefreshToken("old", profileId: "p1")
        try second.removeRefreshToken(profileId: "p1")
        XCTAssertFalse(try first.replaceRefreshToken("stale rotation", profileId: "p1", ifCurrent: "old"))
        try second.setRefreshToken("new login", profileId: "p1")
        XCTAssertFalse(try first.replaceRefreshToken("stale rotation", profileId: "p1", ifCurrent: "old"))
        try first.removeRefreshToken(profileId: "p1", ifCurrent: "old")
        XCTAssertEqual(try second.refreshToken(profileId: "p1"), "new login")
        XCTAssertTrue(try second.replaceRefreshToken("new rotation", profileId: "p1", ifCurrent: "new login"))
    }

    func testRequiredCoordinationFailsClosedWhenGroupIsUnavailable() async throws {
        let vault = TokenVault(keychain: FakeKeychain(), requiresCoordination: true)
        XCTAssertThrowsError(try vault.setRefreshToken("fixture", profileId: "p1"))
        XCTAssertThrowsError(try vault.refreshLockURL(scope: "p1"))
    }

    func testDeviceIdentifierIsStable() throws {
        let vault = TokenVault(keychain: FakeKeychain())
        let first = try vault.deviceIdentifier()
        XCTAssertNotNil(UUID(uuidString: first))
        XCTAssertEqual(try vault.deviceIdentifier(), first)
    }

    func testTwoFactorRememberTokenKeyedByEmail() throws {
        let vault = TokenVault(keychain: FakeKeychain())
        XCTAssertNil(try vault.twoFactorRememberToken(email: "a@x.test"))
        try vault.setTwoFactorRememberToken("token-a", email: " A@X.Test ")
        try vault.setTwoFactorRememberToken("token-b", email: "b@x.test")
        // Lookup normalizes the email the same way storage does.
        XCTAssertEqual(try vault.twoFactorRememberToken(email: "a@x.test"), "token-a")
        XCTAssertEqual(try vault.twoFactorRememberToken(email: "b@x.test"), "token-b")
        try vault.removeTwoFactorRememberToken(email: "a@x.test")
        XCTAssertNil(try vault.twoFactorRememberToken(email: "a@x.test"))
        XCTAssertEqual(try vault.twoFactorRememberToken(email: "b@x.test"), "token-b")
    }

    func testStorageUsesDeviceBoundPolicies() throws {
        let keychain = FakeKeychain()
        let vault = TokenVault(keychain: keychain)
        try vault.setRefreshToken("token", profileId: "p1")
        _ = try vault.deviceIdentifier()
        XCTAssertEqual(keychain.policy(forAccount: "auth.refresh-token.p1"), .afterFirstUnlockThisDeviceOnly)
        XCTAssertEqual(keychain.policy(forAccount: "auth.device-identifier"), .afterFirstUnlockThisDeviceOnly)
    }
}
