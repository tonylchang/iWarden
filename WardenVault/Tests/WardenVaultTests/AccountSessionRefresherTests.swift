import Foundation
import WardenAPI
import WardenSecurity
import WardenTestSupport
import XCTest
@testable import WardenVault

@MainActor
final class AccountSessionRefresherTests: XCTestCase {
    func testStructuredTokenProofRequiresTheCachedUnlockSettings() async throws {
        for scenario in ["success", "saltChanged", "keyChanged", "revoked"] {
            let fixture = try ExtensionFixture.make()
            let cached = try XCTUnwrap(fixture.store.account())
            cached.kdfType = 0; cached.kdfIterations = 200000
            cached.masterPasswordSalt = PasswordUnlockFixture.unlockSalt
            cached.protectedUserKey = PasswordUnlockFixture.wrappedUserKey
            cached.authenticationKdfJSON = try JSONSerialization.data(withJSONObject: PasswordUnlockFixture.authentication)
            try fixture.store.container.mainContext.save()
            let account = try VaultAccountContext(cached)
            let directory = FileManager.default.temporaryDirectory.appendingPathComponent("modern-refresh-\(UUID())")
            defer { try? FileManager.default.removeItem(at: directory) }
            let tokens = TokenVault(keychain: fixture.keychain, coordinationDirectory: directory)
            try tokens.setRefreshToken("predecessor", profileId: account.profileId)
            let http = ExtensionHTTP()
            let coordinator = AccountSessionRefresher(store: fixture.store, tokens: tokens,
                makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) })
            let authorization = SessionAuthorization()
            let work = Task { try await coordinator.refresh(account: account, authorization: authorization) }
            try await http.wait("/identity/connect/token")
            var unlock = PasswordUnlockFixture.unlock()
            if scenario == "saltChanged" { unlock["salt"] = "different fixture salt" }
            if scenario == "keyChanged" {
                unlock["masterKeyWrappedUserKey"] = PasswordUnlockFixture.legacyWrappedUserKey
                unlock["masterKeyEncryptedUserKey"] = PasswordUnlockFixture.legacyWrappedUserKey
            }
            try http.reply("/identity/connect/token", json: ["access_token": "access", "token_type": "Bearer",
                "refresh_token": "rotation", "UserDecryptionOptions": ["HasMasterPassword": true, "MasterPasswordUnlock": unlock]])
            try await http.wait("/api/accounts/profile")
            if scenario == "revoked" { authorization.revoke() }
            try http.reply("/api/accounts/profile", json: ["id": account.profileId, "email": account.email])
            let result = await work.result
            if scenario == "success" {
                _ = try result.get()
                XCTAssertEqual(try tokens.refreshToken(profileId: account.profileId), "rotation")
            } else {
                if case .success = result { XCTFail("Invalid or revoked proof accepted: \(scenario)") }
                XCTAssertEqual(try tokens.refreshToken(profileId: account.profileId), scenario == "revoked" ? "predecessor" : nil)
            }
            XCTAssertFalse(http.seen.contains("/api/sync"), "A complete token proof needs no extra sync")
        }
    }

    func testMissingProfileKeyNeedsSyncProofAndCannotRotateAfterRevocation() async throws {
        for scenario in ["success", "foreign", "wrongKey", "wrongSalt", "revoked", "newLogin", "signOut"] {
            let fixture = try ExtensionFixture.make()
            let cached = try XCTUnwrap(fixture.store.account())
            cached.kdfType = 0; cached.kdfIterations = 200000
            cached.masterPasswordSalt = PasswordUnlockFixture.unlockSalt
            cached.protectedUserKey = PasswordUnlockFixture.wrappedUserKey
            try fixture.store.container.mainContext.save()
            let account = try VaultAccountContext(cached)
            let directory = FileManager.default.temporaryDirectory.appendingPathComponent("sync-refresh-\(UUID())")
            defer { try? FileManager.default.removeItem(at: directory) }
            let tokens = TokenVault(keychain: fixture.keychain, coordinationDirectory: directory)
            try tokens.setRefreshToken("predecessor", profileId: account.profileId)
            let http = ExtensionHTTP()
            let coordinator = AccountSessionRefresher(store: fixture.store, tokens: tokens,
                makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) })
            let authorization = SessionAuthorization()
            let work = Task { try await coordinator.refresh(account: account, authorization: authorization) }
            try await http.wait("/identity/connect/token")
            try http.reply("/identity/connect/token", json: ["access_token": "access", "token_type": "Bearer", "refresh_token": "rotation"])
            try await http.wait("/api/accounts/profile")
            try http.reply("/api/accounts/profile", json: ["id": account.profileId, "email": account.email])
            try await http.wait("/api/sync")
            XCTAssertEqual(try tokens.refreshToken(profileId: account.profileId), "predecessor")
            if scenario == "revoked" { authorization.revoke() }
            if scenario == "newLogin" { try tokens.setRefreshToken("new-login", profileId: account.profileId) }
            if scenario == "signOut" { try tokens.removeRefreshToken(profileId: account.profileId) }
            var unlock = PasswordUnlockFixture.unlock()
            if scenario == "wrongSalt" { unlock["salt"] = "wrong fixture salt" }
            if scenario == "wrongKey" {
                unlock["masterKeyWrappedUserKey"] = PasswordUnlockFixture.legacyWrappedUserKey
                unlock["masterKeyEncryptedUserKey"] = PasswordUnlockFixture.legacyWrappedUserKey
            }
            try http.reply("/api/sync", json: ["profile": ["id": scenario == "foreign" ? "foreign" : account.profileId,
                "email": account.email], "folders": [], "ciphers": [], "userDecryption": ["masterPasswordUnlock": unlock]])
            let result = await work.result
            if scenario == "success" { _ = try result.get() }
            else if case .success = result { XCTFail("Invalid refresh accepted: \(scenario)") }
            let expected = scenario == "success" ? "rotation" : scenario == "newLogin" ? "new-login"
                : scenario == "revoked" ? "predecessor" : nil
            XCTAssertEqual(try tokens.refreshToken(profileId: account.profileId), expected, scenario)
        }
    }

    func testCompetingRefreshRereadsRotatedPredecessorAfterLease() async throws {
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("refresh-test-\(UUID())")
        defer { try? FileManager.default.removeItem(at: directory) }
        let tokens = TokenVault(keychain: fixture.keychain, coordinationDirectory: directory)
        try tokens.setRefreshToken("original", profileId: account.profileId)
        let http = ExtensionHTTP()
        let coordinator = AccountSessionRefresher(store: fixture.store, tokens: tokens,
            makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) })
        let first = Task { try await coordinator.refresh(account: account, authorization: SessionAuthorization()) }
        try await http.wait("/identity/connect/token")
        let second = Task { try await coordinator.refresh(account: account, authorization: SessionAuthorization()) }
        try await Task.sleep(for: .milliseconds(30))
        XCTAssertEqual(http.seen, ["/identity/connect/token"])
        try http.reply("/identity/connect/token", json: ["access_token": "a1", "token_type": "Bearer", "refresh_token": "rotation-1"])
        try await http.wait("/api/accounts/profile")
        try http.reply("/api/accounts/profile", json: ["id": account.profileId, "email": account.email, "key": account.protectedUserKey])
        _ = try await first.value
        try await http.wait("/identity/connect/token")
        let body = String(decoding: http.rawBody("/identity/connect/token"), as: UTF8.self)
        XCTAssertTrue(body.contains("refresh_token=rotation-1"))
        try http.reply("/identity/connect/token", json: ["access_token": "a2", "token_type": "Bearer", "refresh_token": "rotation-2"])
        try await http.wait("/api/accounts/profile")
        try http.reply("/api/accounts/profile", json: ["id": account.profileId, "email": account.email, "key": account.protectedUserKey])
        _ = try await second.value
        XCTAssertEqual(try tokens.refreshToken(profileId: account.profileId), "rotation-2")
    }

    func testConcurrentRotationDetectedOnExpiredTokenAndRetried() async throws {
        // Another process rotated the token while our refresh was in flight.
        // The server rejects our stale token (invalid_grant); we re-read,
        // find the newer token, and retry with it instead of failing.
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("refresh-retry-\(UUID())")
        defer { try? FileManager.default.removeItem(at: directory) }
        let tokens = TokenVault(keychain: fixture.keychain, coordinationDirectory: directory)
        try tokens.setRefreshToken("original", profileId: account.profileId)
        let http = ExtensionHTTP()
        let coordinator = AccountSessionRefresher(store: fixture.store, tokens: tokens,
            makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) })

        let work = Task { try await coordinator.refresh(account: account, authorization: SessionAuthorization()) }

        // First attempt: refresh with "original".
        try await http.wait("/identity/connect/token")
        // Simulate another process rotating the token before our request is rejected.
        try tokens.setRefreshToken("rotated-by-other", profileId: account.profileId)
        try http.reply("/identity/connect/token", json: ["error": "invalid_grant"], status: 400)

        // Retry: re-reads "rotated-by-other" and refreshes with it.
        try await http.wait("/identity/connect/token")
        let body = String(decoding: http.rawBody("/identity/connect/token"), as: UTF8.self)
        XCTAssertTrue(body.contains("refresh_token=rotated-by-other"),
            "Retry must use the newly rotated token, not the stale one")
        try http.reply("/identity/connect/token", json: [
            "access_token": "a2", "token_type": "Bearer", "refresh_token": "rotation-2"
        ])

        try await http.wait("/api/accounts/profile")
        try http.reply("/api/accounts/profile", json: [
            "id": account.profileId, "email": account.email, "key": account.protectedUserKey
        ])

        _ = try await work.value
        XCTAssertEqual(try tokens.refreshToken(profileId: account.profileId), "rotation-2")
    }

    func testGenuinelyExpiredTokenStillThrowsNotAuthenticated() async throws {
        // When invalid_grant is returned and the stored token has NOT changed,
        // the token is genuinely dead — remove it and throw notAuthenticated.
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("refresh-dead-\(UUID())")
        defer { try? FileManager.default.removeItem(at: directory) }
        let tokens = TokenVault(keychain: fixture.keychain, coordinationDirectory: directory)
        try tokens.setRefreshToken("dead-token", profileId: account.profileId)
        let http = ExtensionHTTP()
        let coordinator = AccountSessionRefresher(store: fixture.store, tokens: tokens,
            makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) })

        let work = Task { try await coordinator.refresh(account: account, authorization: SessionAuthorization()) }
        try await http.wait("/identity/connect/token")
        try http.reply("/identity/connect/token", json: ["error": "invalid_grant"], status: 400)

        do {
            _ = try await work.value
            XCTFail("Genuinely expired token must throw")
        } catch AccountSessionRefresher.Failure.notAuthenticated {
            // Expected.
        }
        XCTAssertNil(try tokens.refreshToken(profileId: account.profileId),
            "Dead token must be removed")
    }

    func testCompareAndSwapFailureWithSameRotationReturnsSuccess() async throws {
        // Another process committed the same rotation we were trying to commit.
        // Our access token is still valid — return it instead of throwing.
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("refresh-same-\(UUID())")
        defer { try? FileManager.default.removeItem(at: directory) }
        let tokens = TokenVault(keychain: fixture.keychain, coordinationDirectory: directory)
        try tokens.setRefreshToken("original", profileId: account.profileId)
        let http = ExtensionHTTP()
        let coordinator = AccountSessionRefresher(store: fixture.store, tokens: tokens,
            makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) })

        let work = Task { try await coordinator.refresh(account: account, authorization: SessionAuthorization()) }
        try await http.wait("/identity/connect/token")
        try http.reply("/identity/connect/token", json: [
            "access_token": "a1", "token_type": "Bearer", "refresh_token": "rotation-1"
        ])
        try await http.wait("/api/accounts/profile")
        // Simulate another process committing the same rotation before we do.
        try tokens.setRefreshToken("rotation-1", profileId: account.profileId)
        try http.reply("/api/accounts/profile", json: [
            "id": account.profileId, "email": account.email, "key": account.protectedUserKey
        ])

        // Should succeed: the compare-and-swap fails (token already changed)
        // but the current token equals our rotation, so we return our token.
        _ = try await work.value
        XCTAssertEqual(try tokens.refreshToken(profileId: account.profileId), "rotation-1")
    }

    func testSignOutOrNewLoginWhileProfileLoadsCannotBeOverwritten() async throws {
        for replacement in [nil, "new-login"] as [String?] {
            let fixture = try ExtensionFixture.make()
            let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
            let directory = FileManager.default.temporaryDirectory.appendingPathComponent("refresh-cas-\(UUID())")
            defer { try? FileManager.default.removeItem(at: directory) }
            let tokens = TokenVault(keychain: fixture.keychain, coordinationDirectory: directory)
            try tokens.setRefreshToken("old", profileId: account.profileId)
            let http = ExtensionHTTP()
            let coordinator = AccountSessionRefresher(store: fixture.store, tokens: tokens,
                makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) })
            let work = Task { try await coordinator.refresh(account: account, authorization: SessionAuthorization()) }
            try await http.wait("/identity/connect/token")
            try http.reply("/identity/connect/token", json: ["access_token": "access", "token_type": "Bearer", "refresh_token": "stale-rotation"])
            try await http.wait("/api/accounts/profile")
            if let replacement { try tokens.setRefreshToken(replacement, profileId: account.profileId) }
            else { try tokens.removeRefreshToken(profileId: account.profileId) }
            try http.reply("/api/accounts/profile", json: ["id": account.profileId, "email": account.email, "key": account.protectedUserKey])
            if case .success = await work.result { XCTFail("stale refresh committed") }
            XCTAssertEqual(try tokens.refreshToken(profileId: account.profileId), replacement)
        }
    }
}
