import Foundation
import WardenAPI
import WardenCrypto
import WardenStore
import WardenSecurity
import XCTest
@testable import WardenVault

// FakeKeychain lives in ExtensionFixtures.swift, shared across the suite.

@MainActor
final class LoginSaverTests: XCTestCase {
    func testLostLoginConfirmationRetainsItsEncryptedIntent() async throws {
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let tokens = TokenVault(keychain: fixture.keychain)
        try tokens.setRefreshToken("original", profileId: account.profileId)
        let http = ExtensionHTTP()
        let saver = LoginSaver(store: fixture.store, keychain: fixture.keychain, tokens: tokens,
            makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) })
        let work = Task { try await saver.save(name: "Generated secret title", username: "generated-user",
            password: "generated-password", uri: "https://example.test", userKey: fixture.userKey, account: account) }
        try await http.wait("/identity/connect/token")
        try http.reply("/identity/connect/token", json: ["access_token": "access", "token_type": "Bearer", "refresh_token": "rotated"])
        try await http.wait("/api/accounts/profile")
        try http.reply("/api/accounts/profile", json: ["id": account.profileId, "email": account.email, "key": account.protectedUserKey])
        try await http.wait("/api/ciphers")
        http.fail("/api/ciphers", error: URLError(.networkConnectionLost))
        if case .success = await work.result { XCTFail("Unknown server outcome cannot complete a fill") }
        XCTAssertNotNil(try fixture.store.pendingWriteAttempt(profileId: account.profileId))
        let writes = try fixture.store.pendingWrites(profileId: account.profileId)
        XCTAssertEqual(writes.count, 1, "The original encrypted edit must survive extension termination")
        XCTAssertFalse(writes.first?.payloadJSON?.contains("generated-password") ?? false)
    }

    /// An empty store (no synced account) fails before any network work.
    func testSaveWithoutAccountThrowsNoAccount() async throws {
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let saver = LoginSaver(store: fixture.store, keychain: fixture.keychain)
        try fixture.store.deleteAccount(profileId: account.profileId)
        do {
            _ = try await saver.save(
                name: "Example", username: "a", password: "b", uri: "https://example.com",
                userKey: try SymmetricCryptoKey.generate(), account: account
            )
            XCTFail("Expected save to fail with no account")
        } catch VaultUnlockError.accountChanged {
            // expected
        }
    }

    /// A blank name is rejected before anything else.
    func testEmptyNameIsRejected() async throws {
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let saver = LoginSaver(store: fixture.store, keychain: fixture.keychain)
        do {
            _ = try await saver.save(
                name: "   ", username: nil, password: nil, uri: nil,
                userKey: try SymmetricCryptoKey.generate(), account: account
            )
            XCTFail("Expected save to fail on an empty name")
        } catch LoginSaver.SaveError.emptyName {
            // expected
        }
    }

    /// A synced account but no stored refresh token can't write online.
    func testSaveWithoutTokenThrowsNotAuthenticated() async throws {
        let store = try VaultStore(inMemory: true)
        let kdf = try JSONDecoder().decode(
            PreloginResponse.self,
            from: Data(#"{"kdf":0,"kdfIterations":5000,"kdfMemory":null,"kdfParallelism":null}"#.utf8)
        )
        let sync = try JSONDecoder().decode(
            SyncResponse.self,
            from: Data(#"{"profile":{"id":"p1","email":"a@b.c","name":null,"key":"","privateKey":null},"folders":[],"ciphers":[]}"#.utf8)
        )
        try store.saveSession(
            profileId: "p1", email: "a@b.c",
            environment: .selfHosted(URL(string: "http://localhost:8888")!),
            kdf: kdf, protectedUserKey: "", encryptedPrivateKey: nil,
            sync: sync, syncDate: Date(timeIntervalSince1970: 1_800_000_000)
        )
        let account = try VaultAccountContext(XCTUnwrap(store.account()))
        let saver = LoginSaver(store: store, keychain: FakeKeychain())
        do {
            _ = try await saver.save(
                name: "Example", username: nil, password: nil, uri: nil,
                userKey: try SymmetricCryptoKey.generate(), account: account
            )
            XCTFail("Expected save to fail without a refresh token")
        } catch LoginSaver.SaveError.notAuthenticated {
            // expected
        }
    }
}
