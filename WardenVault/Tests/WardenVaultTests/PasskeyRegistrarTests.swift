import Foundation
import WardenAPI
import WardenCrypto
import WardenStore
import XCTest
@testable import WardenVault

// FakeKeychain lives in ExtensionFixtures.swift, shared across the suite.

@MainActor
final class PasskeyRegistrarTests: XCTestCase {
    private func request() -> PasskeyRegistrar.Request {
        PasskeyRegistrar.Request(
            relyingPartyIdentifier: "webauthn.io",
            relyingPartyName: nil,
            userName: "alice",
            userHandle: Data([1, 2, 3, 4]),
            clientDataHash: Data(repeating: 0xAB, count: 32),
            userVerified: true
        )
    }

    /// An empty store (no synced account) fails before any network work.
    func testRegisterWithoutAccountThrowsNoAccount() async throws {
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let registrar = PasskeyRegistrar(store: fixture.store, keychain: fixture.keychain)
        try fixture.store.deleteAccount(profileId: account.profileId)
        let userKey = try SymmetricCryptoKey.generate()

        do {
            _ = try await registrar.register(request(), userKey: userKey, account: account)
            XCTFail("Expected registration to fail with no account")
        } catch VaultUnlockError.accountChanged {
            // expected
        }
    }

    /// A synced account but no stored refresh token can't write online.
    func testRegisterWithoutTokenThrowsNotAuthenticated() async throws {
        let store = try VaultStore(inMemory: true)
        let kdf = try JSONDecoder().decode(
            PreloginResponse.self,
            from: Data(#"{"kdf":0,"kdfIterations":5000,"kdfMemory":null,"kdfParallelism":null}"#.utf8)
        )
        let syncJSON = """
        {"object":"sync",
         "profile":{"id":"p1","email":"vault@example.com","name":"v","key":"","privateKey":null},
         "folders":[],"ciphers":[]}
        """
        let sync = try JSONDecoder().decode(SyncResponse.self, from: Data(syncJSON.utf8))
        try store.saveSession(
            profileId: "p1",
            email: "vault@example.com",
            environment: .selfHosted(URL(string: "http://localhost:8888")!),
            kdf: kdf,
            protectedUserKey: "",
            encryptedPrivateKey: nil,
            sync: sync,
            syncDate: Date(timeIntervalSince1970: 1_800_000_000)
        )

        // FakeKeychain holds no refresh token.
        let account = try VaultAccountContext(XCTUnwrap(store.account()))
        let registrar = PasskeyRegistrar(store: store, keychain: FakeKeychain())
        let userKey = try SymmetricCryptoKey.generate()

        do {
            _ = try await registrar.register(request(), userKey: userKey, account: account)
            XCTFail("Expected registration to fail without a refresh token")
        } catch PasskeyRegistrar.RegistrationError.notAuthenticated {
            // expected
        }
    }
}
