import Foundation
import LocalAuthentication
import WardenAPI
import WardenCrypto
import WardenPasskey
import WardenSecurity
import WardenStore
import XCTest
@testable import WardenVault

// FakeKeychain lives in ExtensionFixtures.swift, shared across the suite.

@MainActor
final class VaultUnlockerTests: XCTestCase {
    private let email = "vault@example.com"
    private let password = "correct horse battery staple"
    private let iterations: UInt32 = 5000 // low for test speed

    /// Builds a store holding one account and two login ciphers encrypted
    /// under a freshly generated user key, wrapped by the master key.
    private func makeStore(salt: String? = nil) throws -> (VaultStore, SymmetricCryptoKey) {
        let masterKey = try MasterKey.derive(masterPassword: password, salt: salt ?? email, kdf: .pbkdf2(iterations: iterations))
        let userKey = try SymmetricCryptoKey.generate()
        let protectedUserKey = try masterKey.stretched().encrypt(userKey.keyMaterial).serialized

        func enc(_ value: String) throws -> String {
            try userKey.encrypt(Data(value.utf8)).serialized
        }
        let ciphersJSON = """
        [
          {"id":"c1","type":1,"name":"\(try enc("Example"))","notes":null,
           "login":{"username":"\(try enc("alice"))","password":"\(try enc("s3cret"))","totp":null,
                    "uris":[{"uri":"\(try enc("https://example.com"))","match":null}]},
           "favorite":false,"folderId":null},
          {"id":"c2","type":1,"name":"\(try enc("Bank"))","notes":null,
           "login":{"username":"\(try enc("bob"))","password":"\(try enc("hunter2"))","totp":null,"uris":[]},
           "favorite":false,"folderId":null},
          {"id":"c3","type":2,"name":"\(try enc("A Note"))","notes":"\(try enc("secret note"))","login":null,
           "favorite":false,"folderId":null}
        ]
        """
        let syncJSON = """
        {"object":"sync",
         "profile":{"id":"p1","email":"\(email)","name":"v","key":"\(protectedUserKey)","privateKey":null},
         "folders":[],"ciphers":\(ciphersJSON)}
        """
        let sync = try JSONDecoder().decode(SyncResponse.self, from: Data(syncJSON.utf8))
        let kdf = try JSONDecoder().decode(
            PreloginResponse.self,
            from: Data(#"{"kdf":0,"kdfIterations":\#(iterations),"kdfMemory":null,"kdfParallelism":null}"#.utf8)
        )
        let store = try VaultStore(inMemory: true)
        try store.saveSession(
            profileId: "p1",
            email: email,
            environment: .selfHosted(URL(string: "http://localhost:8888")!),
            kdf: kdf,
            protectedUserKey: protectedUserKey,
            encryptedPrivateKey: nil,
            sync: sync,
            syncDate: Date(timeIntervalSince1970: 1_800_000_000)
        )
        if let salt {
            let account = try XCTUnwrap(store.account(profileId: "p1"))
            account.masterPasswordSalt = salt
            try store.container.mainContext.save()
        }
        return (store, userKey)
    }

    func testExplicitSaltWorksForBothExtensionUnlockPaths() throws {
        let (store, expected) = try makeStore(salt: "  Different+Salt=  ")
        let unlocker = VaultUnlocker(store: store, keychain: FakeKeychain())
        let context = try unlocker.unlockContext()
        XCTAssertEqual(context.derivationSalt, "  Different+Salt=  ")
        XCTAssertEqual(try VaultUnlocker.deriveUserKey(masterPassword: password, context: context), expected)
        XCTAssertEqual(try unlocker.unlockWithMasterPassword(password).count, 2)
    }

    func testUnlockWithMasterPasswordDecryptsLogins() throws {
        let (store, _) = try makeStore()
        let unlocker = VaultUnlocker(store: store, keychain: FakeKeychain())

        let credentials = try unlocker.unlockWithMasterPassword(password)
        // Two logins; the secure note is excluded.
        XCTAssertEqual(credentials.count, 2)
        let example = try XCTUnwrap(credentials.first { $0.name == "Example" })
        XCTAssertEqual(example.username, "alice")
        XCTAssertEqual(example.uriStrings, ["https://example.com"])
        XCTAssertFalse(example.reprompt, "fixture logins are not re-prompt")
        // The password stays ciphertext until the credential is picked.
        XCTAssertNotEqual(example.encryptedPassword, "s3cret")
        let userKey = try VaultUnlocker.deriveUserKey(
            masterPassword: password,
            context: try unlocker.unlockContext()
        )
        XCTAssertEqual(example.password(using: userKey), "s3cret")
    }

    func testWrongMasterPasswordThrows() throws {
        let (store, _) = try makeStore()
        let unlocker = VaultUnlocker(store: store, keychain: FakeKeychain())
        XCTAssertThrowsError(try unlocker.unlockWithMasterPassword("wrong password")) { error in
            XCTAssertEqual(error as? CryptoError, .macValidationFailed)
        }
    }

    func testPasswordlessLoginsKeepTheirPasskeysWithoutPasswordSuggestions() throws {
        let (store, key) = try makeStore()
        let cipher = try XCTUnwrap(store.ciphers(profileId: "p1").first { $0.cipherId == "c1" })
        let registration = try PasskeyAuthenticator().makeCredential(rpId: "example.com", userHandle: Data([1, 2, 3]))
        func enc(_ value: String) throws -> String { try key.encrypt(Data(value.utf8)).serialized }
        cipher.fido2CredentialsJSON = String(decoding: try JSONSerialization.data(withJSONObject: [[
            "credentialId": try enc(BitwardenCredentialIdentifier.encode(registration.credentialId)),
            "rpId": try enc("example.com"), "userName": try enc("alice"),
            "userHandle": try enc("AQID"), "keyValue": try enc(registration.privateKeyPKCS8Base64URL),
        ]]), as: UTF8.self)
        let unlocker = VaultUnlocker(store: store, keychain: FakeKeychain())
        let account = try VaultAccountContext(XCTUnwrap(store.account()))
        for absent in [nil, ""] as [String?] {
            cipher.password = absent
            try store.container.mainContext.save()
            XCTAssertEqual(try unlocker.loginCredentials(profileId: "p1", userKey: key).credentials.map(\.id), ["c2"])
            let passkeys = try unlocker.passkeyCredentials(profileId: "p1", userKey: key)
            XCTAssertEqual(passkeys.map(\.credentialId), [registration.credentialId])
            XCTAssertFalse(try XCTUnwrap(passkeys.first).assertion(clientDataHash: Data(repeating: 1, count: 32), userKey: key).signature.isEmpty)
            let suggestions = try unlocker.suggestions(account: account, userKey: key)
            XCTAssertFalse(suggestions.contains { if case .password = $0 { return true }; return false })
            XCTAssertTrue(suggestions.contains { if case .passkey = $0 { return true }; return false })
            XCTAssertTrue(try unlocker.registrationTargets(account: account, userKey: key).contains { $0.id == "c1" })
        }
        // An explicitly encrypted empty password is distinct from no field.
        cipher.password = try enc("")
        try store.container.mainContext.save()
        let explicitEmpty = try XCTUnwrap(unlocker.loginCredentials(profileId: "p1", userKey: key).credentials.first { $0.id == "c1" })
        XCTAssertEqual(explicitEmpty.password(using: key), "")
    }

    func testPinUnlockRoundTrip() throws {
        let (store, userKey) = try makeStore()
        let keychain = FakeKeychain()
        try VaultKeyStore(keychain: keychain).enablePinUnlock(userKeyMaterial: userKey.keyMaterial, pin: "246810", profileId: "p1")

        let unlocker = VaultUnlocker(store: store, keychain: keychain)
        XCTAssertTrue(unlocker.hasQuickUnlock)
        let credentials = try unlocker.unlockWithPin("246810")
        XCTAssertEqual(credentials.count, 2)
        XCTAssertThrowsError(try unlocker.unlockWithPin("000000"))
    }

    func testAccountInfoReflectsQuickUnlock() throws {
        let (store, userKey) = try makeStore()
        let keychain = FakeKeychain()
        let unlocker = VaultUnlocker(store: store, keychain: keychain)

        var info = try XCTUnwrap(unlocker.accountInfo())
        XCTAssertEqual(info.email, email)
        XCTAssertFalse(info.pinUnlockAvailable)

        try VaultKeyStore(keychain: keychain).enablePinUnlock(userKeyMaterial: userKey.keyMaterial, pin: "246810", profileId: "p1")
        info = try XCTUnwrap(unlocker.accountInfo())
        XCTAssertTrue(info.pinUnlockAvailable)
    }

    func testNoCachedVaultReported() throws {
        let store = try VaultStore(inMemory: true)
        let unlocker = VaultUnlocker(store: store, keychain: FakeKeychain())
        XCTAssertNil(try unlocker.accountInfo())
        XCTAssertThrowsError(try unlocker.unlockWithMasterPassword(password)) { error in
            XCTAssertEqual(error as? VaultUnlockError, .noCachedVault)
        }
    }
}
