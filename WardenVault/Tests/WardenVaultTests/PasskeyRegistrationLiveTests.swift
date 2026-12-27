import Foundation
import WardenAPI
import WardenCrypto
import WardenSecurity
import WardenStore
import WardenTestSupport
import XCTest
@testable import WardenVault

@MainActor
final class PasskeyRegistrationLiveTests: XCTestCase {
    func testNewAndExistingLoginRegistrationCanAssertImmediatelyWithoutAppSync() async throws {
        try await LiveVaultwarden.requireServer()
        let client = WardenClient(environment: .selfHosted(LiveVaultwarden.baseURL), session: LiveVaultwarden.session)
        let password = "fixture master password 2026!"
        let login = try await client.loginWithMasterPassword(email: "compatibility-user@iwarden.test",
            masterPassword: password, deviceIdentifier: UUID().uuidString)
        let sync = try await client.sync(accessToken: login.token.accessToken)
        let store = try VaultStore(inMemory: true)
        try store.saveSession(profileId: sync.profile.id, email: sync.profile.email, environment: client.environment,
            kdf: login.prelogin, protectedUserKey: try XCTUnwrap(sync.profile.key), encryptedPrivateKey: sync.profile.privateKey,
            sync: sync, syncDate: .now)
        let account = try VaultAccountContext(XCTUnwrap(store.account()))
        let keychain = FakeKeychain()
        try TokenVault(keychain: keychain).setRefreshToken(XCTUnwrap(login.token.refreshToken), profileId: account.profileId)
        let contentKey = try SymmetricCryptoKey.generate()
        let enc: (String) throws -> String = { try contentKey.encrypt(Data($0.utf8)).serialized }
        let existing = try await client.createCipher(.init(type: 1, name: try enc("Existing registration destination"),
            notes: try enc("Keep these notes"), favorite: true,
            login: .init(username: try enc("existing user"), password: try enc("Keep this password"),
                totp: try enc("JBSWY3DPEHPK3PXP"), uris: [try .encrypting("https://native-passkey.iwarden.test", using: contentKey)]),
            fields: [.init(type: 0, name: try enc("Custom"), value: try enc("Keep custom"))],
            key: try login.userKey.encrypt(contentKey.keyMaterial).serialized), accessToken: login.token.accessToken)
        try store.upsertCipher(profileId: account.profileId, cipher: existing)
        var published: [CredentialSuggestion] = []
        let registrar = PasskeyRegistrar(store: store, keychain: keychain, makeClient: { _ in client },
            publishSuggestions: { account, key in
                published = (try? VaultUnlocker(store: store, keychain: keychain).suggestions(account: account, userKey: key)) ?? []
            })
        let request = PasskeyRegistrar.Request(relyingPartyIdentifier: "native-passkey.iwarden.test", relyingPartyName: "Native Passkey",
            userName: "alice", userHandle: Data([1, 2, 3]), clientDataHash: Data(repeating: 3, count: 32), userVerified: true)
        let first = try await registrar.register(request, userKey: login.userKey, account: account)
        let second = try await registrar.register(request, userKey: login.userKey, account: account, destinationCipherId: existing.id)
        XCTAssertNotEqual(first.credentialId, second.credentialId)
        XCTAssertTrue(published.contains { if case let .passkey(_, _, id, _, _) = $0 { return id == second.credentialId }; return false })
        let fetched = try await client.cipherUpdateSnapshot(id: existing.id, accessToken: login.token.accessToken).cipher
        XCTAssertEqual(fetched.notes, existing.notes)
        XCTAssertEqual(fetched.login?.password, existing.login?.password)
        XCTAssertEqual(fetched.login?.totp, existing.login?.totp)
        XCTAssertEqual(fetched.login?.uris, existing.login?.uris)
        XCTAssertEqual(fetched.fields, existing.fields)
        XCTAssertEqual(fetched.key, existing.key)
        var asserted = false
        let model = ExtensionModel(unlocker: VaultUnlocker(store: store, keychain: keychain), serviceIdentifiers: [],
            targetRecordIdentifier: nil, onFill: { _, _ in XCTFail("unexpected password fill") }, onCancel: {},
            onAssert: { assertion in asserted = !assertion.signature.isEmpty && assertion.credentialId == second.credentialId },
            passkeyParameters: .init(relyingPartyIdentifier: request.relyingPartyIdentifier, clientDataHash: Data(repeating: 5, count: 32)))
        model.start()
        await model.unlockWithMasterPassword(password)
        guard case .passkeyList(let choices) = model.phase else { return XCTFail("new credentials were not immediately available") }
        model.assertPasskey(try XCTUnwrap(choices.first { $0.credentialId == second.credentialId }))
        XCTAssertTrue(asserted)
        try await client.permanentlyDeleteCipher(id: existing.id, accessToken: login.token.accessToken)
        let createdId = try XCTUnwrap(store.ciphers(profileId: account.profileId).first { cipher in
            cipher.fido2Credentials?.contains { credential in
                (try? login.userKey.decryptUTF8(EncString(parsing: credential.credentialId ?? "")))
                    .flatMap(BitwardenCredentialIdentifier.decode) == first.credentialId
            } == true
        }?.cipherId)
        try await client.permanentlyDeleteCipher(id: createdId, accessToken: login.token.accessToken)
    }
}
