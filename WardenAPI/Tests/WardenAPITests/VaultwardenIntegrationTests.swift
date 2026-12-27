import WardenTestSupport
import Foundation
import Security
import WardenAPI
import WardenCrypto
import XCTest

/// End-to-end tests against a local Vaultwarden with accounts created by
/// `scripts/setup_vaultwarden_fixtures.py` — an independent Python/OpenSSL
/// implementation of the Bitwarden client crypto. Logging into an account
/// this code did not create and decrypting an item it did not encrypt is
/// the interoperability proof for the whole stack.
///
/// Skipped automatically when no server is reachable. Set VAULTWARDEN_URL
/// to override the default http://localhost:8888.
final class VaultwardenIntegrationTests: XCTestCase {
    // Constants mirrored from scripts/setup_vaultwarden_fixtures.py.
    private static let masterPassword = "fixture master password 2026!"
    private static let itemName = "iWarden Fixture Login"
    private static let itemUsername = "fixture-user"
    private static let itemPassword = "item password: correct horse battery staple"
    private static let itemUri = "https://fixtures.iwarden.test/login"
    private static let itemNotes = "Seeded by scripts/setup_vaultwarden_fixtures.py"

    private static let baseURL = URL(
        string: ProcessInfo.processInfo.environment["VAULTWARDEN_URL"] ?? "http://localhost:8888"
    )!

    private let client = WardenClient(environment: .selfHosted(baseURL), session: LiveVaultwarden.session)

    private func requireServer() async throws {
        try await LiveVaultwarden.requireServer()
    }

    func testPbkdf2AccountEndToEnd() async throws {
        try await requireServer()
        try await assertEndToEnd(email: "pbkdf2-user@iwarden.test", expectedKdf: 0)
    }

    func testArgon2idAccountEndToEnd() async throws {
        try await requireServer()
        try await assertEndToEnd(email: "argon2-user@iwarden.test", expectedKdf: 1)
    }

    func testDeliveredRsaPrivateKeyUnwrapsAndRoundTrips() async throws {
        // The privateKey delivered at login is a Vaultwarden-generated
        // PKCS#8 blob wrapped under the user key — the real-world format the
        // PKCS#8 parser and SecKey import must handle. A local round trip
        // through the derived public key proves the imported key works.
        try await requireServer()
        let login = try await client.loginWithMasterPassword(
            email: "pbkdf2-user@iwarden.test",
            masterPassword: Self.masterPassword,
            deviceIdentifier: UUID().uuidString
        )
        let protected = try EncString(parsing: try XCTUnwrap(login.token.privateKey))
        let rsaKey = try RsaPrivateKey(protectedPrivateKey: protected, userKey: login.userKey)

        let sharedKey = try SymmetricCryptoKey.generate()
        var error: Unmanaged<CFError>?
        let ciphertext = try XCTUnwrap(SecKeyCreateEncryptedData(
            try rsaKey.publicKey(),
            .rsaEncryptionOAEPSHA1,
            sharedKey.keyMaterial as CFData,
            &error
        ) as Data?)
        let encString = try EncString(parsing: "4.\(ciphertext.base64EncodedString())")
        XCTAssertEqual(try rsaKey.decryptSharedKey(encString), sharedKey)
    }

    func testRefreshTokenGrant() async throws {
        try await requireServer()
        let login = try await client.loginWithMasterPassword(
            email: "pbkdf2-user@iwarden.test",
            masterPassword: Self.masterPassword,
            deviceIdentifier: UUID().uuidString
        )
        let refreshToken = try XCTUnwrap(login.token.refreshToken)

        let refreshed = try await client.refresh(refreshToken: refreshToken)
        XCTAssertFalse(refreshed.accessToken.isEmpty)
        // (No inequality check: Vaultwarden JWTs are deterministic, so a
        // refresh within the same second yields an identical token.)

        // The refreshed access token must be good for API calls.
        let sync = try await client.sync(accessToken: refreshed.accessToken)
        XCTAssertEqual(sync.profile.email, "pbkdf2-user@iwarden.test")
        let owner = try await client.profile(accessToken: refreshed.accessToken)
        XCTAssertEqual(owner.email.lowercased(), "pbkdf2-user@iwarden.test")
    }

    func testCipherWriteLifecycle() async throws {
        try await requireServer()
        let login = try await client.loginWithMasterPassword(
            email: "pbkdf2-user@iwarden.test",
            masterPassword: Self.masterPassword,
            deviceIdentifier: UUID().uuidString
        )
        let token = login.token.accessToken
        let key = login.userKey
        func encrypt(_ value: String) throws -> String {
            try key.encrypt(Data(value.utf8)).serialized
        }
        func decrypt(_ value: String?) throws -> String {
            try key.decryptUTF8(EncString(parsing: XCTUnwrap(value)))
        }

        // Create
        let name = "write-lifecycle-\(UUID().uuidString.prefix(8))"
        var request = CipherWriteRequest(
            type: 1,
            name: try encrypt(name),
            notes: try encrypt("created by testCipherWriteLifecycle"),
            favorite: true,
            login: .init(
                username: try encrypt("write-tester"),
                password: try encrypt("first password"),
                uris: [.init(uri: try encrypt("https://write.iwarden.test"))]
            )
        )
        let created = try await client.createCipher(request, accessToken: token)
        XCTAssertEqual(try decrypt(created.name), name)
        XCTAssertEqual(created.favorite, true)
        XCTAssertNil(created.deletedDate)

        // Update (password change with history, guarded by revision date)
        request.login?.password = try encrypt("second password")
        request.passwordHistory = [
            PasswordHistoryEntry(lastUsedDate: "2026-07-04T12:00:00.000Z", password: try XCTUnwrap(created.login?.password)),
        ]
        request.lastKnownRevisionDate = created.revisionDate
        let updated = try await client.updateCipher(id: created.id, request, accessToken: token)
        XCTAssertEqual(try decrypt(updated.login?.password), "second password")
        XCTAssertEqual(updated.passwordHistory?.count, 1)
        XCTAssertEqual(try decrypt(updated.passwordHistory?.first?.password), "first password")

        // Visible in sync until trashed
        let synced = try await client.sync(accessToken: token)
        XCTAssertTrue(synced.ciphers.contains { $0.id == created.id && $0.deletedDate == nil })

        try await client.softDeleteCipher(id: created.id, accessToken: token)
        let afterTrash = try await client.sync(accessToken: token)
        let trashed = try XCTUnwrap(afterTrash.ciphers.first { $0.id == created.id })
        XCTAssertNotNil(trashed.deletedDate)

        // Clean up the dev server: purge for real and confirm it is gone.
        try await client.permanentlyDeleteCipher(id: created.id, accessToken: token)
        let afterPurge = try await client.sync(accessToken: token)
        XCTAssertFalse(afterPurge.ciphers.contains { $0.id == created.id })
    }

    func testRevisionDateAdvancesOnWrite() async throws {
        try await requireServer()
        let login = try await client.loginWithMasterPassword(
            email: "pbkdf2-user@iwarden.test",
            masterPassword: Self.masterPassword,
            deviceIdentifier: UUID().uuidString
        )
        let token = login.token.accessToken
        let before = try await client.accountRevisionDate(accessToken: token)
        XCTAssertGreaterThan(before, 0)

        let created = try await client.createCipher(
            CipherWriteRequest(
                type: 2,
                name: try login.userKey.encrypt(Data("revision probe".utf8)).serialized,
                secureNote: .init()
            ),
            accessToken: token
        )
        let after = try await client.accountRevisionDate(accessToken: token)
        XCTAssertGreaterThan(after, before)
        try await client.permanentlyDeleteCipher(id: created.id, accessToken: token)
    }

    func testFolderLifecycle() async throws {
        try await requireServer()
        let login = try await client.loginWithMasterPassword(
            email: "pbkdf2-user@iwarden.test",
            masterPassword: Self.masterPassword,
            deviceIdentifier: UUID().uuidString
        )
        let token = login.token.accessToken
        let key = login.userKey
        func encrypt(_ value: String) throws -> String {
            try key.encrypt(Data(value.utf8)).serialized
        }

        let created = try await client.createFolder(encryptedName: try encrypt("Test Folder"), accessToken: token)
        XCTAssertEqual(try key.decryptUTF8(EncString(parsing: created.name)), "Test Folder")

        let renamed = try await client.updateFolder(id: created.id, encryptedName: try encrypt("Renamed Folder"), accessToken: token)
        XCTAssertEqual(try key.decryptUTF8(EncString(parsing: renamed.name)), "Renamed Folder")

        // Assign a cipher to it, then delete the folder: the item must
        // survive with its folder cleared.
        let cipher = try await client.createCipher(
            CipherWriteRequest(
                type: 2,
                name: try encrypt("folder occupant"),
                folderId: created.id,
                secureNote: .init()
            ),
            accessToken: token
        )
        XCTAssertEqual(cipher.folderId, created.id)

        try await client.deleteFolder(id: created.id, accessToken: token)
        let sync = try await client.sync(accessToken: token)
        XCTAssertFalse(sync.folders.contains { $0.id == created.id })
        let survivor = try XCTUnwrap(sync.ciphers.first { $0.id == cipher.id })
        XCTAssertNil(survivor.folderId)

        try await client.permanentlyDeleteCipher(id: cipher.id, accessToken: token)
    }

    func testCardCipherRoundTrip() async throws {
        try await requireServer()
        let login = try await client.loginWithMasterPassword(
            email: "pbkdf2-user@iwarden.test",
            masterPassword: Self.masterPassword,
            deviceIdentifier: UUID().uuidString
        )
        let token = login.token.accessToken
        let key = login.userKey
        func encrypt(_ value: String) throws -> String {
            try key.encrypt(Data(value.utf8)).serialized
        }
        func decrypt(_ value: String?) throws -> String {
            try key.decryptUTF8(EncString(parsing: XCTUnwrap(value)))
        }

        var request = CipherWriteRequest(
            type: 3,
            name: try encrypt("card round trip"),
            card: .init(
                cardholderName: try encrypt("Round Tripper"),
                brand: try encrypt("Mastercard"),
                number: try encrypt("5555555555554444"),
                expMonth: try encrypt("06"),
                expYear: try encrypt("2031"),
                code: try encrypt("321")
            )
        )
        let created = try await client.createCipher(request, accessToken: token)
        XCTAssertEqual(created.cipherType, .card)
        XCTAssertEqual(try decrypt(created.card?.number), "5555555555554444")
        XCTAssertEqual(try decrypt(created.card?.code), "321")

        request.card?.number = try encrypt("4000056655665556")
        request.lastKnownRevisionDate = created.revisionDate
        let updated = try await client.updateCipher(id: created.id, request, accessToken: token)
        XCTAssertEqual(try decrypt(updated.card?.number), "4000056655665556")
        XCTAssertEqual(try decrypt(updated.card?.brand), "Mastercard")

        try await client.permanentlyDeleteCipher(id: created.id, accessToken: token)
    }

    func testTwoFactorLoginFlow() async throws {
        try await requireServer()
        let email = "totp2fa-user@iwarden.test"
        let deviceIdentifier = UUID().uuidString

        // Without a second factor the server must challenge with the
        // authenticator provider.
        do {
            _ = try await client.loginWithMasterPassword(
                email: email,
                masterPassword: Self.masterPassword,
                deviceIdentifier: deviceIdentifier
            )
            XCTFail("expected a two-factor challenge")
        } catch WardenAPIError.twoFactorRequired(let providers, _) {
            XCTAssertTrue(providers.contains(0), "providers were \(providers)")
        }

        // A current TOTP code satisfies the challenge; asking to be
        // remembered yields a bypass token.
        let generator = try XCTUnwrap(TotpGenerator(bitwardenField: LiveVaultwarden.totpSecret(email: email)))
        let login = try await client.loginWithMasterPassword(
            email: email,
            masterPassword: Self.masterPassword,
            deviceIdentifier: deviceIdentifier,
            twoFactor: TwoFactorCredentials(provider: 0, token: generator.code(), remember: true)
        )
        XCTAssertFalse(login.token.accessToken.isEmpty)
        let rememberToken = try XCTUnwrap(login.token.twoFactorToken)

        // The remember token (provider 5) bypasses the second factor for
        // the same device.
        let remembered = try await client.loginWithMasterPassword(
            email: email,
            masterPassword: Self.masterPassword,
            deviceIdentifier: deviceIdentifier,
            twoFactor: TwoFactorCredentials(provider: 5, token: rememberToken, remember: false)
        )
        XCTAssertFalse(remembered.token.accessToken.isEmpty)
    }

    func testWrongPasswordIsRejected() async throws {
        try await requireServer()
        do {
            _ = try await client.loginWithMasterPassword(
                email: "pbkdf2-user@iwarden.test",
                masterPassword: "not the master password",
                deviceIdentifier: UUID().uuidString
            )
            XCTFail("login with a wrong password must fail")
        } catch let WardenAPIError.httpFailure(statusCode, _) {
            XCTAssertEqual(statusCode, 400)
        }
    }

    private func assertEndToEnd(email: String, expectedKdf: Int) async throws {
        let prelogin = try await client.prelogin(email: email)
        XCTAssertEqual(prelogin.kdf, expectedKdf)

        let result = try await client.loginWithMasterPassword(
            email: email,
            masterPassword: Self.masterPassword,
            deviceIdentifier: UUID().uuidString
        )
        XCTAssertNotNil(result.userKey.macKey, "user key must be an authenticated 64-byte key")

        let sync = try await client.sync(accessToken: result.token.accessToken)
        XCTAssertEqual(sync.profile.email, email)

        let key = result.userKey
        let fixture = try sync.ciphers.first { cipher in
            // Org-owned ciphers (the org fixture) are encrypted under the org
            // key, not the user key — decrypting them here would MAC-fail.
            guard cipher.organizationId == nil,
                  cipher.cipherType == .login, let name = cipher.name else { return false }
            return try key.decryptUTF8(EncString(parsing: name)) == Self.itemName
        }
        let cipher = try XCTUnwrap(fixture, "fixture item not found; run scripts/setup_vaultwarden_fixtures.py")

        let login = try XCTUnwrap(cipher.login)
        func decrypted(_ field: String?) throws -> String {
            try key.decryptUTF8(EncString(parsing: XCTUnwrap(field)))
        }
        XCTAssertEqual(try decrypted(login.username), Self.itemUsername)
        XCTAssertEqual(try decrypted(login.password), Self.itemPassword)
        XCTAssertEqual(try decrypted(login.uris?.first?.uri), Self.itemUri)
        XCTAssertEqual(try decrypted(cipher.notes), Self.itemNotes)

        // The private key delivered at login must also unwrap: it decrypts
        // to a DER blob (starts 0x30) under the user key.
        let privateKey = try XCTUnwrap(result.token.privateKey)
        let der = try key.decrypt(EncString(parsing: privateKey))
        XCTAssertEqual(der.first, 0x30)
    }

    func testCreateAccountThenLogin() async throws {
        try await requireServer()
        // Unique email per run so re-registration doesn't collide.
        let email = "signup-\(UUID().uuidString.prefix(8))@iwarden.test".lowercased()
        let password = "New Account Master Password 2026!"
        try await client.createAccount(email: email, masterPassword: password, hint: "the usual place")

        // Sign in with the freshly created account.
        let login = try await client.loginWithMasterPassword(
            email: email, masterPassword: password, deviceIdentifier: UUID().uuidString
        )
        XCTAssertFalse(login.token.accessToken.isEmpty)
        // Registered with the Argon2id default.
        guard case .argon2id(let iterations, let memory, let parallelism) = try login.prelogin.kdfConfiguration() else {
            return XCTFail("expected Argon2id KDF")
        }
        XCTAssertEqual(iterations, 3)
        XCTAssertEqual(memory, 64)
        XCTAssertEqual(parallelism, 4)
        // The protected private key we registered unwraps under the derived user key.
        let protected = try EncString(parsing: try XCTUnwrap(login.token.privateKey))
        _ = try RsaPrivateKey(protectedPrivateKey: protected, userKey: login.userKey)
        // And the user key round-trips.
        let enc = try login.userKey.encrypt(Data("roundtrip".utf8))
        XCTAssertEqual(try login.userKey.decrypt(enc), Data("roundtrip".utf8))
    }

}
