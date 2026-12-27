import CryptoKit
import Foundation
import WardenAPI
import WardenCrypto
import WardenPasskey
import WardenSecurity
import XCTest
@testable import WardenVault

@MainActor
final class PasskeyDestinationTests: XCTestCase {
    private func authenticate(_ http: ExtensionHTTP, account: VaultAccountContext) async throws {
        try await http.wait("/identity/connect/token")
        try http.reply("/identity/connect/token", json: ["access_token": "access", "token_type": "Bearer"])
        try await http.wait("/api/accounts/profile")
        try http.reply("/api/accounts/profile", json: ["id": account.profileId, "email": account.email, "key": account.protectedUserKey])
    }

    func testAppendUsesFreshItemKeyAndPreservesExistingAndUnknownFields() async throws {
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        try TokenVault(keychain: fixture.keychain).setRefreshToken("refresh", profileId: account.profileId)
        let http = ExtensionHTTP()
        let contentKey = try SymmetricCryptoKey.generate()
        let enc: (String) throws -> String = { try contentKey.encrypt(Data($0.utf8)).serialized }
        let oldCredential: [String: Any] = ["credentialId": try enc("old-id"), "futureCredentialField": try enc("keep")]
        let source: [String: Any] = ["id": "c1", "type": 1, "name": try enc("Fresh login"), "notes": try enc("notes"),
            "key": try fixture.userKey.encrypt(contentKey.keyMaterial).serialized,
            "favorite": true, "folderId": "folder-1", "reprompt": 0, "revisionDate": "2026-11-09T00:00:00Z",
            "futureCipherField": ["encrypted": try enc("future")],
            "login": ["username": try enc("alice"), "password": try enc("unchanged password"), "totp": try enc("OTP"),
                "uris": [["uri": try enc("https://example.com"), "match": 3]],
                "futureLoginField": try enc("future login data"), "fido2Credentials": [oldCredential]],
            "fields": [["type": 0, "name": try enc("custom"), "value": try enc("value")]],
            "passwordHistory": [["password": try enc("old password"), "lastUsedDate": "2026-01-01T00:00:00Z"]]]
        var published = false
        let registrar = PasskeyRegistrar(store: fixture.store, keychain: fixture.keychain,
            makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) },
            publishSuggestions: { context, key in
                let suggestions = try? VaultUnlocker(store: fixture.store, keychain: fixture.keychain).suggestions(account: context, userKey: key)
                published = suggestions?.contains { if case .passkey = $0 { return true }; return false } == true
            })
        let task = Task { try await registrar.register(ExtensionRequestTests.registration,
            userKey: fixture.userKey, account: account, destinationCipherId: "c1") }
        try await authenticate(http, account: account)
        try await http.wait("/api/ciphers/c1")
        try http.reply("/api/ciphers/c1", json: source)
        try await http.wait("/api/ciphers/c1")
        var updated = try http.body("/api/ciphers/c1")
        XCTAssertEqual(updated["lastKnownRevisionDate"] as? String, source["revisionDate"] as? String)
        XCTAssertEqual(updated["futureCipherField"] as? NSDictionary, source["futureCipherField"] as? NSDictionary)
        for field in ["name", "notes", "key", "favorite", "folderId", "fields", "passwordHistory"] {
            XCTAssertTrue(NSDictionary(dictionary: [field: updated[field]!]).isEqual(to: [field: source[field]!]), field)
        }
        let oldLogin = source["login"] as! [String: Any]
        let login = updated["login"] as! [String: Any]
        for field in ["username", "password", "totp", "uris", "futureLoginField"] {
            XCTAssertTrue(NSDictionary(dictionary: [field: login[field]!]).isEqual(to: [field: oldLogin[field]!]), field)
        }
        let credentials = try XCTUnwrap(login["fido2Credentials"] as? [[String: Any]])
        XCTAssertEqual(credentials.count, 2)
        XCTAssertEqual(credentials.first as NSDictionary?, oldCredential as NSDictionary)
        XCTAssertNil(updated["id"])
        updated["id"] = "c1"
        updated["revisionDate"] = "2026-11-09T00:00:01Z"
        try http.reply("/api/ciphers/c1", json: updated)
        let result = try await task.value
        XCTAssertTrue(published, "cache and suggestion metadata must be ready before registration completes")
        let passkeys = try VaultUnlocker(store: fixture.store, keychain: fixture.keychain)
            .passkeyCredentials(profileId: account.profileId, userKey: fixture.userKey)
        let key = try XCTUnwrap(passkeys.first { $0.credentialId == result.credentialId })
        XCTAssertFalse(try key.assertion(clientDataHash: Data(repeating: 1, count: 32), userKey: contentKey).signature.isEmpty)
        XCTAssertThrowsError(try key.assertion(clientDataHash: Data(repeating: 1, count: 32), userKey: fixture.userKey))
    }

    /// Checks an assertion the way a website does: against the public key it
    /// received at registration, which ends the "none" attestation object.
    private func verify(_ assertion: PasskeyAssertion, _ algorithm: PasskeyAlgorithm,
                        registered: PasskeyRegistrar.Result, hash: Data) throws -> Bool {
        let signed = assertion.authenticatorData + hash
        let last = Data(registered.attestationObject.suffix(32))
        switch algorithm {
        case .edDSA:
            return try Curve25519.Signing.PublicKey(rawRepresentation: last)
                .isValidSignature(assertion.signature, for: signed)
        case .es256:
            // x and y are separated by a 3-byte CBOR header.
            let x = Data(registered.attestationObject.suffix(67).prefix(32))
            return try P256.Signing.PublicKey(rawRepresentation: x + last)
                .isValidSignature(.init(derRepresentation: assertion.signature), for: signed)
        }
    }

    func testP256AndEd25519PasskeysShareOneLogin() async throws {
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        try TokenVault(keychain: fixture.keychain).setRefreshToken("refresh", profileId: account.profileId)
        let unlocker = VaultUnlocker(store: fixture.store, keychain: fixture.keychain)
        let name = try fixture.userKey.encrypt(Data("Example".utf8)).serialized
        var server: [String: Any] = ["id": "c1", "type": 1, "name": name, "favorite": false,
            "revisionDate": "2026-12-22T00:00:00Z", "login": ["username": name]]

        // Register one passkey of each kind into the same login.
        var registered: [(algorithm: PasskeyAlgorithm, result: PasskeyRegistrar.Result)] = []
        for algorithm in [PasskeyAlgorithm.es256, .edDSA] {
            let http = ExtensionHTTP()
            let registrar = PasskeyRegistrar(store: fixture.store, keychain: fixture.keychain,
                makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) })
            let task = Task { try await registrar.register(ExtensionRequestTests.registration, userKey: fixture.userKey,
                account: account, destinationCipherId: "c1", algorithm: algorithm) }
            try await authenticate(http, account: account)
            try await http.wait("/api/ciphers/c1")
            try http.reply("/api/ciphers/c1", json: server)
            try await http.wait("/api/ciphers/c1")
            server = try http.body("/api/ciphers/c1")
            server["id"] = "c1"
            server["revisionDate"] = "2026-12-22T00:00:0\(registered.count + 1)Z"
            try http.reply("/api/ciphers/c1", json: server)
            registered.append((algorithm, try await task.value))
        }

        // Replaces the cache with the server's copy, as a full sync does.
        func sync() throws {
            let json: [String: Any] = ["object": "sync", "folders": [], "ciphers": [server],
                "profile": ["id": account.profileId, "email": account.email, "name": "v", "key": account.protectedUserKey]]
            let response = try JSONDecoder().decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject: json))
            try fixture.store.replaceVault(profileId: account.profileId, sync: response, syncDate: .now)
        }
        let hash = Data(repeating: 9, count: 32)
        func assertSignIn(with expected: [(algorithm: PasskeyAlgorithm, result: PasskeyRegistrar.Result)],
                          line: UInt = #line) throws {
            let stored = try unlocker.passkeyCredentials(profileId: account.profileId, userKey: fixture.userKey)
            XCTAssertEqual(Set(stored.map(\.credentialId)), Set(expected.map(\.result.credentialId)), line: line)
            for (algorithm, result) in expected {
                let passkey = try XCTUnwrap(stored.first { $0.credentialId == result.credentialId }, line: line)
                let assertion = try passkey.assertion(clientDataHash: hash, userKey: fixture.userKey)
                XCTAssertTrue(try verify(assertion, algorithm, registered: result, hash: hash), "\(algorithm)", line: line)
            }
        }
        try assertSignIn(with: registered)
        try sync()
        try assertSignIn(with: registered)

        // Deleting either one leaves the other usable.
        let both = server
        for removed in 0...1 {
            server = both
            var login = try XCTUnwrap(server["login"] as? [String: Any])
            var credentials = try XCTUnwrap(login["fido2Credentials"] as? [[String: Any]])
            XCTAssertEqual(credentials.count, 2)
            credentials.remove(at: removed)
            login["fido2Credentials"] = credentials
            server["login"] = login
            try sync()
            try assertSignIn(with: [registered[1 - removed]])
        }
    }

    func testRevisionConflictDoesNotPublishOrReportRegistrationSuccess() async throws {
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        try TokenVault(keychain: fixture.keychain).setRefreshToken("refresh", profileId: account.profileId)
        let http = ExtensionHTTP()
        let registrar = PasskeyRegistrar(store: fixture.store, keychain: fixture.keychain,
            makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) },
            publishSuggestions: { _, _ in XCTFail("conflicted update published") })
        let task = Task { try await registrar.register(ExtensionRequestTests.registration,
            userKey: fixture.userKey, account: account, destinationCipherId: "c1") }
        try await authenticate(http, account: account)
        try await http.wait("/api/ciphers/c1")
        try http.reply("/api/ciphers/c1", json: ["id": "c1", "type": 1,
            "name": "existing", "revisionDate": "2026-11-09T00:00:00Z", "login": ["username": "opaque"]])
        try await http.wait("/api/ciphers/c1")
        try http.reply("/api/ciphers/c1", json: [:], status: 409)
        do { _ = try await task.value; XCTFail("conflict must fail") }
        catch WardenAPIError.httpFailure(let status, _) { XCTAssertEqual(status, 409) }
        XCTAssertEqual(try fixture.store.ciphers(profileId: account.profileId).count, 3)
    }

    func testFreshProtectedLoginRequiresRepromptBeforeUpdating() async throws {
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        try TokenVault(keychain: fixture.keychain).setRefreshToken("refresh", profileId: account.profileId)
        let http = ExtensionHTTP()
        let registrar = PasskeyRegistrar(store: fixture.store, keychain: fixture.keychain,
            makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) })
        let task = Task { try await registrar.register(ExtensionRequestTests.registration,
            userKey: fixture.userKey, account: account, destinationCipherId: "c1") }
        try await authenticate(http, account: account)
        try await http.wait("/api/ciphers/c1")
        try http.reply("/api/ciphers/c1", json: ["id": "c1", "type": 1, "reprompt": 1,
            "revisionDate": "2026-11-09T00:00:00Z", "login": ["username": "opaque"]])
        do { _ = try await task.value; XCTFail("protected login must require confirmation") }
        catch PasskeyRegistrar.RegistrationError.confirmationRequired {}
        XCTAssertEqual(http.seen.filter { $0 == "/api/ciphers/c1" }.count, 1)
    }
}
