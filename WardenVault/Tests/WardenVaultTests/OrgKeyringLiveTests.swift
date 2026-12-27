import WardenTestSupport
import Foundation
import WardenAPI
import WardenCrypto
import XCTest
@testable import WardenVault

/// End-to-end organization support against a local Vaultwarden: the fixture
/// org (created by the independent Python implementation) delivers an
/// RSA-wrapped org key in the profile; the keyring must unwrap it and decrypt
/// the org-owned cipher and the collection name — data this code did not
/// encrypt, under a key it did not wrap. Skipped when no server is reachable;
/// set VAULTWARDEN_URL to override http://localhost:8888.
final class OrgKeyringLiveTests: XCTestCase {
    private static let masterPassword = "fixture master password 2026!"
    private static let baseURL = URL(
        string: ProcessInfo.processInfo.environment["VAULTWARDEN_URL"] ?? "http://localhost:8888"
    )!

    private let client = WardenClient(environment: .selfHosted(baseURL), session: LiveVaultwarden.session)

    private func requireServer() async throws {
        try await LiveVaultwarden.requireServer()
    }

    func testStructuredAccountPrivateKeyDecryptsIndependentOrganizationFixture() async throws {
        try await requireServer()
        let login = try await client.loginWithMasterPassword(email: "pbkdf2-user@iwarden.test",
            masterPassword: Self.masterPassword, deviceIdentifier: UUID().uuidString)
        let data = try await client.rawSync(accessToken: login.token.accessToken)
        var raw = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        var profile = try XCTUnwrap(raw["profile"] as? [String: Any])
        let wrapped = try XCTUnwrap(profile.removeValue(forKey: "privateKey") as? String)
        let rsa = try RsaPrivateKey(protectedPrivateKey: EncString(parsing: wrapped), userKey: login.userKey)
        profile["accountKeys"] = ["publicKeyEncryptionKeyPair": [
            "publicKey": try rsa.publicKeySPKI().base64EncodedString(), "wrappedPrivateKey": wrapped,
        ]]
        raw["profile"] = profile
        let sync = try JSONDecoder().decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject: raw))
        let cipher = try XCTUnwrap(sync.ciphers.first { $0.organizationId != nil })
        let key = try XCTUnwrap(OrgKeyring(profile: sync.profile, userKey: login.userKey)
            .contentKey(forOrganization: cipher.organizationId, userKey: login.userKey))
        XCTAssertEqual(try key.decryptUTF8(EncString(parsing: XCTUnwrap(cipher.name))), "iWarden Org Login")
    }

    func testOrgKeyUnwrapAndDecryption() async throws {
        try await requireServer()
        let login = try await client.loginWithMasterPassword(
            email: "pbkdf2-user@iwarden.test",
            masterPassword: Self.masterPassword,
            deviceIdentifier: UUID().uuidString
        )
        let sync = try await client.sync(accessToken: login.token.accessToken)

        // The fixture org membership arrives with a wrapped key.
        let organization = try XCTUnwrap(
            sync.profile.organizations?.first { $0.name == "iWarden Fixture Org" },
            "the fixture org should be in the profile — run scripts/setup_vaultwarden_fixtures.py"
        )
        XCTAssertNotNil(organization.key)

        // The keyring unwraps it via the profile's RSA private key.
        let keyring = OrgKeyring(profile: sync.profile, userKey: login.userKey)
        let orgKey = try XCTUnwrap(keyring.keys[organization.id], "the org key should unwrap")

        // Content-key resolution: personal → user key, org → org key,
        // unknown org → nil (never a silent wrong-key decrypt).
        XCTAssertEqual(keyring.contentKey(forOrganization: nil, userKey: login.userKey), login.userKey)
        XCTAssertEqual(keyring.contentKey(forOrganization: organization.id, userKey: login.userKey), orgKey)
        XCTAssertNil(keyring.contentKey(forOrganization: "not-a-member", userKey: login.userKey))

        // The org-owned cipher decrypts with the resolved key.
        let cipher = try XCTUnwrap(
            sync.ciphers.first { $0.organizationId == organization.id },
            "the shared fixture login should sync"
        )
        let contentKey = try XCTUnwrap(
            keyring.contentKey(forOrganization: cipher.organizationId, userKey: login.userKey)
        )
        XCTAssertEqual(
            try contentKey.decryptUTF8(EncString(parsing: XCTUnwrap(cipher.name))),
            "iWarden Org Login"
        )
        XCTAssertEqual(
            try contentKey.decryptUTF8(EncString(parsing: XCTUnwrap(cipher.login?.username))),
            "org-user"
        )
        XCTAssertEqual(cipher.collectionIds?.isEmpty, false, "the share should carry its collection")

        // And the collection name decrypts under the org key.
        let collection = try XCTUnwrap(
            sync.collections?.first { $0.organizationId == organization.id }
        )
        XCTAssertEqual(
            try orgKey.decryptUTF8(EncString(parsing: collection.name)),
            "iWarden Org Collection"
        )
        XCTAssertEqual(collection.id, cipher.collectionIds?.first)
    }
}
