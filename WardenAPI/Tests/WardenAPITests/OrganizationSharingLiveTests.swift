import WardenTestSupport
import Foundation
import WardenAPI
import WardenCrypto
import XCTest

/// Live round-trips for the two org-ownership writes against the rig:
/// create-into-org (`POST /ciphers/create`) and move-to-org share
/// (`PUT /ciphers/{id}/share`). Both encrypt under the organization key the
/// user unwraps from the sync profile, then verify the server files the item
/// into the collection and it decrypts under the org key. Skips when
/// Vaultwarden is unreachable.
final class OrganizationSharingLiveTests: XCTestCase {
    private static let masterPassword = "fixture master password 2026!"
    private static let baseURL = URL(
        string: ProcessInfo.processInfo.environment["VAULTWARDEN_URL"] ?? "http://localhost:8888"
    )!
    private let client = WardenClient(environment: .selfHosted(baseURL), session: LiveVaultwarden.session)

    private func requireServer() async throws {
        try await LiveVaultwarden.requireServer()
    }

    /// The org key + a writable collection id for the fixture org owner.
    private func orgContext(
        login: MasterPasswordLoginResult, token: String
    ) async throws -> (orgId: String, orgKey: SymmetricCryptoKey, collectionId: String) {
        let sync = try await client.sync(accessToken: token)
        let org = try XCTUnwrap(sync.profile.organizations?.first { $0.status == 2 })
        let priv = try RsaPrivateKey(
            protectedPrivateKey: EncString(parsing: try XCTUnwrap(login.token.privateKey)),
            userKey: login.userKey
        )
        let orgKey = try priv.decryptSharedKey(EncString(parsing: try XCTUnwrap(org.key)))
        let collectionId = try XCTUnwrap(sync.collections?.first { $0.organizationId == org.id }?.id)
        return (org.id, orgKey, collectionId)
    }

    /// Create a login owned by the org from the start, verify it lands in the
    /// collection and decrypts under the org key, then permanently delete it.
    func testCreateIntoOrganizationRoundTrip() async throws {
        try await requireServer()
        let login = try await client.loginWithMasterPassword(
            email: "pbkdf2-user@iwarden.test", masterPassword: Self.masterPassword,
            deviceIdentifier: UUID().uuidString
        )
        let token = login.token.accessToken
        let ctx = try await orgContext(login: login, token: token)
        func enc(_ s: String) throws -> String { try ctx.orgKey.encrypt(Data(s.utf8)).serialized }

        var request = CipherWriteRequest(
            type: 1, name: try enc("Live Create-Into-Org"), organizationId: ctx.orgId
        )
        request.login = .init(username: try enc("orguser"), password: try enc("orgpass"))
        let created = try await client.createCipherInOrganization(
            request, collectionIds: [ctx.collectionId], accessToken: token
        )

        XCTAssertEqual(created.organizationId, ctx.orgId)
        XCTAssertEqual(created.collectionIds, [ctx.collectionId])
        let name = try ctx.orgKey.decryptUTF8(EncString(parsing: try XCTUnwrap(created.name)))
        XCTAssertEqual(name, "Live Create-Into-Org")

        try await client.permanentlyDeleteCipher(id: created.id, accessToken: token)
    }

    /// Create a personal item, move it into the org, verify it becomes
    /// org-owned + filed into the collection + decrypts under the org key,
    /// then permanently delete it.
    func testShareToOrganizationRoundTrip() async throws {
        try await requireServer()
        let login = try await client.loginWithMasterPassword(
            email: "pbkdf2-user@iwarden.test", masterPassword: Self.masterPassword,
            deviceIdentifier: UUID().uuidString
        )
        let token = login.token.accessToken
        let ctx = try await orgContext(login: login, token: token)

        // A personal item, encrypted under the user key.
        func encUser(_ s: String) throws -> String { try login.userKey.encrypt(Data(s.utf8)).serialized }
        var personal = CipherWriteRequest(type: 1, name: try encUser("Live Share Source"))
        personal.login = .init(username: try encUser("me"), password: try encUser("secret"))
        let created = try await client.createCipher(personal, accessToken: token)
        XCTAssertNil(created.organizationId)

        // Re-encrypt every field under the org key and share it in.
        func encOrg(_ s: String) throws -> String { try ctx.orgKey.encrypt(Data(s.utf8)).serialized }
        var shared = CipherWriteRequest(
            type: 1, name: try encOrg("Live Share Source"), organizationId: ctx.orgId
        )
        shared.login = .init(username: try encOrg("me"), password: try encOrg("secret"))
        let result = try await client.shareCipher(
            id: created.id, shared, collectionIds: [ctx.collectionId], accessToken: token
        )

        XCTAssertEqual(result.organizationId, ctx.orgId)
        XCTAssertEqual(result.collectionIds, [ctx.collectionId])
        let name = try ctx.orgKey.decryptUTF8(EncString(parsing: try XCTUnwrap(result.name)))
        XCTAssertEqual(name, "Live Share Source")

        try await client.permanentlyDeleteCipher(id: result.id, accessToken: token)
    }
}
