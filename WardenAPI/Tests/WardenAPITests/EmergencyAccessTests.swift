import WardenTestSupport
import Foundation
import WardenAPI
import WardenCrypto
import XCTest

final class EmergencyAccessTests: XCTestCase {
    func testDecodesTrustedGranteeDetails() throws {
        // A real record captured from Vaultwarden's /emergency-access/trusted.
        let json = """
        {"avatarColor":null,"email":"argon2-user@iwarden.test",
         "granteeId":"5f3a902e-583f-41a0-8205-4164412773d6",
         "id":"5cbe5c58-0c81-4459-8dca-50b6c67ece30","name":"argon2-user",
         "object":"emergencyAccessGranteeDetails","status":1,"type":0,"waitTimeDays":7}
        """
        let grantee = try JSONDecoder().decode(EmergencyAccessGrantee.self, from: Data(json.utf8))
        XCTAssertEqual(grantee.id, "5cbe5c58-0c81-4459-8dca-50b6c67ece30")
        XCTAssertEqual(grantee.granteeId, "5f3a902e-583f-41a0-8205-4164412773d6")
        XCTAssertEqual(grantee.email, "argon2-user@iwarden.test")
        XCTAssertEqual(grantee.waitTimeDays, 7)
        XCTAssertEqual(grantee.statusValue, .accepted)
        XCTAssertEqual(grantee.typeValue, .view)
    }

    func testDecodesTakeover() throws {
        let json = """
        {"kdf":0,"kdfIterations":600000,"kdfMemory":null,"kdfParallelism":null,
         "keyEncrypted":"4.wrappedGrantorKey","object":"emergencyAccessTakeover"}
        """
        let takeover = try JSONDecoder().decode(EmergencyAccessTakeover.self, from: Data(json.utf8))
        XCTAssertEqual(takeover.keyEncrypted, "4.wrappedGrantorKey")
        XCTAssertEqual(takeover.kdf, 0)
        XCTAssertEqual(takeover.kdfIterations, 600_000)
        XCTAssertNil(takeover.kdfMemory)
    }

    // MARK: Live grantor flow

    private static let masterPassword = "fixture master password 2026!"
    private static let baseURL = URL(
        string: ProcessInfo.processInfo.environment["VAULTWARDEN_URL"] ?? "http://localhost:8888"
    )!
    private let client = WardenClient(environment: .selfHosted(baseURL), session: LiveVaultwarden.session)

    private func requireServer() async throws {
        try await LiveVaultwarden.requireServer()
    }

    /// Invite → confirm → delete, encrypting the grantor's user key to the
    /// grantee's real public key with `RsaPublicKey` — the interop proof that
    /// the server accepts our RSA-wrapped key and reaches Confirmed (status 2).
    func testGrantorInviteConfirmDeleteRoundTrip() async throws {
        try await requireServer()
        let grantorEmail = "pbkdf2-user@iwarden.test"
        let granteeEmail = "argon2-user@iwarden.test"
        let login = try await client.loginWithMasterPassword(
            email: grantorEmail, masterPassword: Self.masterPassword, deviceIdentifier: UUID().uuidString
        )
        let token = login.token.accessToken

        // Clean slate, then invite.
        for existing in try await client.emergencyAccessTrusted(accessToken: token) where existing.email == granteeEmail {
            try await client.removeEmergencyAccess(id: existing.id, accessToken: token)
        }
        try await client.inviteEmergencyAccess(email: granteeEmail, type: .view, waitTimeDays: 7, accessToken: token)

        let trusted = try await client.emergencyAccessTrusted(accessToken: token)
        let grantee = try XCTUnwrap(trusted.first { $0.email == granteeEmail })
        let granteeId = try XCTUnwrap(grantee.granteeId)

        // Fetch the grantee's public key, encrypt our user key to it, confirm.
        let publicKeyBase64 = try await client.userPublicKey(userId: granteeId, accessToken: token)
        let spki = try XCTUnwrap(Data(base64Encoded: publicKeyBase64))
        let wrapped = try RsaPublicKey(spki: spki).encrypt(login.userKey.keyMaterial, using: .sha1)
        try await client.confirmEmergencyAccess(id: grantee.id, encryptedKey: wrapped.serialized, accessToken: token)

        let confirmed = try await client.emergencyAccessTrusted(accessToken: token).first { $0.id == grantee.id }
        XCTAssertEqual(confirmed?.statusValue, .confirmed)

        // Cleanup.
        try await client.removeEmergencyAccess(id: grantee.id, accessToken: token)
    }

    /// The full grantee/View chain: confirm → initiate → approve → view →
    /// unwrap the grantor's key with the grantee's RSA private key → decrypt a
    /// grantor cipher. Proves emergency-access recovery decrypts end to end.
    func testGranteeViewDecryptsGrantorVault() async throws {
        try await requireServer()
        let grantorEmail = "pbkdf2-user@iwarden.test"
        let granteeEmail = "argon2-user@iwarden.test"
        let grantor = try await client.loginWithMasterPassword(
            email: grantorEmail, masterPassword: Self.masterPassword, deviceIdentifier: UUID().uuidString
        )
        let grantee = try await client.loginWithMasterPassword(
            email: granteeEmail, masterPassword: Self.masterPassword, deviceIdentifier: UUID().uuidString
        )
        let grantorToken = grantor.token.accessToken
        let granteeToken = grantee.token.accessToken

        // Grantor: clean, invite, confirm.
        for existing in try await client.emergencyAccessTrusted(accessToken: grantorToken) where existing.email == granteeEmail {
            try await client.removeEmergencyAccess(id: existing.id, accessToken: grantorToken)
        }
        try await client.inviteEmergencyAccess(email: granteeEmail, type: .view, waitTimeDays: 1, accessToken: grantorToken)
        let trusted = try await client.emergencyAccessTrusted(accessToken: grantorToken)
        let contact = try XCTUnwrap(trusted.first { $0.email == granteeEmail })
        let granteeId = try XCTUnwrap(contact.granteeId)
        let publicKey = try await client.userPublicKey(userId: granteeId, accessToken: grantorToken)
        let spki = try XCTUnwrap(Data(base64Encoded: publicKey))
        let wrapped = try RsaPublicKey(spki: spki).encrypt(grantor.userKey.keyMaterial, using: .sha1)
        try await client.confirmEmergencyAccess(id: contact.id, encryptedKey: wrapped.serialized, accessToken: grantorToken)

        // Grantee: initiate → grantor approves → grantee views.
        let granted = try await client.emergencyAccessGranted(accessToken: granteeToken)
        let relationship = try XCTUnwrap(granted.first { $0.email == grantorEmail })
        try await client.initiateEmergencyAccess(id: relationship.id, accessToken: granteeToken)
        try await client.approveEmergencyAccess(id: relationship.id, accessToken: grantorToken)
        let view = try await client.emergencyAccessView(id: relationship.id, accessToken: granteeToken)

        // Unwrap the grantor's user key with the grantee's private key, decrypt.
        let granteePrivate = try RsaPrivateKey(
            protectedPrivateKey: EncString(parsing: try XCTUnwrap(grantee.token.privateKey)),
            userKey: grantee.userKey
        )
        let grantorKey = try granteePrivate.decryptSharedKey(EncString(parsing: view.keyEncrypted))
        XCTAssertFalse(view.ciphers.isEmpty, "the grantor's vault has items")
        let cipherName = try XCTUnwrap(view.ciphers.first?.name)
        let decrypted = try grantorKey.decryptUTF8(EncString(parsing: cipherName))
        XCTAssertFalse(decrypted.isEmpty)

        try await client.removeEmergencyAccess(id: contact.id, accessToken: grantorToken)
    }
}
