import WardenTestSupport
import Foundation
import WardenAPI
import WardenCrypto
import XCTest
@testable import WardenVault

/// End-to-end attachment lifecycle against a local Vaultwarden (fixtures from
/// `scripts/setup_vaultwarden_fixtures.py`): upload → sync reflects it →
/// download decrypts byte-identically → delete. Skipped automatically when no
/// server is reachable; set VAULTWARDEN_URL to override the default
/// http://localhost:8888.
final class AttachmentEngineLiveTests: XCTestCase {
    private static let masterPassword = "fixture master password 2026!"
    private static let baseURL = URL(
        string: ProcessInfo.processInfo.environment["VAULTWARDEN_URL"] ?? "http://localhost:8888"
    )!

    private let client = WardenClient(environment: .selfHosted(baseURL), session: LiveVaultwarden.session)

    private func requireServer() async throws {
        try await LiveVaultwarden.requireServer()
    }

    func testAttachmentLifecycle() async throws {
        try await requireServer()
        let login = try await client.loginWithMasterPassword(
            email: "pbkdf2-user@iwarden.test",
            masterPassword: Self.masterPassword,
            deviceIdentifier: UUID().uuidString
        )
        let token = login.token.accessToken
        let userKey = login.userKey

        // A scratch cipher to attach to, removed at the end.
        let cipher = try await client.createCipher(
            CipherWriteRequest(
                type: 1,
                name: try userKey.encrypt(Data("attachment-lifecycle".utf8)).serialized,
                login: .init(username: try userKey.encrypt(Data("attach-tester".utf8)).serialized)
            ),
            accessToken: token
        )
        defer {
            let client = self.client
            let cipherId = cipher.id
            Task { try? await client.permanentlyDeleteCipher(id: cipherId, accessToken: token) }
        }

        // Upload: a payload > one AES block, with non-UTF8 bytes.
        var content = Data("iWarden attachment round-trip 📎 ".utf8)
        content.append(Data((0..<4096).map { _ in UInt8.random(in: .min ... .max) }))
        let fileName = "roundtrip-\(UUID().uuidString.prefix(8)).bin"
        let attachmentId = try await AttachmentEngine.upload(
            fileName: fileName,
            data: content,
            cipherId: cipher.id,
            userKey: userKey,
            client: client,
            accessToken: token
        )
        XCTAssertFalse(attachmentId.isEmpty)

        // Sync must now deliver the attachment with our wrapped key.
        let sync = try await client.sync(accessToken: token)
        let synced = try XCTUnwrap(
            sync.ciphers.first { $0.id == cipher.id }?.attachments?.first { $0.id == attachmentId },
            "sync response should carry the uploaded attachment"
        )
        XCTAssertNotNil(synced.key, "v2 upload stores a wrapped per-attachment key")
        XCTAssertEqual(try AttachmentEngine.fileName(of: synced, userKey: userKey), fileName)

        // Download decrypts byte-identically.
        let downloaded = try await AttachmentEngine.download(
            synced, cipherId: cipher.id, userKey: userKey, client: client, accessToken: token
        )
        XCTAssertEqual(downloaded.fileName, fileName)
        XCTAssertEqual(downloaded.data, content)

        // Delete removes it from the next sync.
        try await AttachmentEngine.delete(synced, cipherId: cipher.id, client: client, accessToken: token)
        let after = try await client.sync(accessToken: token)
        let remaining = after.ciphers.first { $0.id == cipher.id }?.attachments ?? []
        XCTAssertFalse(remaining.contains { $0.id == attachmentId })
    }
}
