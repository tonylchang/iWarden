import WardenTestSupport
import Foundation
import WardenAPI
import WardenCrypto
import XCTest

/// Live round-trip for the archive/unarchive endpoints against the rig:
/// create → archive (archivedDate set) → unarchive (cleared) → delete.
final class ArchiveLiveTests: XCTestCase {
    private static let masterPassword = "fixture master password 2026!"
    private static let baseURL = URL(
        string: ProcessInfo.processInfo.environment["VAULTWARDEN_URL"] ?? "http://localhost:8888"
    )!
    private let client = WardenClient(environment: .selfHosted(baseURL), session: LiveVaultwarden.session)

    private func requireServer() async throws {
        try await LiveVaultwarden.requireServer()
    }

    func testArchiveUnarchiveRoundTrip() async throws {
        try await requireServer()
        let login = try await client.loginWithMasterPassword(
            email: "pbkdf2-user@iwarden.test", masterPassword: Self.masterPassword,
            deviceIdentifier: UUID().uuidString
        )
        let token = login.token.accessToken
        func enc(_ s: String) throws -> String { try login.userKey.encrypt(Data(s.utf8)).serialized }

        var request = CipherWriteRequest(type: 1, name: try enc("Archive Live"))
        request.login = .init(username: try enc("u"), password: try enc("p"))
        let created = try await client.createCipher(request, accessToken: token)
        XCTAssertNil(created.archivedDate)

        try await client.archiveCipher(id: created.id, accessToken: token)
        let afterArchive = try await client.sync(accessToken: token).ciphers.first { $0.id == created.id }
        XCTAssertNotNil(try XCTUnwrap(afterArchive).archivedDate, "archive sets archivedDate")

        try await client.unarchiveCipher(id: created.id, accessToken: token)
        let afterUnarchive = try await client.sync(accessToken: token).ciphers.first { $0.id == created.id }
        XCTAssertNil(try XCTUnwrap(afterUnarchive).archivedDate, "unarchive clears archivedDate")

        try await client.permanentlyDeleteCipher(id: created.id, accessToken: token)
    }
}
