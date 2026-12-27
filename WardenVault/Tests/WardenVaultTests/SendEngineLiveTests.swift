import WardenTestSupport
import Foundation
import WardenAPI
import WardenCrypto
import XCTest
@testable import WardenVault

/// End-to-end Send lifecycle against a local Vaultwarden: create a text or
/// file Send → it lists and its name decrypts via the wrapped key → an
/// anonymous recipient accesses it with only the link secret and decrypts
/// the content → password protection gates access → delete removes it. Skipped
/// automatically when no server is reachable; set VAULTWARDEN_URL to
/// override the default http://localhost:8888.
final class SendEngineLiveTests: XCTestCase {
    private static let masterPassword = "fixture master password 2026!"
    private static let baseURL = URL(
        string: ProcessInfo.processInfo.environment["VAULTWARDEN_URL"] ?? "http://localhost:8888"
    )!

    private let client = WardenClient(environment: .selfHosted(baseURL), session: LiveVaultwarden.session)

    private func requireServer() async throws {
        try await LiveVaultwarden.requireServer()
    }

    private func login() async throws -> (token: String, userKey: SymmetricCryptoKey) {
        let login = try await client.loginWithMasterPassword(
            email: "pbkdf2-user@iwarden.test",
            masterPassword: Self.masterPassword,
            deviceIdentifier: UUID().uuidString
        )
        return (login.token.accessToken, login.userKey)
    }

    func testTextSendLifecycle() async throws {
        try await requireServer()
        let (token, userKey) = try await login()

        let name = "send-lifecycle-\(UUID().uuidString.prefix(8))"
        let secret = "the one-off secret 📨 line two\nline three"
        let created = try await SendEngine.createTextSend(
            name: name,
            text: secret,
            notes: "created by SendEngineLiveTests",
            deletionDate: Date().addingTimeInterval(24 * 3600),
            maxAccessCount: 5,
            userKey: userKey,
            client: client,
            accessToken: token
        )
        XCTAssertNotNil(created.send.accessId)
        XCTAssertNotNil(
            created.shareURL(webVaultBase: Self.baseURL),
            "a share link should be constructible"
        )

        // Owner list: present, and the name decrypts via the wrapped key.
        let listed = try await client.sends(accessToken: token)
        let mine = try XCTUnwrap(listed.first { $0.id == created.send.id })
        XCTAssertEqual(try SendEngine.name(of: mine, userKey: userKey), name)

        // Anonymous recipient: only the link secret, no account, no token.
        let anonymous = WardenClient(environment: .selfHosted(Self.baseURL), session: LiveVaultwarden.session)
        let access = try await anonymous.accessSend(accessId: try XCTUnwrap(created.send.accessId))
        let decrypted = try SendEngine.decryptText(access, urlKey: created.urlKey)
        XCTAssertEqual(decrypted.name, name)
        XCTAssertEqual(decrypted.text, secret)

        // Delete → access now fails.
        try await client.deleteSend(id: created.send.id, accessToken: token)
        do {
            _ = try await anonymous.accessSend(accessId: try XCTUnwrap(created.send.accessId))
            XCTFail("access after delete should fail")
        } catch let WardenAPIError.httpFailure(statusCode, _) {
            XCTAssertEqual(statusCode, 404)
        }
    }

    /// Cross-client interop, browser-free: the fixture Send was created by
    /// the independent Python implementation using the WEB VAULT's key
    /// derivation (HKDF extract+expand, salt "bitwarden-send", info "send").
    /// Decrypting a Send this code did not create proves iWarden's Send
    /// crypto matches the web vault, independently of the native creator path.
    func testDecryptsForeignCreatedSend() async throws {
        try await requireServer()
        let (token, userKey) = try await login()

        let sends = try await client.sends(accessToken: token)
        let fixture = sends.first { (try? SendEngine.name(of: $0, userKey: userKey)) == "iWarden Fixture Send" }
        let send = try XCTUnwrap(
            fixture,
            "fixture Send not found/decryptable — run scripts/setup_vaultwarden_fixtures.py"
        )

        // Owner path: unwrap the material, derive, decrypt the text.
        let contentKey = try SendEngine.contentKey(of: send, userKey: userKey)
        let text = try contentKey.decryptUTF8(EncString(parsing: XCTUnwrap(send.text?.text)))
        XCTAssertEqual(text, "cross-client send interop proof ✉")

        // Recipient path: rebuild the link secret and decrypt anonymously,
        // exactly as a recipient's client would.
        let urlKey = try SendEngine.urlKey(of: send, userKey: userKey)
        let anonymous = WardenClient(environment: .selfHosted(Self.baseURL), session: LiveVaultwarden.session)
        let access = try await anonymous.accessSend(accessId: try XCTUnwrap(send.accessId))
        let decrypted = try SendEngine.decryptText(access, urlKey: urlKey)
        XCTAssertEqual(decrypted.name, "iWarden Fixture Send")
        XCTAssertEqual(decrypted.text, "cross-client send interop proof ✉")
    }

    /// File Send lifecycle: create (v2 create + blob upload) → it lists and
    /// both names decrypt via the wrapped key → an anonymous recipient with
    /// only the link secret accesses it, fetches a tokened download URL, and
    /// decrypts the content byte-identically → delete removes it.
    func testFileSendLifecycle() async throws {
        try await requireServer()
        let (token, userKey) = try await login()

        let name = "send-file-\(UUID().uuidString.prefix(8))"
        let fileName = "attaché 📎.bin"
        // Binary content: every byte value, block-unaligned length, so a
        // byte-identical round trip proves the blob form end to end.
        var content = Data((0...255).map { UInt8($0) })
        content.append(Data((0..<3001).map { UInt8(($0 &* 167 &+ 13) % 251) }))
        let created = try await SendEngine.createFileSend(
            name: name,
            fileName: fileName,
            data: content,
            notes: "created by SendEngineLiveTests",
            deletionDate: Date().addingTimeInterval(24 * 3600),
            maxAccessCount: 5,
            userKey: userKey,
            client: client,
            accessToken: token
        )
        XCTAssertEqual(created.send.type, 1)
        XCTAssertNotNil(created.send.file?.id)
        XCTAssertNotNil(
            created.shareURL(webVaultBase: Self.baseURL),
            "a share link should be constructible"
        )

        // Owner list: present, and name + file name decrypt via the wrapped
        // key; the server reports the *encrypted* size.
        let listed = try await client.sends(accessToken: token)
        let mine = try XCTUnwrap(listed.first { $0.id == created.send.id })
        XCTAssertEqual(try SendEngine.name(of: mine, userKey: userKey), name)
        XCTAssertEqual(try SendEngine.fileName(of: mine, userKey: userKey), fileName)
        XCTAssertGreaterThan(try XCTUnwrap(mine.file?.sizeBytes), Int64(content.count))

        // Anonymous recipient: only the link secret, no account, no token.
        let anonymous = WardenClient(environment: .selfHosted(Self.baseURL), session: LiveVaultwarden.session)
        let access = try await anonymous.accessSend(accessId: try XCTUnwrap(created.send.accessId))
        XCTAssertEqual(access.type, 1)
        let downloaded = try await SendEngine.downloadFile(
            access, urlKey: created.urlKey, client: anonymous
        )
        XCTAssertEqual(downloaded.fileName, fileName)
        XCTAssertEqual(downloaded.data, content, "recipient must recover the bytes exactly")

        // Delete → access now fails.
        try await client.deleteSend(id: created.send.id, accessToken: token)
        do {
            _ = try await anonymous.accessSend(accessId: try XCTUnwrap(created.send.accessId))
            XCTFail("access after delete should fail")
        } catch let WardenAPIError.httpFailure(statusCode, _) {
            XCTAssertEqual(statusCode, 404)
        }
    }

    func testPasswordProtectedSendGatesAccess() async throws {
        try await requireServer()
        let (token, userKey) = try await login()

        let created = try await SendEngine.createTextSend(
            name: "send-password-\(UUID().uuidString.prefix(8))",
            text: "guarded",
            deletionDate: Date().addingTimeInterval(3600),
            password: "open sesame",
            userKey: userKey,
            client: client,
            accessToken: token
        )
        defer {
            let client = self.client
            let id = created.send.id
            Task { try? await client.deleteSend(id: id, accessToken: token) }
        }
        let accessId = try XCTUnwrap(created.send.accessId)
        let anonymous = WardenClient(environment: .selfHosted(Self.baseURL), session: LiveVaultwarden.session)

        // No password → rejected.
        do {
            _ = try await anonymous.accessSend(accessId: accessId)
            XCTFail("password-protected Send must not open without the password")
        } catch let WardenAPIError.httpFailure(statusCode, _) {
            XCTAssertEqual(statusCode, 401)
        }

        // Wrong password → rejected (Vaultwarden replies 400 here, 401 when
        // the password is missing; Bitwarden's server uses 401 for both).
        do {
            _ = try await anonymous.accessSend(
                accessId: accessId,
                passwordHash: try SendEngine.accessPasswordHash("wrong", urlKey: created.urlKey)
            )
            XCTFail("a wrong password must be rejected")
        } catch let WardenAPIError.httpFailure(statusCode, _) {
            XCTAssertTrue([400, 401].contains(statusCode), "unexpected status \(statusCode)")
        }

        // Correct password → the text decrypts.
        let access = try await anonymous.accessSend(
            accessId: accessId,
            passwordHash: try SendEngine.accessPasswordHash("open sesame", urlKey: created.urlKey)
        )
        XCTAssertEqual(try SendEngine.decryptText(access, urlKey: created.urlKey).text, "guarded")
    }
}
