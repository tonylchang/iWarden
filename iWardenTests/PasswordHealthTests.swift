import WardenAPI
import WardenCrypto
import XCTest
@testable import iWarden

@MainActor
final class PasswordHealthTests: XCTestCase {
    private func session(_ items: [VaultItem], userKey: SymmetricCryptoKey) -> VaultSession {
        VaultSession(
            client: nil, accessToken: nil, profileId: "p", userKey: userKey,
            email: "a@b.c", items: items, folders: []
        )
    }

    private func login(
        id: String, name: String, password: String?, key: SymmetricCryptoKey,
        uri: String? = "https://example.com", revision: String? = nil,
        username: String? = nil,
        extraURIs: [CipherWriteRequest.UriWrite] = []
    ) throws -> VaultItem {
        VaultItem(
            id: id, type: .login, name: name, username: username, uri: uri, notes: nil,
            encryptedPassword: try password.map { try key.encrypt(Data($0.utf8)).serialized },
            favorite: false, folderId: nil, revisionDate: revision,
            encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: extraURIs,
            passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
            card: nil, identity: nil, fido2Credentials: nil, attachments: nil,
            collectionIds: nil, tags: []
        )
    }

    private let fixedNow = ISO8601DateFormatter().date(from: "2026-07-17T00:00:00Z")!

    func testReuseFlagsEveryLoginSharingAPassword() throws {
        let key = try SymmetricCryptoKey.generate()
        let items = [
            try login(id: "a", name: "Bank", password: "gV7#kQ2!mZ9@pL4$", key: key),
            try login(id: "b", name: "Broker", password: "gV7#kQ2!mZ9@pL4$", key: key),
            try login(id: "c", name: "Unique", password: "xR3&nT1%wZ8@kQ5!", key: key),
        ]
        let report = PasswordHealth.build(session: session(items, userKey: key), now: fixedNow)
        XCTAssertEqual(Set(report.reused.map(\.id)), ["a", "b"])
        XCTAssertTrue(report.weak.isEmpty, "strong shared passwords are reused but not weak")
    }

    func testDuplicateGroupsDetectedByNameAndUsername() throws {
        let key = try SymmetricCryptoKey.generate()
        let items = [
            try login(id: "a", name: "GitHub", password: "gV7#kQ2!mZ9@pL4$", key: key, username: "tony"),
            try login(id: "b", name: "github", password: "xR3&nT1%wZ8@kQ5!", key: key, username: "TONY"),
            try login(id: "c", name: "GitHub", password: "aB3&nT1%wZ8@kQ5!", key: key, username: "someone-else"),
            try login(id: "d", name: "No Username", password: "aB3&nT1%wZ8@kQ5!", key: key),
        ]
        let report = PasswordHealth.build(session: session(items, userKey: key), now: fixedNow)
        // a and b are the same account (case-insensitive); c has a different
        // username; d has no username → no group.
        XCTAssertEqual(report.duplicates.count, 1)
        XCTAssertEqual(report.duplicates.first?.itemIds, ["a", "b"])
    }

    func testArchivedLoginsExcludedFromReport() throws {
        let key = try SymmetricCryptoKey.generate()
        var archived = try login(id: "a", name: "Old", password: "password", key: key)
        archived.archivedDate = "2026-01-01T00:00:00Z"
        let report = PasswordHealth.build(session: session([archived], userKey: key), now: fixedNow)
        XCTAssertEqual(report.totalLogins, 0)
        XCTAssertTrue(report.weak.isEmpty)
    }

    func testMergedDraftUnionsURIsAndFillsEmptyFields() {
        var primary = ItemDraft()
        primary.name = "GitHub"; primary.username = "tony"; primary.password = "primary-pw"
        primary.uris = [.init(uri: "https://github.com")]
        var other = ItemDraft()
        other.name = "GitHub"; other.username = "tony"; other.password = "other-pw"
        other.uris = [.init(uri: "https://GITHUB.com"), .init(uri: "https://gist.github.com")]
        other.notes = "recovery codes"
        other.totp = "otpauth://x"

        let merged = ItemDraft.merged(primary, absorbing: other)
        // Primary's password wins; the case-insensitive dup URI isn't re-added,
        // the new one is; empty notes/TOTP are filled from the other.
        XCTAssertEqual(merged.password, "primary-pw")
        XCTAssertEqual(merged.uris.map(\.uri), ["https://github.com", "https://gist.github.com"])
        XCTAssertEqual(merged.notes, "recovery codes")
        XCTAssertEqual(merged.totp, "otpauth://x")
    }

    func testWeakPasswordFlagged() throws {
        let key = try SymmetricCryptoKey.generate()
        let items = [try login(id: "a", name: "Old Forum", password: "password", key: key)]
        let report = PasswordHealth.build(session: session(items, userKey: key), now: fixedNow)
        XCTAssertEqual(report.weak.map(\.id), ["a"])
    }

    func testUnsecuredHTTPURIFlagged() throws {
        let key = try SymmetricCryptoKey.generate()
        let items = [
            try login(id: "a", name: "Insecure", password: "gV7#kQ2!mZ9@pL4$", key: key,
                      uri: "http://insecure.example"),
            try login(id: "b", name: "Secure", password: "xR3&nT1%wZ8@kQ5!", key: key,
                      uri: "https://secure.example"),
        ]
        let report = PasswordHealth.build(session: session(items, userKey: key), now: fixedNow)
        XCTAssertEqual(report.unsecured.map(\.id), ["a"])
    }

    func testUnsecuredHTTPInExtraURIFlagged() throws {
        let key = try SymmetricCryptoKey.generate()
        let extra = CipherWriteRequest.UriWrite(
            uri: try key.encrypt(Data("http://legacy.example".utf8)).serialized, match: nil
        )
        let items = [
            try login(id: "a", name: "Mixed", password: "gV7#kQ2!mZ9@pL4$", key: key,
                      uri: "https://main.example", extraURIs: [extra]),
        ]
        let report = PasswordHealth.build(session: session(items, userKey: key), now: fixedNow)
        XCTAssertEqual(report.unsecured.map(\.id), ["a"])
    }

    func testStaleByRevisionDate() throws {
        let key = try SymmetricCryptoKey.generate()
        let items = [
            try login(id: "old", name: "Ancient", password: "gV7#kQ2!mZ9@pL4$", key: key,
                      revision: "2023-01-01T00:00:00Z"),
            try login(id: "new", name: "Fresh", password: "xR3&nT1%wZ8@kQ5!", key: key,
                      revision: "2026-07-01T00:00:00Z"),
        ]
        let report = PasswordHealth.build(session: session(items, userKey: key), now: fixedNow)
        XCTAssertEqual(report.stale.map(\.id), ["old"])
    }

    func testAllClearWhenHealthy() throws {
        let key = try SymmetricCryptoKey.generate()
        let items = [
            try login(id: "a", name: "Bank", password: "gV7#kQ2!mZ9@pL4$", key: key,
                      uri: "https://bank.example", revision: "2026-07-01T00:00:00Z"),
        ]
        let report = PasswordHealth.build(session: session(items, userKey: key), now: fixedNow)
        XCTAssertEqual(report.totalLogins, 1)
        XCTAssertEqual(report.issueCount, 0)
        XCTAssertTrue(report.isAllClear)
    }

    func testNonLoginsAndEmptyVaultIgnored() throws {
        let key = try SymmetricCryptoKey.generate()
        let report = PasswordHealth.build(session: session([], userKey: key), now: fixedNow)
        XCTAssertEqual(report.totalLogins, 0)
        XCTAssertFalse(report.isAllClear, "an empty vault is not 'all clear'")
    }
}
