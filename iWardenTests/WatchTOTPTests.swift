import Foundation
import WardenAPI
import WardenCrypto
import XCTest
@testable import iWarden

/// Covers `WatchTOTPResponder` — the phone-side compute for the Watch. The
/// security-relevant properties: only TOTP-bearing, non-archived items are
/// listed; a code is returned for a valid item and nil otherwise; and the
/// response type carries **no seed** (structural — `WatchTOTPCode` has no seed
/// field, so a seed cannot leak). The "only while unlocked" gate lives in the
/// `AppModel` Watch reply.
final class WatchTOTPTests: XCTestCase {
    @MainActor
    private func makeSession(userKey: SymmetricCryptoKey, items: [VaultItem]) -> VaultSession {
        VaultSession(
            client: nil, accessToken: nil, profileId: "p1", userKey: userKey,
            email: "t@example.com", items: items, folders: []
        )
    }

    @MainActor
    private func item(
        id: String, name: String, totpSeed: String?, archived: Bool = false, reprompt: Bool = false, using key: SymmetricCryptoKey
    ) -> VaultItem {
        let encTotp = totpSeed.map { try! key.encrypt(Data($0.utf8)).serialized }
        return VaultItem(
            id: id, type: .login, name: name, username: nil, uri: nil, notes: nil,
            encryptedPassword: nil, favorite: false, folderId: nil, revisionDate: nil,
            creationDate: nil, archivedDate: archived ? "2026-01-01T00:00:00Z" : nil,
            encryptedTotp: encTotp, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: nil, customFields: nil, reprompt: reprompt ? 1 : nil, organizationId: nil,
            card: nil, identity: nil, sshKey: nil, fido2Credentials: nil, attachments: nil,
            collectionIds: nil, tags: []
        )
    }

    @MainActor
    func testListsOnlyTotpBearingNonArchivedItems() throws {
        let key = try SymmetricCryptoKey.generate()
        let session = try VaultSession(
            client: nil, accessToken: nil, profileId: "p1", userKey: key,
            email: "t@example.com",
            items: [
                item(id: "t1", name: "Email", totpSeed: "JBSWY3DPEHPK3PXP", using: key),
                item(id: "n1", name: "No TOTP", totpSeed: nil, using: key),
                item(id: "a1", name: "Archived TOTP", totpSeed: "JBSWY3DPEHPK3PXP", archived: true, using: key),
            ],
            folders: []
        )
        let items = WatchTOTPResponder.items(in: session)
        XCTAssertEqual(items.map(\.id), ["t1"])
        XCTAssertEqual(items.first?.name, "Email")
    }

    @MainActor
    func testCodeIsComputedForAValidItem() throws {
        let key = try SymmetricCryptoKey.generate()
        let session = makeSession(userKey: key, items: [item(id: "t1", name: "Email", totpSeed: "JBSWY3DPEHPK3PXP", using: key)])
        let at = Date(timeIntervalSince1970: 1_700_000_000)

        let response = try XCTUnwrap(WatchTOTPResponder.code(forItemId: "t1", in: session, at: at))
        XCTAssertEqual(response.itemId, "t1")
        XCTAssertEqual(response.name, "Email")
        XCTAssertEqual(response.code.count, 6, "a 6-digit TOTP")
        XCTAssertTrue(response.code.allSatisfy(\.isNumber))
        XCTAssertTrue((1...30).contains(response.secondsRemaining))
        // The response matches the phone's own generator for the same instant.
        let expected = session.totpGenerator(for: session.items[0])!.code(at: at)
        XCTAssertEqual(response.code, expected)
    }

    @MainActor
    func testCodeNilForUnknownOrNonTotpItem() throws {
        let key = try SymmetricCryptoKey.generate()
        let session = makeSession(userKey: key, items: [item(id: "n1", name: "No TOTP", totpSeed: nil, using: key)])
        XCTAssertNil(WatchTOTPResponder.code(forItemId: "n1", in: session), "no TOTP → nil")
        XCTAssertNil(WatchTOTPResponder.code(forItemId: "missing", in: session), "unknown id → nil")
    }

    @MainActor
    func testWatchCannotRequestArchivedOrProtectedCodesByID() throws {
        let key = try SymmetricCryptoKey.generate()
        let session = makeSession(userKey: key, items: [
            item(id: "archived", name: "Archived", totpSeed: "JBSWY3DPEHPK3PXP", archived: true, using: key),
            item(id: "protected", name: "Protected", totpSeed: "JBSWY3DPEHPK3PXP", reprompt: true, using: key),
        ])
        XCTAssertTrue(WatchTOTPResponder.items(in: session).isEmpty)
        XCTAssertNil(WatchTOTPResponder.code(forItemId: "archived", in: session))
        XCTAssertNil(WatchTOTPResponder.code(forItemId: "protected", in: session))
    }

    /// Structural: the Watch response type exposes no seed. This compiles only
    /// while `WatchTOTPCode` has no seed member — a guard against adding one.
    func testResponseCarriesNoSeed() {
        let response = WatchTOTPCode(itemId: "x", name: "n", code: "123456", secondsRemaining: 10, rotatesAt: Date())
        let mirror = Mirror(reflecting: response)
        XCTAssertFalse(
            mirror.children.contains { ($0.label ?? "").lowercased().contains("seed") || ($0.label ?? "").lowercased().contains("key") },
            "WatchTOTPCode must never carry a seed/key"
        )
    }
}
