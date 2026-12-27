import WardenAPI
import WardenCrypto
import XCTest
@testable import iWarden

/// The seeded demo vault: it must be self-consistent (every encrypted field
/// round-trips under its own runtime key), cover the full item-type set, and
/// carry none of the identity a real session has (no client, token, or
/// profileId) so the app's write and publish paths treat it as browse-only.
final class DemoVaultTests: XCTestCase {
    func testSessionIsOfflineAndFlaggedDemo() throws {
        let session = try DemoVault.makeSession()
        XCTAssertTrue(session.isDemo)
        XCTAssertFalse(session.canSync)
        XCTAssertNil(session.client)
        XCTAssertNil(session.accessToken)
        XCTAssertNil(session.profileId)
        XCTAssertEqual(session.email, DemoVault.email)
    }

    func testCoversEveryItemType() throws {
        let session = try DemoVault.makeSession()
        let types = Set(session.items.compactMap(\.type))
        for expected in [CipherType.login, .secureNote, .card, .identity, .sshKey] {
            XCTAssertTrue(types.contains(expected), "missing \(expected)")
        }
        XCTAssertTrue(session.items.contains { $0.favorite }, "expected a favorite")
        XCTAssertTrue(session.items.contains { ($0.fido2Credentials?.isEmpty == false) }, "expected a passkey")
        XCTAssertFalse(session.folders.isEmpty, "expected demo folders")
    }

    func testEncryptedFieldsRoundTripUnderTheDemoKey() throws {
        let session = try DemoVault.makeSession()

        // Password reveal.
        let login = try XCTUnwrap(session.items.first { $0.id == "demo-login-fixture" })
        XCTAssertEqual(session.revealPassword(for: login), "s7dR2!wq-Nv48Lm")

        // TOTP seed decrypts and yields a 6-digit code.
        let totpLogin = try XCTUnwrap(session.items.first { $0.encryptedTotp != nil })
        let generator = try XCTUnwrap(session.totpGenerator(for: totpLogin))
        XCTAssertEqual(generator.code(at: Date(timeIntervalSince1970: 0)).count, 6)

        // Card and identity fields decrypt with the user key.
        let card = try XCTUnwrap(session.items.first { $0.type == .card })
        XCTAssertEqual(session.decryptField(card.card?.number), "4242424242424242")
        let identity = try XCTUnwrap(session.items.first { $0.type == .identity })
        XCTAssertEqual(session.decryptField(identity.identity?.firstName), "Demo")
    }

    @MainActor
    func testEnterAndExitDemoOnAppModel() throws {
        let model = AppModel()
        XCTAssertFalse(model.isDemoActive)
        model.enterDemoVault()
        XCTAssertTrue(model.isDemoActive)
        XCTAssertTrue(model.isUnlocked)
        model.exitDemoVault()
        XCTAssertFalse(model.isDemoActive)
        XCTAssertFalse(model.isUnlocked)
    }

    @MainActor
    func testDemoWritesAreRejected() async throws {
        let model = AppModel()
        model.enterDemoVault()
        var draft = ItemDraft()
        draft.name = "Should Not Save"
        let created = await model.createItem(draft)
        XCTAssertFalse(created, "the demo vault must reject writes")
    }
}
