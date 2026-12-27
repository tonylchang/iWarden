#if canImport(UIKit)
import SwiftUI
import WardenAPI
import WardenCrypto
import WardenVault
import XCTest
@testable import iWarden

/// Snapshot coverage for the value-driven views where a rendering regression
/// wouldn't show up in logic tests — including the two most conditional
/// screens, the item detail and the editor. References live in
/// `__Snapshots__/`; re-record with the iWarden-RecordSnapshots test plan on
/// the CI-pinned simulator (see docs/XCODE_CLOUD.md).
///
/// Fixtures avoid TOTP seeds (codes rotate with the wall clock) and the
/// generator (output is random), which is what keeps these deterministic.
@MainActor
final class SnapshotTests: XCTestCase {
    // MARK: Fixtures

    /// An offline session (no client/token) around a fresh key, so fixture
    /// ciphertext decrypts and no view attempts a network fetch.
    private func makeSession(key: SymmetricCryptoKey) -> VaultSession {
        VaultSession(
            client: nil,
            accessToken: nil,
            profileId: "p1",
            userKey: key,
            email: "snapshot@example.com",
            items: [],
            folders: [VaultFolder(id: "f1", name: "Work")]
        )
    }

    private func encrypt(_ value: String, key: SymmetricCryptoKey) throws -> String {
        try key.encrypt(Data(value.utf8)).serialized
    }

    private func makeItem(
        type: CipherType,
        name: String,
        username: String? = nil,
        uri: String? = nil,
        notes: String? = nil,
        encryptedPassword: String? = nil,
        favorite: Bool = false,
        folderId: String? = nil,
        customFields: [CustomField]? = nil,
        card: Cipher.Card? = nil,
        identity: Cipher.Identity? = nil,
        fido2Credentials: [Fido2Credential]? = nil,
        attachments: [Attachment]? = nil,
        collectionIds: [String]? = nil,
        tags: [String] = []
    ) -> VaultItem {
        VaultItem(
            id: "item-1",
            type: type,
            name: name,
            username: username,
            uri: uri,
            notes: notes,
            encryptedPassword: encryptedPassword,
            favorite: favorite,
            folderId: folderId,
            revisionDate: nil,
            encryptedTotp: nil,
            firstURIMatch: nil,
            extraEncryptedURIs: [],
            passwordHistory: nil,
            customFields: customFields,
            reprompt: nil,
            organizationId: nil,
            card: card,
            identity: identity,
            fido2Credentials: fido2Credentials,
            attachments: attachments,
            collectionIds: collectionIds,
            tags: tags
        )
    }

    // MARK: Components

    func testMonogramIconGrid() throws {
        // Deterministic by construction: stable hash -> stable color.
        let grid = HStack(spacing: 8) {
            MonogramIcon(name: "Example", size: 40)
            MonogramIcon(name: "Bank of Tests", size: 40)
            MonogramIcon(name: "zebra.dev", size: 40)
            MonogramIcon(name: "", fallbackSystemImage: "creditcard", size: 40)
        }
        .padding(12)
        .background(Color.white)
        try assertSnapshot(of: grid, named: "monogram-grid", size: CGSize(width: 240, height: 64))
    }

    func testVaultItemRow() throws {
        // The password ciphertext is syntactically valid but undecryptable;
        // rows never decrypt, so the render can't depend on it.
        let item = makeItem(
            type: .login,
            name: "Example Login",
            username: "alice@example.com",
            uri: "https://example.com",
            encryptedPassword: "2.a|b|c",
            favorite: true
        )
        let row = VaultItemRow(item: item, hasPendingChange: false, hasCustomIcon: false,
                               loadIconData: { _ in nil }, iconsBaseURL: nil)
            .padding(12)
            .background(Color.white)
        try assertSnapshot(of: row, named: "vault-item-row", size: CGSize(width: 360, height: 68))
    }

    // MARK: Screens

    func testLoginViewInitialState() throws {
        // LoginView renders the same regardless of model state (the state
        // machine only swaps whole screens), so a fresh model is stable.
        let view = LoginView(model: AppModel())
        try assertSnapshot(of: view, named: "login-initial", size: CGSize(width: 393, height: 852))
    }

    func testVaultItemDetailLogin() throws {
        let key = try SymmetricCryptoKey.generate()
        let session = makeSession(key: key)
        let item = makeItem(
            type: .login,
            name: "Example Login",
            username: "alice@example.com",
            uri: "https://example.com",
            notes: "Backup codes are in the safe.",
            encryptedPassword: try encrypt("hunter2", key: key),
            favorite: true,
            folderId: "f1",
            customFields: [
                CustomField(type: 0, name: try encrypt("Plan", key: key), value: try encrypt("Family", key: key)),
                CustomField(type: 1, name: try encrypt("Recovery key", key: key), value: try encrypt("top secret", key: key)),
            ]
        )
        let view = VaultItemDetailView(model: AppModel(), item: item, session: session)
        try assertSnapshot(of: view, named: "detail-login", size: CGSize(width: 393, height: 852))
    }

    func testVaultItemDetailCard() throws {
        let key = try SymmetricCryptoKey.generate()
        let session = makeSession(key: key)
        let card = Cipher.Card(
            cardholderName: try encrypt("Alice Example", key: key),
            brand: try encrypt("Visa", key: key),
            number: try encrypt("4111111111111111", key: key),
            expMonth: try encrypt("04", key: key),
            expYear: try encrypt("2030", key: key),
            code: try encrypt("123", key: key)
        )
        let item = makeItem(type: .card, name: "Personal Card", card: card)
        let view = VaultItemDetailView(model: AppModel(), item: item, session: session)
        try assertSnapshot(of: view, named: "detail-card", size: CGSize(width: 393, height: 852))
    }

    func testVaultItemDetailIdentity() throws {
        let key = try SymmetricCryptoKey.generate()
        let session = makeSession(key: key)
        var identity = Cipher.Identity()
        identity.title = try encrypt("Dr", key: key)
        identity.firstName = try encrypt("Alice", key: key)
        identity.lastName = try encrypt("Example", key: key)
        identity.company = try encrypt("Example Corp", key: key)
        identity.email = try encrypt("alice@example.com", key: key)
        identity.phone = try encrypt("+1 555 0100", key: key)
        identity.address1 = try encrypt("1 Infinite Loop", key: key)
        identity.city = try encrypt("Cupertino", key: key)
        identity.postalCode = try encrypt("95014", key: key)
        identity.country = try encrypt("USA", key: key)
        let item = makeItem(type: .identity, name: "Alice's Identity", identity: identity)
        let view = VaultItemDetailView(model: AppModel(), item: item, session: session)
        try assertSnapshot(of: view, named: "detail-identity", size: CGSize(width: 393, height: 852))
    }

    func testItemEditorNewLogin() throws {
        let key = try SymmetricCryptoKey.generate()
        let session = makeSession(key: key)
        let view = ItemEditorView(model: AppModel(), session: session)
            .formStyle(.grouped)
        try assertSnapshot(of: view, named: "editor-new-login", size: CGSize(width: 393, height: 852))
    }

    /// Covers the editor's growable rows — websites and custom fields with
    /// their per-row remove buttons.
    func testItemEditorEditLogin() throws {
        let key = try SymmetricCryptoKey.generate()
        let session = makeSession(key: key)
        let item = makeItem(
            type: .login,
            name: "Example Login",
            username: "alice@example.com",
            uri: "https://example.com",
            encryptedPassword: try encrypt("hunter2", key: key),
            folderId: "f1",
            customFields: [
                CustomField(type: 0, name: try encrypt("Plan", key: key), value: try encrypt("Family", key: key)),
                CustomField(type: 1, name: try encrypt("Recovery key", key: key), value: try encrypt("top secret", key: key)),
            ]
        )
        let view = ItemEditorView(model: AppModel(), session: session, editingItem: item)
            .formStyle(.grouped)
        try assertSnapshot(of: view, named: "editor-edit-login", size: CGSize(width: 393, height: 852))
    }

    func testItemEditorEditCard() throws {
        let key = try SymmetricCryptoKey.generate()
        let session = makeSession(key: key)
        let card = Cipher.Card(
            cardholderName: try encrypt("Alice Example", key: key),
            brand: try encrypt("Visa", key: key),
            number: try encrypt("4111111111111111", key: key),
            expMonth: try encrypt("04", key: key),
            expYear: try encrypt("2030", key: key),
            code: try encrypt("123", key: key)
        )
        let item = makeItem(type: .card, name: "Personal Card", folderId: "f1", card: card)
        let view = ItemEditorView(model: AppModel(), session: session, editingItem: item)
            .formStyle(.grouped)
        try assertSnapshot(of: view, named: "editor-edit-card", size: CGSize(width: 393, height: 852))
    }
}

#endif
