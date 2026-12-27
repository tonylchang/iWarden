import WardenAPI
import WardenCrypto
import WardenVault
import XCTest
@testable import iWarden

/// Org-item write enablement: who may edit a shared item, and that edits
/// re-encrypt under the organization key rather than the user key.
@MainActor
final class OrgWriteTests: XCTestCase {
    private func orgItem(
        id: String = "c1",
        organizationId: String? = "org1",
        collectionIds: [String]? = ["col1"],
        encryptedTotp: String? = nil,
        customFields: [CustomField]? = nil
    ) -> VaultItem {
        VaultItem(
            id: id, type: .login, name: "Org Item", username: nil, uri: nil, notes: nil,
            encryptedPassword: nil, favorite: false, folderId: nil, revisionDate: nil,
            encryptedTotp: encryptedTotp, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: nil, customFields: customFields, reprompt: nil,
            organizationId: organizationId, card: nil, identity: nil,
            fido2Credentials: nil, attachments: nil, collectionIds: collectionIds, tags: []
        )
    }

    private func session(
        userKey: SymmetricCryptoKey,
        keyring: OrgKeyring,
        collections: [VaultCollection]
    ) -> VaultSession {
        VaultSession(
            client: nil, accessToken: nil, profileId: "p1", userKey: userKey,
            email: "a@b.c", items: [], folders: [], orgKeyring: keyring, collections: collections
        )
    }

    private func writableCollection(readOnly: Bool = false, id: String = "col1") -> VaultCollection {
        VaultCollection(id: id, organizationId: "org1", name: "Team", readOnly: readOnly)
    }

    // MARK: canEdit

    func testPersonalItemIsAlwaysEditable() throws {
        let s = session(userKey: try .generate(), keyring: OrgKeyring(), collections: [])
        XCTAssertTrue(s.canEdit(orgItem(organizationId: nil, collectionIds: nil)))
    }

    func testWritableOrgItemIsEditable() throws {
        let orgKey = try SymmetricCryptoKey.generate()
        let s = session(
            userKey: try .generate(), keyring: OrgKeyring(keys: ["org1": orgKey]),
            collections: [writableCollection()]
        )
        XCTAssertTrue(s.canEdit(orgItem()))
    }

    func testReadOnlyCollectionBlocksEditing() throws {
        let orgKey = try SymmetricCryptoKey.generate()
        let s = session(
            userKey: try .generate(), keyring: OrgKeyring(keys: ["org1": orgKey]),
            collections: [writableCollection(readOnly: true)]
        )
        XCTAssertFalse(s.canEdit(orgItem()))
    }

    func testEditableWhenAnyContainingCollectionIsWritable() throws {
        let orgKey = try SymmetricCryptoKey.generate()
        let s = session(
            userKey: try .generate(), keyring: OrgKeyring(keys: ["org1": orgKey]),
            collections: [
                writableCollection(readOnly: true, id: "col1"),
                writableCollection(readOnly: false, id: "col2"),
            ]
        )
        XCTAssertTrue(s.canEdit(orgItem(collectionIds: ["col1", "col2"])))
    }

    func testOrgItemWithoutHeldKeyIsNotEditable() throws {
        // Keyring lacks org1 — its key never unwrapped this session.
        let s = session(
            userKey: try .generate(), keyring: OrgKeyring(),
            collections: [writableCollection()]
        )
        XCTAssertFalse(s.canEdit(orgItem()))
    }

    func testOrgItemWithNoCollectionsIsNotEditable() throws {
        let orgKey = try SymmetricCryptoKey.generate()
        let s = session(
            userKey: try .generate(), keyring: OrgKeyring(keys: ["org1": orgKey]), collections: []
        )
        XCTAssertFalse(s.canEdit(orgItem(collectionIds: [])))
    }

    // MARK: write re-encrypts under the org key

    func testWriteRequestEncryptsOrgItemUnderOrgKey() throws {
        let userKey = try SymmetricCryptoKey.generate()
        let orgKey = try SymmetricCryptoKey.generate()
        let s = session(
            userKey: userKey, keyring: OrgKeyring(keys: ["org1": orgKey]),
            collections: [writableCollection()]
        )
        let original = orgItem()
        var draft = ItemDraft.from(original, session: s)
        draft.name = "Renamed Org Item"
        draft.totp = "otpauth://totp/x?secret=ABC"

        let request = try VaultService().makeWriteRequest(
            draft: draft, name: "Renamed Org Item", original: original, session: s
        )

        // Name and TOTP must decrypt under the ORG key and NOT the user key.
        let nameEnc = try EncString(parsing: request.name)
        XCTAssertEqual(try orgKey.decryptUTF8(nameEnc), "Renamed Org Item")
        XCTAssertThrowsError(try userKey.decryptUTF8(nameEnc))
        let totpEnc = try EncString(parsing: try XCTUnwrap(request.login?.totp))
        XCTAssertEqual(try orgKey.decryptUTF8(totpEnc), "otpauth://totp/x?secret=ABC")
        XCTAssertEqual(request.organizationId, "org1")
    }

    func testWriteRequestThrowsWhenOrgKeyUnavailable() throws {
        let s = session(userKey: try .generate(), keyring: OrgKeyring(), collections: [])
        let original = orgItem() // belongs to org1, but no key is held
        let draft = ItemDraft.from(original, session: s)
        XCTAssertThrowsError(
            try VaultService().makeWriteRequest(draft: draft, name: "X", original: original, session: s)
        ) { error in
            guard case AppError.organizationKeyUnavailable = error else {
                return XCTFail("expected organizationKeyUnavailable, got \(error)")
            }
        }
    }

    // MARK: draft decrypts org fields under the org key

    func testDraftDecryptsOrgItemFieldsUnderOrgKey() throws {
        let orgKey = try SymmetricCryptoKey.generate()
        let s = session(
            userKey: try .generate(), keyring: OrgKeyring(keys: ["org1": orgKey]),
            collections: [writableCollection()]
        )
        func encOrg(_ v: String) throws -> String { try orgKey.encrypt(Data(v.utf8)).serialized }
        let item = orgItem(
            encryptedTotp: try encOrg("otpauth://totp/x?secret=ABC"),
            customFields: [CustomField(type: 0, name: try encOrg("env"), value: try encOrg("prod"))]
        )

        // Would come back empty if the draft decrypted with the user key.
        let draft = ItemDraft.from(item, session: s)
        XCTAssertEqual(draft.totp, "otpauth://totp/x?secret=ABC")
        XCTAssertEqual(draft.customFields.first?.name, "env")
        XCTAssertEqual(draft.customFields.first?.value, "prod")
    }

    // MARK: cipher-key preservation on write

    /// Wraps a fresh per-cipher key under `userKey`, as a cipher's own `key`
    /// EncString is stored.
    private func wrapKey(_ key: SymmetricCryptoKey, under userKey: SymmetricCryptoKey) throws -> String {
        try key.withKeyMaterial { try userKey.encrypt($0).serialized }
    }

    private func personalItem(encryptedKey: String?) -> VaultItem {
        VaultItem(
            id: "c1", type: .login, name: "Personal Item", username: nil, uri: nil, notes: nil,
            encryptedPassword: nil, favorite: false, folderId: nil, revisionDate: nil,
            encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: nil, customFields: nil, reprompt: nil,
            organizationId: nil, encryptedKey: encryptedKey, card: nil, identity: nil,
            fido2Credentials: nil, attachments: nil, collectionIds: nil, tags: []
        )
    }

    /// An in-place edit of a cipher-key item must keep its per-cipher key: the
    /// wrapped key rides back and edited fields re-encrypt under it, so the
    /// fields this builder echoes verbatim (already under that key) aren't
    /// orphaned.
    func testInPlaceEditPreservesAPersonalItemsCipherKey() throws {
        let userKey = try SymmetricCryptoKey.generate()
        let perCipherKey = try SymmetricCryptoKey.generate()
        let wrapped = try wrapKey(perCipherKey, under: userKey)
        let s = session(userKey: userKey, keyring: OrgKeyring(), collections: [])
        let original = personalItem(encryptedKey: wrapped)
        var draft = ItemDraft.from(original, session: s)
        draft.name = "Renamed"

        let request = try VaultService().makeWriteRequest(
            draft: draft, name: "Renamed", original: original, session: s
        )
        XCTAssertEqual(request.key, wrapped, "the wrapped per-cipher key rides back")
        let nameEnc = try EncString(parsing: request.name)
        XCTAssertEqual(try perCipherKey.decryptUTF8(nameEnc), "Renamed")
        XCTAssertThrowsError(try userKey.decryptUTF8(nameEnc), "name is under the per-cipher key, not the user key")
    }

    /// A directly-encrypted item stays keyless — no `key` is invented.
    func testInPlaceEditOfADirectlyEncryptedItemEmitsNoCipherKey() throws {
        let userKey = try SymmetricCryptoKey.generate()
        let s = session(userKey: userKey, keyring: OrgKeyring(), collections: [])
        let original = personalItem(encryptedKey: nil)
        var draft = ItemDraft.from(original, session: s)
        draft.name = "Renamed"

        let request = try VaultService().makeWriteRequest(
            draft: draft, name: "Renamed", original: original, session: s
        )
        XCTAssertNil(request.key)
        XCTAssertEqual(try userKey.decryptUTF8(EncString(parsing: request.name)), "Renamed")
    }

    /// Moving a cipher-key item into an org re-encrypts under the org key and
    /// drops the per-cipher key (a different owner, a different content key).
    func testMovingACipherKeyItemToAnOrgDropsTheCipherKey() throws {
        let userKey = try SymmetricCryptoKey.generate()
        let orgKey = try SymmetricCryptoKey.generate()
        let perCipherKey = try SymmetricCryptoKey.generate()
        let wrapped = try wrapKey(perCipherKey, under: userKey)
        let s = session(
            userKey: userKey, keyring: OrgKeyring(keys: ["org1": orgKey]),
            collections: [writableCollection()]
        )
        let original = personalItem(encryptedKey: wrapped)
        var draft = ItemDraft.from(original, session: s)
        draft.name = "Moved"

        let request = try VaultService().makeWriteRequest(
            draft: draft, name: "Moved", original: original, session: s, targetOrganizationId: "org1"
        )
        XCTAssertNil(request.key, "the per-cipher key is not carried across an owner change")
        XCTAssertEqual(request.organizationId, "org1")
        XCTAssertEqual(try orgKey.decryptUTF8(EncString(parsing: request.name)), "Moved")
    }

    /// A move must re-wrap the fields it echoes verbatim (a passkey's private
    /// key, password history) into the new org key — echoing them under the old
    /// user key would orphan them in the org.
    func testMovingToAnOrgRewrapsVerbatimEchoedFieldsUnderTheOrgKey() throws {
        let userKey = try SymmetricCryptoKey.generate()
        let orgKey = try SymmetricCryptoKey.generate()
        func encUser(_ v: String) throws -> String { try userKey.encrypt(Data(v.utf8)).serialized }
        let s = session(
            userKey: userKey, keyring: OrgKeyring(keys: ["org1": orgKey]),
            collections: [writableCollection()]
        )
        let original = VaultItem(
            id: "c1", type: .login, name: "Login", username: nil, uri: nil, notes: nil,
            encryptedPassword: nil, favorite: false, folderId: nil, revisionDate: nil,
            encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: [PasswordHistoryEntry(
                lastUsedDate: "2024-01-01T00:00:00.000Z", password: try encUser("oldpass")
            )],
            customFields: nil, reprompt: nil, organizationId: nil, card: nil, identity: nil,
            fido2Credentials: [Fido2Credential(
                credentialId: try encUser("cred-1"), keyValue: try encUser("PRIVKEY"),
                rpId: try encUser("example.com"), creationDate: "2024-01-01T00:00:00Z"
            )],
            attachments: nil, collectionIds: nil, tags: []
        )
        let draft = ItemDraft.from(original, session: s)
        let request = try VaultService().makeWriteRequest(
            draft: draft, name: "Login", original: original, session: s, targetOrganizationId: "org1"
        )

        let keyValue = try XCTUnwrap(request.login?.fido2Credentials?.first?.keyValue)
        XCTAssertEqual(try orgKey.decryptUTF8(EncString(parsing: keyValue)), "PRIVKEY")
        XCTAssertThrowsError(try userKey.decryptUTF8(EncString(parsing: keyValue)), "no longer under the user key")
        let historyPw = try XCTUnwrap(request.passwordHistory?.first?.password)
        XCTAssertEqual(try orgKey.decryptUTF8(EncString(parsing: historyPw)), "oldpass")
        // The passkey's plain (non-encrypted) creationDate passes through as-is.
        XCTAssertEqual(request.login?.fido2Credentials?.first?.creationDate, "2024-01-01T00:00:00Z")
    }

    /// The private key of an SSH-key item — always echoed verbatim by the editor
    /// — must re-wrap under the org key on a move, or the moved key is unusable.
    func testMovingAnSshKeyToAnOrgRewrapsThePrivateKeyUnderTheOrgKey() throws {
        let userKey = try SymmetricCryptoKey.generate()
        let orgKey = try SymmetricCryptoKey.generate()
        func encUser(_ v: String) throws -> String { try userKey.encrypt(Data(v.utf8)).serialized }
        let s = session(
            userKey: userKey, keyring: OrgKeyring(keys: ["org1": orgKey]),
            collections: [writableCollection()]
        )
        let original = VaultItem(
            id: "c1", type: .sshKey, name: "SSH", username: nil, uri: nil, notes: nil,
            encryptedPassword: nil, favorite: false, folderId: nil, revisionDate: nil,
            encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
            card: nil, identity: nil,
            sshKey: Cipher.SshKey(
                privateKey: try encUser("PRIVATE-PEM"), publicKey: try encUser("ssh-ed25519 AAAA c"),
                keyFingerprint: try encUser("SHA256:fp")
            ),
            fido2Credentials: nil, attachments: nil, collectionIds: nil, tags: []
        )
        let draft = ItemDraft.from(original, session: s)
        let request = try VaultService().makeWriteRequest(
            draft: draft, name: "SSH", original: original, session: s, targetOrganizationId: "org1"
        )

        let priv = try XCTUnwrap(request.sshKey?.privateKey)
        XCTAssertEqual(try orgKey.decryptUTF8(EncString(parsing: priv)), "PRIVATE-PEM")
        XCTAssertThrowsError(try userKey.decryptUTF8(EncString(parsing: priv)), "no longer under the user key")
    }
}
