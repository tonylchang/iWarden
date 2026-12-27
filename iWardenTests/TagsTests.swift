import WardenAPI
import WardenCrypto
import WardenVault
import XCTest
@testable import iWarden

final class TagsTests: XCTestCase {
    // MARK: Canonical parse

    func testParseSplitsTrimsDedupesAndSorts() {
        XCTAssertEqual(
            Tags.parse("  work, finance ,work , FINANCE, , shared-with-spouse"),
            ["finance", "shared-with-spouse", "work"]
        )
    }

    func testParseFirstCasingWins() {
        XCTAssertEqual(Tags.parse("Work, WORK, work"), ["Work"])
    }

    func testParseEmptyAndWhitespaceYieldNothing() {
        XCTAssertEqual(Tags.parse(""), [])
        XCTAssertEqual(Tags.parse(" , ,, "), [])
    }

    // MARK: Reserved field

    func testReservedFieldNameIsCaseInsensitiveAndTrimmed() {
        XCTAssertTrue(Tags.isReservedFieldName("tags"))
        XCTAssertTrue(Tags.isReservedFieldName("Tags"))
        XCTAssertTrue(Tags.isReservedFieldName(" TAGS "))
        XCTAssertFalse(Tags.isReservedFieldName("tag"))
        XCTAssertFalse(Tags.isReservedFieldName("my tags"))
        XCTAssertFalse(Tags.isReservedFieldName(nil))
    }

    func testManagedFieldIndexIsTheAdoptedFieldOnly() {
        // UX-17 regression: the detail view hides exactly the managed field
        // (the first case-insensitive *text* match — the one rendered as
        // chips). Hidden fields named tags and later duplicates keep their
        // Custom Fields rows.
        let fields = [
            CustomField(type: 1, name: "enc-tags", value: "enc-hidden"),   // hidden — not managed
            CustomField(type: 0, name: "enc-notes", value: "enc-x"),       // wrong name
            CustomField(type: 0, name: "enc-tags", value: "enc-b,a"),      // managed
            CustomField(type: 0, name: "enc-tags", value: "enc-zzz"),      // later duplicate — stays
        ]
        let decrypted: [String: String] = [
            "enc-tags": "Tags", "enc-notes": "notes",
            "enc-hidden": "secret", "enc-x": "x", "enc-b,a": "b, a", "enc-zzz": "zzz",
        ]
        let decrypt: (String?) -> String? = { $0.flatMap { decrypted[$0] } }
        XCTAssertEqual(Tags.managedFieldIndex(in: fields, decrypt: decrypt), 2)
        // No adopted field means nothing is hidden.
        XCTAssertNil(Tags.managedFieldIndex(in: Array(fields[0...1]), decrypt: decrypt))
        XCTAssertNil(Tags.managedFieldIndex(in: nil, decrypt: decrypt))
    }

    func testExtractionAdoptsFirstTextFieldOnly() {
        // Adoption rule: first case-insensitive *text* match wins; hidden
        // fields named tags and later duplicates stay ordinary fields.
        let fields = [
            CustomField(type: 1, name: "enc-tags", value: "enc-hidden"),   // hidden — skipped
            CustomField(type: 0, name: "enc-notes", value: "enc-x"),       // wrong name
            CustomField(type: 0, name: "enc-tags", value: "enc-b,a"),      // adopted
            CustomField(type: 0, name: "enc-tags", value: "enc-zzz"),      // later duplicate — ignored
        ]
        let decrypted: [String: String] = [
            "enc-tags": "Tags", "enc-notes": "notes",
            "enc-hidden": "secret", "enc-x": "x", "enc-b,a": "b, a", "enc-zzz": "zzz",
        ]
        let tags = Tags.tags(in: fields) { $0.flatMap { decrypted[$0] } }
        XCTAssertEqual(tags, ["a", "b"])
    }

    func testExtractionWithRealEncryption() throws {
        // End-to-end through the real mapping: an encrypted `tags` field on a
        // personal item and on an org item (under the org key).
        let userKey = try SymmetricCryptoKey.generate()
        let orgKey = try SymmetricCryptoKey.generate()
        func enc(_ value: String, _ key: SymmetricCryptoKey) throws -> String {
            try key.encrypt(Data(value.utf8)).serialized
        }
        let json = """
        {"profile":{"id":"p1","email":"a@b.c","name":null,"key":null,"privateKey":null},
         "folders":[],
         "ciphers":[
           {"id":"c1","type":1,"name":"\(try enc("Personal", userKey))",
            "fields":[{"type":0,"name":"\(try enc("tags", userKey))","value":"\(try enc("work, finance", userKey))"}]},
           {"id":"c2","type":1,"name":"\(try enc("Shared", orgKey))","organizationId":"org1",
            "fields":[{"type":0,"name":"\(try enc("TAGS", orgKey))","value":"\(try enc("team", orgKey))"}]}
         ]}
        """
        let sync = try JSONDecoder().decode(SyncResponse.self, from: Data(json.utf8))
        let items = VaultItem.items(
            from: sync, userKey: userKey, keyring: OrgKeyring(keys: ["org1": orgKey])
        )
        let byId = Dictionary(uniqueKeysWithValues: items.map { ($0.id, $0) })
        XCTAssertEqual(byId["c1"]?.tags, ["finance", "work"])
        XCTAssertEqual(byId["c2"]?.tags, ["team"])
    }

    // MARK: Autocomplete (PR3)

    func testSuggestionsMatchCurrentTokenAndExcludeExisting() {
        let all = ["finance", "Home", "Work", "shared-with-spouse"]
        // Mid-token: matches "wo" case-insensitively, excludes nothing yet.
        XCTAssertEqual(Tags.suggestions(forText: "finance, wo", from: all), ["Work"])
        // Completed tags are excluded from suggestions.
        XCTAssertEqual(
            Tags.suggestions(forText: "Work, ", from: all),
            ["finance", "Home", "shared-with-spouse"]
        )
        // Empty field: everything.
        XCTAssertEqual(Tags.suggestions(forText: "", from: all), all)
    }

    func testApplyingSuggestionReplacesTheInProgressToken() {
        XCTAssertEqual(
            Tags.applyingSuggestion("Work", toText: "finance, wo"),
            "finance, Work"
        )
        XCTAssertEqual(Tags.applyingSuggestion("Work", toText: ""), "Work")
        XCTAssertEqual(Tags.applyingSuggestion("Work", toText: "finance, "), "finance, Work")
    }

    // MARK: Write path (PR2)

    @MainActor
    private func makeSession() throws -> VaultSession {
        VaultSession(
            client: nil, accessToken: nil, profileId: "p1",
            userKey: try SymmetricCryptoKey.generate(),
            email: "t@example.com", items: [], folders: []
        )
    }

    @MainActor
    func testDraftExtractsAdoptedTagsAndKeepsDuplicates() throws {
        let session = try makeSession()
        func enc(_ value: String) throws -> String {
            try session.userKey.encrypt(Data(value.utf8)).serialized
        }
        let item = VaultItem(
            id: "i1", type: .login, name: "Item", username: nil, uri: nil, notes: nil,
            encryptedPassword: nil, favorite: false, folderId: nil, revisionDate: nil,
            encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: nil,
            customFields: [
                CustomField(type: 0, name: try enc("Tags"), value: try enc("b, a")),   // adopted
                CustomField(type: 0, name: try enc("tags"), value: try enc("dupe")),   // duplicate stays
                CustomField(type: 0, name: try enc("other"), value: try enc("x")),
            ],
            reprompt: nil, organizationId: nil, card: nil, identity: nil,
            fido2Credentials: nil, attachments: nil, collectionIds: nil, tags: ["a", "b"]
        )
        let draft = ItemDraft.from(item, session: session)
        XCTAssertEqual(draft.tagsText, "a, b")
        // The adopted field is gone from the rows; the duplicate remains,
        // flagged; the unrelated field is untouched.
        XCTAssertEqual(draft.customFields.count, 2)
        XCTAssertEqual(draft.customFields[0].name, "tags")
        XCTAssertTrue(draft.customFields[0].isReservedDuplicate)
        XCTAssertEqual(draft.customFields[1].name, "other")
    }

    @MainActor
    func testWriteInjectsManagedTagsFieldFirst() throws {
        let session = try makeSession()
        var draft = ItemDraft()
        draft.name = "Item"
        draft.tagsText = "work, Finance, work"
        draft.customFields = [.init(kind: .text, name: "other", value: "x")]

        let request = try VaultService().makeWriteRequest(
            draft: draft, name: "Item", original: nil, session: session
        )
        let fields = try XCTUnwrap(request.fields)
        XCTAssertEqual(fields.count, 2)
        // Managed tags field first (deterministic adoption on read), value
        // canonicalized.
        XCTAssertEqual(session.decryptField(fields[0].name), "tags")
        XCTAssertEqual(session.decryptField(fields[0].value), "Finance, work")
        XCTAssertEqual(session.decryptField(fields[1].name), "other")
    }

    @MainActor
    func testEmptyTagsWritesNoTagsField() throws {
        let session = try makeSession()
        var draft = ItemDraft()
        draft.name = "Item"
        draft.tagsText = "  ,  "
        let request = try VaultService().makeWriteRequest(
            draft: draft, name: "Item", original: nil, session: session
        )
        XCTAssertNil(request.fields)
    }

    @MainActor
    func testNewFieldNamedTagsIsRoutedIntoTheTagSet() throws {
        let session = try makeSession()
        var draft = ItemDraft()
        draft.name = "Item"
        draft.tagsText = "existing"
        // A freshly added row named "tags" merges; a flagged duplicate and a
        // hidden field named tags stay ordinary fields.
        draft.customFields = [
            .init(kind: .text, name: "Tags", value: "new-one, existing"),
            {
                var duplicate = ItemDraft.CustomFieldDraft(kind: .text, name: "tags", value: "dupe")
                duplicate.isReservedDuplicate = true
                return duplicate
            }(),
            .init(kind: .hidden, name: "tags", value: "secret"),
        ]
        let request = try VaultService().makeWriteRequest(
            draft: draft, name: "Item", original: nil, session: session
        )
        let fields = try XCTUnwrap(request.fields)
        XCTAssertEqual(fields.count, 3)
        XCTAssertEqual(session.decryptField(fields[0].name), "tags")
        XCTAssertEqual(session.decryptField(fields[0].value), "existing, new-one")
        XCTAssertEqual(session.decryptField(fields[1].value), "dupe")   // duplicate kept
        XCTAssertEqual(fields[2].type, 1)                               // hidden kept
    }

    // MARK: Vault-wide list + membership

    func testAllTagsUnionsCaseInsensitively() throws {
        func item(_ id: String, tags: [String]) -> VaultItem {
            VaultItem(
                id: id, type: .login, name: id, username: nil, uri: nil, notes: nil,
                encryptedPassword: nil, favorite: false, folderId: nil, revisionDate: nil,
                encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
                passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
                card: nil, identity: nil, fido2Credentials: nil, attachments: nil,
                collectionIds: nil, tags: tags
            )
        }
        let all = Tags.allTags(in: [
            item("a", tags: ["Work", "finance"]),
            item("b", tags: ["work", "Home"]),
        ])
        XCTAssertEqual(all, ["finance", "Home", "Work"])

        XCTAssertTrue(item("a", tags: ["Work"]).hasTag("work"))
        XCTAssertFalse(item("a", tags: ["Work"]).hasTag("wor"))
    }
}
