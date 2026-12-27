import WardenAPI
import WardenCrypto
import XCTest
@testable import iWarden

/// Covers the multi-type vault filter (and how it composes with the sidebar
/// collection and search), via the pure `VaultView.applyingFilters`.
final class VaultFilterTests: XCTestCase {
    private func item(
        _ name: String, _ type: CipherType,
        favorite: Bool = false, folderId: String? = nil, username: String? = nil,
        uri: String? = nil, notes: String? = nil, searchableFields: [String] = []
    ) -> VaultItem {
        VaultItem(
            id: name, type: type, name: name, username: username, uri: uri, notes: notes,
            encryptedPassword: nil, favorite: favorite, folderId: folderId, revisionDate: nil,
            encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
            card: nil, identity: nil, fido2Credentials: nil, attachments: nil, collectionIds: nil,
            tags: [], searchableFields: searchableFields
        )
    }

    private lazy var sample: [VaultItem] = [
        item("A", .login), item("B", .card), item("C", .secureNote), item("D", .identity),
    ]

    func testEmptyTypeFilterShowsEverything() {
        let result = VaultView.applyingFilters(to: sample, collection: .all, typeFilter: [], searchText: "")
        XCTAssertEqual(result.map(\.name), ["A", "B", "C", "D"])
    }

    func testMultiTypeFilterKeepsOnlySelectedTypes() {
        let result = VaultView.applyingFilters(
            to: sample, collection: .all, typeFilter: [.login, .card], searchText: ""
        )
        XCTAssertEqual(result.map(\.name), ["A", "B"])
    }

    func testSingleTypeCollectionIgnoresTypeFilter() {
        // A single-type sidebar collection is already a type filter; a
        // conflicting multi-type selection must not empty it out.
        let result = VaultView.applyingFilters(
            to: sample, collection: .type(.login), typeFilter: [.card], searchText: ""
        )
        XCTAssertEqual(result.map(\.name), ["A"])
    }

    func testTypeFilterComposesWithFavorites() {
        let items = [
            item("fav-login", .login, favorite: true),
            item("fav-card", .card, favorite: true),
            item("plain-login", .login),
        ]
        let result = VaultView.applyingFilters(
            to: items, collection: .favorites, typeFilter: [.login], searchText: ""
        )
        XCTAssertEqual(result.map(\.name), ["fav-login"])
    }

    func testSearchMatchesNotesContent() {
        // The OP's case: an item whose keyword lives only in its (secure) note.
        let items = [
            item("Bank", .secureNote, notes: "recovery phrase: alpha bravo charlie"),
            item("Email", .login, notes: "nothing relevant"),
        ]
        let result = VaultView.applyingFilters(to: items, collection: .all, typeFilter: [], searchText: "bravo")
        XCTAssertEqual(result.map(\.name), ["Bank"], "search reaches note content")
    }

    func testSearchMatchesUri() {
        let items = [
            item("My Login", .login, uri: "https://portal.example.com"),
            item("Other", .login, uri: "https://elsewhere.test"),
        ]
        let result = VaultView.applyingFilters(to: items, collection: .all, typeFilter: [], searchText: "portal.example")
        XCTAssertEqual(result.map(\.name), ["My Login"], "search reaches the URI")
    }

    func testSearchStillMatchesNameAndUsername() {
        let items = [
            item("Alpha", .login, username: "alice@example.com"),
            item("Beta", .login, username: "bob@example.com"),
        ]
        XCTAssertEqual(
            VaultView.applyingFilters(to: items, collection: .all, typeFilter: [], searchText: "alpha").map(\.name),
            ["Alpha"]
        )
        XCTAssertEqual(
            VaultView.applyingFilters(to: items, collection: .all, typeFilter: [], searchText: "bob@").map(\.name),
            ["Beta"]
        )
    }

    func testSearchMatchesCustomFieldNamesAndText() {
        let items = [
            item("Server", .login, searchableFields: ["Account Number", "AC-99127"]),
            item("Other", .login),
        ]
        // Matches a text field's value…
        XCTAssertEqual(
            VaultView.applyingFilters(to: items, collection: .all, typeFilter: [], searchText: "99127").map(\.name),
            ["Server"]
        )
        // …and a field's name.
        XCTAssertEqual(
            VaultView.applyingFilters(to: items, collection: .all, typeFilter: [], searchText: "account number").map(\.name),
            ["Server"]
        )
    }

    /// The security-critical rule: field names + non-hidden values are
    /// searchable; **hidden (secret) values and the reserved tags field are
    /// not** decrypted into the searchable set.
    func testSearchableCustomFieldsExcludeHiddenValuesAndTags() {
        let fields = [
            CustomField(type: 0, name: "Account", value: "12345"),           // text
            CustomField(type: 1, name: "PIN", value: "9999-secret"),         // hidden
            CustomField(type: 2, name: "Enabled", value: "true"),            // boolean
            CustomField(type: 3, name: "Linked", value: nil, linkedId: 100), // linked
            CustomField(type: 0, name: "tags", value: "work, home"),         // reserved
        ]
        let strings = VaultItem.searchableCustomFieldStrings(from: fields) { $0 } // identity decrypt

        XCTAssertTrue(strings.contains("Account"))
        XCTAssertTrue(strings.contains("12345"), "text values are searchable")
        XCTAssertTrue(strings.contains("PIN"), "field names are searchable (not secret)")
        XCTAssertFalse(strings.contains("9999-secret"), "hidden field VALUES must never be searchable")
        XCTAssertTrue(strings.contains("Enabled"))
        XCTAssertTrue(strings.contains("true"), "boolean values are searchable")
        XCTAssertFalse(strings.contains("work, home"), "the reserved tags field is skipped")
        XCTAssertFalse(strings.contains("tags"))
    }

    func testSearchIsCaseInsensitiveAndExcludesNonMatches() {
        let items = [
            item("Router", .secureNote, notes: "admin PANEL at 192.168.1.1"),
            item("Fridge", .secureNote, notes: "warranty until 2030"),
        ]
        let result = VaultView.applyingFilters(to: items, collection: .all, typeFilter: [], searchText: "panel")
        XCTAssertEqual(result.map(\.name), ["Router"])
    }

    func testTypeFilterComposesWithSearch() {
        let items = [item("Alpha", .login), item("Alpha", .card), item("Beta", .login)]
        let result = VaultView.applyingFilters(
            to: items, collection: .all, typeFilter: [.login], searchText: "Alpha"
        )
        XCTAssertEqual(result.count, 1)
        XCTAssertEqual(result.first?.type, .login)
    }

    func testTagCollectionFiltersCaseInsensitively() {
        func tagged(_ name: String, tags: [String]) -> VaultItem {
            VaultItem(
                id: name, type: .login, name: name, username: nil, uri: nil, notes: nil,
                encryptedPassword: nil, favorite: false, folderId: nil, revisionDate: nil,
                encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
                passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
                card: nil, identity: nil, fido2Credentials: nil, attachments: nil,
                collectionIds: nil, tags: tags
            )
        }
        let items = [
            tagged("a", tags: ["Work", "finance"]),
            tagged("b", tags: ["home"]),
        ]
        let result = VaultView.applyingFilters(
            to: items, collection: .tag("work"), typeFilter: [], searchText: ""
        )
        XCTAssertEqual(result.map(\.name), ["a"])
    }

    func testMultiTagFilterIsAND() {
        func tagged(_ name: String, tags: [String]) -> VaultItem {
            VaultItem(
                id: name, type: .login, name: name, username: nil, uri: nil, notes: nil,
                encryptedPassword: nil, favorite: false, folderId: nil, revisionDate: nil,
                encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
                passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
                card: nil, identity: nil, fido2Credentials: nil, attachments: nil,
                collectionIds: nil, tags: tags
            )
        }
        let items = [
            tagged("both", tags: ["work", "finance"]),
            tagged("work-only", tags: ["Work"]),
            tagged("finance-only", tags: ["finance"]),
        ]
        // AND narrows: only the item carrying every selected tag survives.
        let result = VaultView.applyingFilters(
            to: items, collection: .all, typeFilter: [],
            tagFilter: ["work", "finance"], searchText: ""
        )
        XCTAssertEqual(result.map(\.name), ["both"])
        // Single tag matches case-insensitively.
        let single = VaultView.applyingFilters(
            to: items, collection: .all, typeFilter: [],
            tagFilter: ["WORK"], searchText: ""
        )
        XCTAssertEqual(single.map(\.name).sorted(), ["both", "work-only"])
    }

    func testTypeFilterComposesWithFolder() {
        let items = [
            item("in-work", .login, folderId: "work"),
            item("card-work", .card, folderId: "work"),
            item("in-home", .login, folderId: "home"),
        ]
        let result = VaultView.applyingFilters(
            to: items, collection: .folder("work"), typeFilter: [.login], searchText: ""
        )
        XCTAssertEqual(result.map(\.name), ["in-work"])
    }

    // MARK: Sorting

    private func dated(_ name: String, updated: String?, created: String?) -> VaultItem {
        VaultItem(
            id: name, type: .login, name: name, username: nil, uri: nil, notes: nil,
            encryptedPassword: nil, favorite: false, folderId: nil, revisionDate: updated,
            creationDate: created, encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
            card: nil, identity: nil, fido2Credentials: nil, attachments: nil, collectionIds: nil, tags: []
        )
    }

    private func sortedNames(_ items: [VaultItem], by sort: VaultSort) -> [String] {
        VaultView.applyingFilters(
            to: items, collection: .all, typeFilter: [], searchText: "", sort: sort
        ).map(\.name)
    }

    func testSortOrders() {
        let a = dated("Apple", updated: "2026-01-01T00:00:00Z", created: "2026-03-01T00:00:00Z")
        let b = dated("banana", updated: "2026-03-01T00:00:00Z", created: "2026-01-01T00:00:00Z")
        let c = dated("Cherry", updated: "2026-02-01T00:00:00Z", created: "2026-02-01T00:00:00Z")
        let items = [c, a, b]

        // Case-insensitive name order (banana sorts between Apple and Cherry).
        XCTAssertEqual(sortedNames(items, by: .nameAscending), ["Apple", "banana", "Cherry"])
        XCTAssertEqual(sortedNames(items, by: .nameDescending), ["Cherry", "banana", "Apple"])
        // Dates: newest first (ISO8601 lexical == chronological).
        XCTAssertEqual(sortedNames(items, by: .recentlyUpdated), ["banana", "Cherry", "Apple"])
        XCTAssertEqual(sortedNames(items, by: .recentlyAdded), ["Apple", "Cherry", "banana"])
    }

    func testLastUsedSortMixesUsedAndNeverUsed() {
        // Item ids equal names via the `item` helper, so the map keys by name.
        let items = [
            item("Delta", .login), item("alpha", .login),
            item("Charlie", .card), item("bravo", .login),
        ]
        let now = Date(timeIntervalSinceReferenceDate: 800_000_000)
        let lastUsed: [String: Date] = [
            "Charlie": now,
            "bravo": now.addingTimeInterval(-3_600),
        ]
        let ordered = VaultView.applyingFilters(
            to: items, collection: .all, typeFilter: [], searchText: "",
            sort: .lastUsed, lastUsed: lastUsed
        ).map(\.name)
        // Used items lead, most recent first; never-used items fall back
        // after every used one, in case-insensitive name order.
        XCTAssertEqual(ordered, ["Charlie", "bravo", "alpha", "Delta"])
    }

    func testLastUsedSortTiesAndEmptyMapFallBackToNameOrder() {
        let items = [item("beta", .login), item("Alpha", .login)]
        // Nothing recorded at all (the default empty map) → pure name order.
        XCTAssertEqual(
            VaultView.applyingFilters(
                to: items, collection: .all, typeFilter: [], searchText: "", sort: .lastUsed
            ).map(\.name),
            ["Alpha", "beta"]
        )
        // Identical timestamps also tie-break by name.
        let same = Date(timeIntervalSinceReferenceDate: 700_000_000)
        XCTAssertEqual(
            VaultView.applyingFilters(
                to: items, collection: .all, typeFilter: [], searchText: "",
                sort: .lastUsed, lastUsed: ["beta": same, "Alpha": same]
            ).map(\.name),
            ["Alpha", "beta"]
        )
    }

    func testArchivedHiddenEverywhereExceptArchiveView() {
        let active = item("active", .login)
        var archived = item("archived", .login, favorite: true)
        archived.archivedDate = "2026-01-01T00:00:00Z"
        let items = [active, archived]

        func names(_ collection: VaultView.Collection) -> [String] {
            VaultView.applyingFilters(
                to: items, collection: collection, typeFilter: [], searchText: ""
            ).map(\.name)
        }
        XCTAssertEqual(names(.all), ["active"], "archived items are hidden from All")
        XCTAssertEqual(names(.favorites), [], "archived items are hidden from Favorites even when favorited")
        XCTAssertEqual(names(.type(.login)), ["active"], "archived items are hidden from a type view")
        XCTAssertEqual(names(.archived), ["archived"], "the Archived view shows only archived items")
    }

    // MARK: Trash

    /// A trashed item that would otherwise match everything: favorited, in a
    /// folder, tagged, searchable — it must still appear only in Trash.
    private func trashed(_ name: String, favorite: Bool = false, folderId: String? = nil, tags: [String] = []) -> VaultItem {
        var item = VaultItem(
            id: name, type: .login, name: name, username: nil, uri: nil, notes: nil,
            encryptedPassword: nil, favorite: favorite, folderId: folderId, revisionDate: nil,
            encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
            card: nil, identity: nil, fido2Credentials: nil, attachments: nil,
            collectionIds: nil, tags: tags
        )
        item.deletedDate = "2026-07-01T00:00:00Z"
        return item
    }

    func testTrashedHiddenEverywhereExceptTrashView() {
        let active = item("active", .login, favorite: true, folderId: "work")
        let gone = trashed("gone", favorite: true, folderId: "work", tags: ["Work"])
        let items = [active, gone]

        func names(_ collection: VaultView.Collection, search: String = "") -> [String] {
            VaultView.applyingFilters(
                to: items, collection: collection, typeFilter: [], searchText: search
            ).map(\.name)
        }
        XCTAssertEqual(names(.all), ["active"], "trashed items are hidden from All")
        XCTAssertEqual(names(.favorites), ["active"], "trashed items are hidden from Favorites even when favorited")
        XCTAssertEqual(names(.type(.login)), ["active"], "trashed items are hidden from a type view")
        XCTAssertEqual(names(.folder("work")), ["active"], "trashed items are hidden from their folder")
        XCTAssertEqual(names(.tag("work")), [], "trashed items are hidden from their tag")
        XCTAssertEqual(names(.all, search: "gone"), [], "search never reaches trashed items")
        XCTAssertEqual(names(.archived), [], "the Archived view does not show trashed items")
        XCTAssertEqual(names(.trash), ["gone"], "the Trash view shows only trashed items")
    }

    func testTrashWinsOverArchivedUntilRestored() {
        // An item can carry both dates (archived, then trashed): it belongs to
        // the Trash — restoring it (clearing deletedDate) returns it to Archived.
        var both = trashed("both")
        both.archivedDate = "2026-01-01T00:00:00Z"
        var archivedOnly = item("archived-only", .login)
        archivedOnly.archivedDate = "2026-01-01T00:00:00Z"
        let items = [both, archivedOnly]

        func names(_ collection: VaultView.Collection) -> [String] {
            VaultView.applyingFilters(
                to: items, collection: collection, typeFilter: [], searchText: ""
            ).map(\.name)
        }
        XCTAssertEqual(names(.archived), ["archived-only"])
        XCTAssertEqual(names(.trash), ["both"])
    }

    func testSearchAndTypeFilterComposeWithinTrash() {
        var card = item("Old Card", .card)
        card.deletedDate = "2026-07-01T00:00:00Z"
        let items = [trashed("Old Login"), card, item("active", .login)]

        // The multi-type filter and search still narrow inside the trash.
        XCTAssertEqual(
            VaultView.applyingFilters(
                to: items, collection: .trash, typeFilter: [.card], searchText: ""
            ).map(\.name),
            ["Old Card"]
        )
        XCTAssertEqual(
            VaultView.applyingFilters(
                to: items, collection: .trash, typeFilter: [], searchText: "login"
            ).map(\.name),
            ["Old Login"]
        )
    }

    /// The session-level invariant behind the sidebar's conditional Trash row
    /// and every non-vault consumer (AutoFill identities, the watch, the
    /// security report): `items` never contains a trashed item; the trash is
    /// reachable only through `allItems`/`trashedItems`.
    func testSessionItemsExcludeTrashByConstruction() throws {
        let session = VaultSession(
            client: nil,
            accessToken: nil,
            profileId: "p1",
            userKey: try SymmetricCryptoKey.generate(),
            email: "test@example.com",
            items: [item("active", .login), trashed("gone")],
            folders: []
        )
        XCTAssertEqual(session.items.map(\.name), ["active"])
        XCTAssertEqual(session.trashedItems.map(\.name), ["gone"])
        XCTAssertEqual(session.allItems.count, 2)
        XCTAssertFalse(session.trashedItems.isEmpty, "the sidebar's Trash row condition sees the trashed item")
    }

    func testMissingDatesSortLastAndBreakTiesByName() {
        let withDate = dated("Zebra", updated: "2026-05-01T00:00:00Z", created: nil)
        let noneA = dated("alpha", updated: nil, created: nil)
        let noneB = dated("beta", updated: nil, created: nil)
        let ordered = sortedNames([noneB, noneA, withDate], by: .recentlyUpdated)
        // The dated item leads; the two undated ones follow in name order.
        XCTAssertEqual(ordered, ["Zebra", "alpha", "beta"])
    }
}
