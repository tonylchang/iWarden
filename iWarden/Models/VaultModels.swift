import Foundation
import WardenAPI
import WardenCrypto
import WardenSecurity
import WardenStore
import WardenVault

/// An unlocked vault: the user key and decrypted item summaries live only
/// here, in memory. Offline sessions (unlocked from cache) have no client
/// or token and therefore cannot sync.
struct VaultSession {
    let authorization: SessionAuthorization
    var client: WardenClient?
    /// Mutable so an expired access token can be refreshed in place (via the
    /// stored refresh token) without forcing a full re-login.
    var accessToken: String?
    let profileId: String?
    let accountContext: VaultAccountContext?
    let userKey: SymmetricCryptoKey
    let email: String
    /// Every decrypted item, **including trashed ones** (`deletedDate` set).
    /// The Trash surface is the only consumer that should read this directly;
    /// everything else goes through ``items``.
    ///
    /// Assigning re-derives the cached views below (non-trashed items,
    /// trashed items, id index), so reads of those stay O(1) instead of
    /// re-filtering the whole array 28+ times per body evaluation.
    var allItems: [VaultItem] {
        didSet {
            if allItems != oldValue { itemsRevision = UUID() }
            rebuildItemViews()
        }
    }
    /// Identifies the current contents of ``allItems``. It changes whenever an
    /// item does and is never shared by two different item sets, so work
    /// derived from the items can be reused by comparing this one value.
    private(set) var itemsRevision = UUID()
    /// The server's revision date when these items were pulled, or nil when
    /// they may differ from the server: not checked yet this session, or
    /// showing local edits. Only a session with a revision may skip a pull.
    var serverRevisionMs: Int64?
    var folders: [VaultFolder] {
        didSet { rebuildOrganizationViews() }
    }
    /// Unwrapped organization keys for this session (empty when the user
    /// belongs to no orgs).
    var orgKeyring: OrgKeyring = OrgKeyring() {
        didSet { rebuildOrganizationViews() }
    }
    /// Organization collections, names decrypted.
    var collections: [VaultCollection] = [] {
        didSet { rebuildOrganizationViews() }
    }
    /// Organizations the user belongs to (id + display name), for the
    /// move-to-org / create-into-org pickers. Populated online only.
    var organizations: [VaultOrganization] = [] {
        didSet { rebuildOrganizationViews() }
    }

    private(set) var items: [VaultItem]
    private(set) var trashedItems: [VaultItem]
    private var itemsById: [String: VaultItem]
    private(set) var writableOrganizations: [(organization: VaultOrganization, collections: [VaultCollection])]
    /// Ids of collections this session may write into. ``canEdit(_:)`` asks
    /// this per item per render, so membership must be a set lookup, not a
    /// scan of every collection.
    private var writableCollectionIds: Set<String> = []

    /// A seeded, in-memory demo vault (see `DemoVault`): no client, token, or
    /// `profileId`, browse-only. Every write path and the AutoFill / widget /
    /// SSH-agent publish paths check this so demo data never persists or leaks
    /// into the real install's surfaces.
    var isDemo: Bool = false

    init(
        client: WardenClient?,
        accessToken: String?,
        profileId: String?,
        userKey: SymmetricCryptoKey,
        email: String,
        items: [VaultItem],
        folders: [VaultFolder],
        orgKeyring: OrgKeyring = OrgKeyring(),
        collections: [VaultCollection] = [],
        organizations: [VaultOrganization] = [],
        isDemo: Bool = false,
        authorization: SessionAuthorization = SessionAuthorization(),
        accountContext: VaultAccountContext? = nil
    ) {
        self.authorization = authorization
        self.client = client
        self.accessToken = accessToken
        self.profileId = profileId
        self.accountContext = accountContext
        self.userKey = userKey
        self.email = email
        self.allItems = items
        self.folders = folders
        self.orgKeyring = orgKeyring
        self.collections = collections
        self.organizations = organizations
        self.isDemo = isDemo
        self.items = []
        self.trashedItems = []
        self.itemsById = [:]
        self.writableOrganizations = []
        rebuildItemViews()
        rebuildOrganizationViews()
    }

    /// Re-derives everything cached from ``allItems``. One pass instead of a
    /// fresh filter per read.
    private mutating func rebuildItemViews() {
        var active: [VaultItem] = []
        var trashed: [VaultItem] = []
        var byId: [String: VaultItem] = [:]
        active.reserveCapacity(allItems.count)
        byId.reserveCapacity(allItems.count)
        for item in allItems {
            byId[item.id] = item
            if item.isTrashed { trashed.append(item) } else { active.append(item) }
        }
        items = active
        trashedItems = trashed
        itemsById = byId
    }

    /// Re-derives everything cached from the organization/collection fields.
    private mutating func rebuildOrganizationViews() {
        writableCollectionIds = Set(collections.filter { !$0.readOnly }.map(\.id))
        writableOrganizations = organizations.compactMap { org in
            guard orgKeyring.contentKey(forOrganization: org.id, userKey: userKey) != nil else { return nil }
            let writable = collections.filter { $0.organizationId == org.id && !$0.readOnly }
            guard !writable.isEmpty else { return nil }
            return (org, writable)
        }
    }

    /// The item with `id`, or nil. O(1): the index is rebuilt whenever the
    /// item set changes.
    func item(id: String?) -> VaultItem? {
        guard let id else { return nil }
        return itemsById[id]
    }

    var canSync: Bool { client != nil && accessToken != nil }

    @MainActor
    func validateBoundAccount(in store: VaultStore) throws {
        try authorization.check()
        guard let accountContext, accountContext.profileId == profileId else {
            throw VaultUnlockError.accountChanged
        }
        if let client, client.environment != accountContext.environment {
            throw VaultUnlockError.accountChanged
        }
        try accountContext.validate(in: store)
    }

    /// The key that decrypts this item's content: the org key for shared
    /// items, the user key for personal ones, nil when the org key is
    /// unavailable.
    func contentKey(for item: VaultItem) -> SymmetricCryptoKey? {
        orgKeyring.contentKey(
            forOrganization: item.organizationId, cipherKey: item.encryptedKey, userKey: userKey
        )
    }

    /// Whether this session may edit `item`. An item whose type this app does
    /// not know is read-only: an update replaces the whole item, and would
    /// discard the parts we never decoded. Other personal items are always
    /// editable; an org-shared item is editable only when its org key is held
    /// *and* at least one collection it belongs to is writable (not
    /// read-only). Conservative — an org item with unknown/empty collection
    /// membership is treated as read-only, so the UI never offers a write the
    /// server would reject with a permission error.
    func canEdit(_ item: VaultItem) -> Bool {
        guard item.type != nil else { return false }
        guard item.isOrgItem else { return true }
        guard contentKey(for: item) != nil else { return false }
        guard let membership = item.collectionIds, !membership.isEmpty else { return false }
        return membership.contains { writableCollectionIds.contains($0) }
    }

    /// Passwords stay ciphertext until the user reveals or copies them.
    func revealPassword(for item: VaultItem) -> String? {
        decryptField(item.encryptedPassword, for: item)
    }

    /// Decrypts with the user key — personal-item contexts (the editor,
    /// import/export). Item-scoped fields should use ``decryptField(_:for:)``.
    func decryptField(_ serialized: String?) -> String? {
        decryptField(serialized, with: userKey)
    }

    /// Decrypts a field belonging to `item` with that item's content key, so
    /// org-shared items decrypt correctly.
    func decryptField(_ serialized: String?, for item: VaultItem) -> String? {
        decryptField(serialized, with: contentKey(for: item))
    }

    private func decryptField(_ serialized: String?, with key: SymmetricCryptoKey?) -> String? {
        guard let key, let serialized,
              let encrypted = try? EncString(parsing: serialized) else { return nil }
        return try? key.decryptUTF8(encrypted)
    }

    /// TOTP generator for the item's seed, when present and parseable.
    func totpGenerator(for item: VaultItem) -> TotpGenerator? {
        guard let seed = decryptField(item.encryptedTotp, for: item) else { return nil }
        return TotpGenerator(bitwardenField: seed)
    }

    func folderName(for id: String?) -> String? {
        guard let id else { return nil }
        return folders.first { $0.id == id }?.name
    }
}

/// An organization the user belongs to, for the move-to-org / create-into-org
/// pickers. Org names are plaintext in the Bitwarden protocol.
struct VaultOrganization: Identifiable, Hashable {
    let id: String
    let name: String

    /// Confirmed organizations from the account's profile, sorted by name. Only
    /// confirmed memberships (`status == 2`) carry a usable org key.
    static func list(from profile: Profile) -> [VaultOrganization] {
        (profile.organizations ?? [])
            .filter { $0.status == 2 && ($0.enabled ?? true) }
            .map { VaultOrganization(id: $0.id, name: $0.name ?? "Organization") }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }
}

/// An organization collection with its name decrypted (under the org key).
struct VaultCollection: Identifiable, Hashable {
    let id: String
    let organizationId: String
    let name: String
    let readOnly: Bool

    static func collections(
        from sync: SyncResponse, keyring: OrgKeyring, userKey: SymmetricCryptoKey
    ) -> [VaultCollection] {
        (sync.collections ?? []).map { collection in
            make(
                id: collection.id, organizationId: collection.organizationId,
                encryptedName: collection.name, readOnly: collection.readOnly ?? false,
                keyring: keyring, userKey: userKey
            )
        }
        .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    static func collections(
        fromStored stored: [StoredCollection], keyring: OrgKeyring, userKey: SymmetricCryptoKey
    ) -> [VaultCollection] {
        stored.map { collection in
            make(
                id: collection.collectionId, organizationId: collection.organizationId,
                encryptedName: collection.name, readOnly: collection.readOnly,
                keyring: keyring, userKey: userKey
            )
        }
        .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    private static func make(
        id: String, organizationId: String, encryptedName: String, readOnly: Bool,
        keyring: OrgKeyring, userKey: SymmetricCryptoKey
    ) -> VaultCollection {
        let key = keyring.contentKey(forOrganization: organizationId, userKey: userKey)
        let name = key.flatMap { orgKey -> String? in
            guard let encrypted = try? EncString(parsing: encryptedName) else { return nil }
            return try? orgKey.decryptUTF8(encrypted)
        }
        return VaultCollection(
            id: id, organizationId: organizationId,
            name: name ?? "(unable to decrypt)", readOnly: readOnly
        )
    }
}

/// A folder with its name decrypted for display.
struct VaultFolder: Identifiable, Hashable {
    let id: String
    let name: String

    static func folders(from sync: SyncResponse, userKey: SymmetricCryptoKey) -> [VaultFolder] {
        sync.folders
            .map { folder in
                VaultFolder(
                    id: folder.id,
                    name: decrypt(folder.name, userKey) ?? "(unable to decrypt)"
                )
            }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    static func folders(fromStored folders: [StoredFolder], userKey: SymmetricCryptoKey) -> [VaultFolder] {
        folders
            .map { folder in
                VaultFolder(
                    id: folder.folderId,
                    name: decrypt(folder.name, userKey) ?? "(unable to decrypt)"
                )
            }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    private static func decrypt(_ field: String, _ userKey: SymmetricCryptoKey) -> String? {
        guard let encrypted = try? EncString(parsing: field) else { return nil }
        return try? userKey.decryptUTF8(encrypted)
    }
}

/// A vault item decrypted for display. Name and username are needed by the
/// list; the password is kept encrypted until explicitly revealed. Trashed
/// items map through with their `deletedDate` so the Trash view can list
/// them; ``VaultSession/items`` filters them out of every other surface.
/// A search-box query prepared once for matching many items.
///
/// The previous per-field `localizedCaseInsensitiveContains` re-derived the
/// locale-aware case folding on every comparison. Folding the query once and
/// comparing against pre-folded fields is the same case-insensitive substring
/// semantics for ordinary text, at a fraction of the cost while typing.
struct SearchQuery {
    let raw: String
    let folded: String

    init(_ raw: String) {
        self.raw = raw
        self.folded = raw.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: .current)
    }

    /// Whether an already-folded candidate contains the folded query. Callers
    /// must have folded the candidate with the same options (see
    /// ``VaultItem/searchHaystack``); a plain `contains` is then correct and
    /// much cheaper than a per-comparison collation.
    func matchesFolded(_ foldedCandidate: String) -> Bool {
        guard !folded.isEmpty else { return true }
        return foldedCandidate.contains(folded)
    }
}

/// Bounded store of per-item folded search fields, keyed by item id and
/// re-derived when the raw fields change (an edited item keeps its id).
final class FoldedFieldCache: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [String: (raw: [String], folded: [String])] = [:]
    private var order: [String] = []
    private static let limit = 8192

    var isEmpty: Bool { lock.withLock { entries.isEmpty } }

    /// Drops the plaintext; call when a session ends.
    func removeAll() {
        lock.withLock { entries.removeAll(); order.removeAll() }
    }

    func folded(for id: String, raw: [String]) -> [String] {
        lock.lock()
        if let entry = entries[id], entry.raw == raw {
            lock.unlock()
            return entry.folded
        }
        lock.unlock()
        let folded = raw.map { $0.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: .current) }
        lock.lock()
        if entries[id]?.raw != raw {
            if entries[id] == nil { order.append(id) }
            entries[id] = (raw, folded)
            if order.count > Self.limit {
                entries.removeValue(forKey: order.removeFirst())
            }
        }
        lock.unlock()
        return folded
    }
}

struct VaultItem: Identifiable, Hashable {
    let id: String
    let type: CipherType?
    let name: String
    let username: String?
    let uri: String?
    let notes: String?
    let encryptedPassword: String?
    let favorite: Bool
    let folderId: String?
    let revisionDate: String?
    /// When the item was created (ISO8601); nil for older cached items. Drives
    /// "recently added" sorting. Declared `var` with a default so it stays
    /// optional in the synthesized memberwise initializer — the two `items(...)`
    /// factories set it; other constructors (tests) may omit it.
    var creationDate: String? = nil
    /// Set when the item is archived — hidden from the main vault, search, and
    /// AutoFill without being trashed. `var` with a default for the same
    /// memberwise-init reason as ``creationDate``.
    var archivedDate: String? = nil
    /// Set when the item is in the server-side trash (raw ISO8601, as the
    /// server sent it). Trashed items appear only in the Trash collection and
    /// are restorable until the server purges them. `var` with a default for
    /// the same memberwise-init reason as ``creationDate``.
    var deletedDate: String? = nil
    // Encrypted payloads this editor doesn't touch, echoed back verbatim on
    // update so no other client's data gets dropped.
    let encryptedTotp: String?
    /// The match type of the first (editable) URI, preserved so re-encrypting
    /// the edited URI doesn't reset it to the account default.
    let firstURIMatch: Int?
    /// URIs beyond the first (encrypted, with their match types), echoed back
    /// verbatim on update.
    let extraEncryptedURIs: [CipherWriteRequest.UriWrite]
    let passwordHistory: [PasswordHistoryEntry]?
    let customFields: [CustomField]?
    /// Master-password re-prompt flag, echoed back so edits don't clear it.
    let reprompt: Int?
    /// Organization owner, echoed back so edits don't detach the item.
    let organizationId: String?
    /// The item's own encryption key (an EncString wrapped under the org/user
    /// key) when the cipher uses "cipher key encryption". When present the
    /// item's fields decrypt under *this* key, not the org/user key directly —
    /// ``VaultSession.contentKey(for:)`` unwraps it. `var` with a default for
    /// the memberwise-init reason above (tests/other constructors may omit it).
    var encryptedKey: String? = nil
    /// Encrypted card/identity payloads; fields decrypt on demand.
    let card: Cipher.Card?
    let identity: Cipher.Identity?
    /// Encrypted SSH-key payload (cipher type 5); public key and fingerprint
    /// decrypt on demand for display, the private key stays encrypted until the
    /// agent signs. `var` with a default for the memberwise-init reason above
    /// (the offline-cache path leaves it nil until the schema-bump stage).
    var sshKey: Cipher.SshKey? = nil
    /// Passkeys (encrypted). Decrypted on demand for display and echoed back
    /// verbatim on edit so a login's passkeys are never dropped.
    let fido2Credentials: [Fido2Credential]?
    /// Attachment metadata (names/keys encrypted; content stays server-side).
    /// Managed through the attachment endpoints, never through item writes.
    let attachments: [Attachment]?
    /// Organization collections this item is shared into (org items only).
    let collectionIds: [String]?
    /// Personal tags from the reserved `tags` custom field
    /// (docs/design/TAGS.md), canonicalized at map time.
    let tags: [String]
    /// Decrypted custom-field text made searchable: field **names** plus
    /// **non-hidden** (text/boolean) **values**, computed at map time. Hidden
    /// field values are secrets and are deliberately excluded — never decrypted
    /// here. `var` with a default so non-factory constructors (tests) can omit
    /// it. See ``matchesSearch(_:)``.
    var searchableFields: [String] = []

    /// Shared from an organization — read-only in this version.
    var isOrgItem: Bool { organizationId != nil }

    /// Archived items are hidden from the main vault, search, and AutoFill.
    var isArchived: Bool { archivedDate != nil }

    /// Trashed items are visible only in the Trash collection.
    var isTrashed: Bool { deletedDate != nil }

    /// Case-insensitive substring match for the search box, across the fields
    /// decrypted in memory: name, username, URI, and **notes** (including
    /// secure-note content). Searching these adds no new exposure — they're
    /// already decrypted while the vault is unlocked — and no index or network.
    /// Custom fields and card/identity values stay encrypted and aren't matched.
    ///
    /// A prepared query (``SearchQuery``) folds the locale the case-insensitive
    /// match would use anyway, so per-item matching is one `contains` per
    /// field instead of re-folding the query on every comparison.
    func matchesSearch(_ query: String) -> Bool {
        matchesSearch(SearchQuery(query))
    }

    func matchesSearch(_ query: SearchQuery) -> Bool {
        guard !query.raw.isEmpty else { return true }
        return searchHaystack.contains(where: query.matchesFolded)
    }

    /// Every searchable field, case/diacritic-folded once per item: name,
    /// username, URI, notes, then the custom-field strings. Derived on first
    /// use and never persisted. The cache is shared by every session, so
    /// `AppModel` empties it whenever a session ends.
    static let foldedCache = FoldedFieldCache()

    private var searchHaystack: [String] {
        let raw = [name, username ?? "", uri ?? "", notes ?? ""] + searchableFields
        return Self.foldedCache.folded(for: id, raw: raw)
    }

    /// Field names + non-hidden values from a cipher's custom fields, for search.
    /// Names of all types are included (a name isn't a secret); values only for
    /// text (0) and boolean (2) — hidden (1) is a secret, linked (3) has none.
    /// The reserved `tags` field is skipped (it has its own sidebar filter).
    static func searchableCustomFieldStrings(
        from fields: [CustomField]?, decrypt: (String?) -> String?
    ) -> [String] {
        guard let fields else { return [] }
        var result: [String] = []
        for field in fields {
            let name = decrypt(field.name)
            if let name, Tags.isReservedFieldName(name) { continue }
            if let name, !name.isEmpty { result.append(name) }
            if field.type == 0 || field.type == 2, let value = decrypt(field.value), !value.isEmpty {
                result.append(value)
            }
        }
        return result
    }

    var iconName: String {
        switch type {
        case .login: "key.fill"
        case .secureNote: "note.text"
        case .card: "creditcard"
        case .identity: "person.text.rectangle"
        case .sshKey: "terminal"
        case nil: "questionmark.circle"
        }
    }

    static func items(
        from sync: SyncResponse, userKey: SymmetricCryptoKey, keyring: OrgKeyring = OrgKeyring()
    ) -> [VaultItem] {
        // The session keeps trashed items (the Trash collection lists them);
        // ``VaultSession/items`` hides them from every other surface.
        items(from: sync.ciphers, userKey: userKey, keyring: keyring, includingTrashed: true)
    }

    /// Decrypts a raw cipher list under `userKey` — used for a cipher set that
    /// doesn't arrive inside a full sync, e.g. an emergency-access grantor's
    /// vault decrypted under the grantor's (unwrapped) user key. Trashed
    /// ciphers are dropped unless `includingTrashed` — a session wants them
    /// (for its Trash view); an emergency-access read does not.
    static func items(
        from ciphers: [Cipher], userKey: SymmetricCryptoKey, keyring: OrgKeyring = OrgKeyring(),
        includingTrashed: Bool = false
    ) -> [VaultItem] {
        ciphers
            .filter { includingTrashed || $0.deletedDate == nil }
            .map { cipher in
                let uris = cipher.login?.uris ?? []
                // Org-owned ciphers decrypt under the org key; a per-cipher
                // key (when present) is unwrapped under it. nil (an unheld org
                // key, or a per-cipher key that won't unwrap) falls through to
                // "(unable to decrypt)" rather than mis-decrypting.
                let key = keyring.contentKey(
                    forOrganization: cipher.organizationId, cipherKey: cipher.key, userKey: userKey
                )
                let tags = Tags.tags(in: cipher.fields) { decrypt($0, key) }
                return VaultItem(
                    id: cipher.id,
                    type: cipher.cipherType,
                    name: decrypt(cipher.name, key) ?? "(unable to decrypt)",
                    username: decrypt(cipher.login?.username, key),
                    uri: decrypt(uris.first?.uri, key),
                    notes: decrypt(cipher.notes, key),
                    encryptedPassword: cipher.login?.password,
                    favorite: cipher.favorite ?? false,
                    folderId: cipher.folderId,
                    revisionDate: cipher.revisionDate,
                    creationDate: cipher.creationDate,
                    archivedDate: cipher.archivedDate,
                    deletedDate: cipher.deletedDate,
                    encryptedTotp: cipher.login?.totp,
                    firstURIMatch: uris.first?.match,
                    extraEncryptedURIs: uris.dropFirst().map { .init(uri: $0.uri, match: $0.match, uriChecksum: $0.uriChecksum) },
                    passwordHistory: cipher.passwordHistory,
                    customFields: cipher.fields,
                    reprompt: cipher.reprompt,
                    organizationId: cipher.organizationId,
                    encryptedKey: cipher.key,
                    card: cipher.card,
                    identity: cipher.identity,
                    sshKey: cipher.sshKey,
                    fido2Credentials: cipher.login?.fido2Credentials,
                    attachments: cipher.attachments,
                    collectionIds: cipher.collectionIds,
                    tags: tags,
                    searchableFields: searchableCustomFieldStrings(from: cipher.fields) { decrypt($0, key) }
                )
            }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    /// The offline-cache counterpart of ``items(from:userKey:keyring:includingTrashed:)``.
    /// Both callers build a session, so trashed ciphers always map through
    /// (with their `deletedDate`) for the Trash view.
    static func items(
        fromStored ciphers: [StoredCipher], userKey: SymmetricCryptoKey, keyring: OrgKeyring = OrgKeyring()
    ) -> [VaultItem] {
        ciphers
            .map { cipher in
                let uris = cipher.uris
                let key = keyring.contentKey(
                    forOrganization: cipher.organizationId, cipherKey: cipher.key, userKey: userKey
                )
                let tags = Tags.tags(in: cipher.fields) { decrypt($0, key) }
                return VaultItem(
                    id: cipher.cipherId,
                    type: CipherType(rawValue: cipher.type),
                    name: decrypt(cipher.name, key) ?? "(unable to decrypt)",
                    username: decrypt(cipher.username, key),
                    uri: decrypt(uris.first?.uri, key),
                    notes: decrypt(cipher.notes, key),
                    encryptedPassword: cipher.password,
                    favorite: cipher.favorite,
                    folderId: cipher.folderId,
                    revisionDate: cipher.revisionDate,
                    creationDate: cipher.creationDate,
                    archivedDate: cipher.archivedDate,
                    deletedDate: cipher.deletedDate,
                    encryptedTotp: cipher.totp,
                    firstURIMatch: uris.first?.match,
                    extraEncryptedURIs: uris.dropFirst().map { .init(uri: $0.uri, match: $0.match, uriChecksum: $0.uriChecksum) },
                    passwordHistory: cipher.passwordHistory,
                    customFields: cipher.fields,
                    reprompt: cipher.reprompt,
                    organizationId: cipher.organizationId,
                    encryptedKey: cipher.key,
                    card: cipher.card,
                    identity: cipher.identity,
                    sshKey: cipher.sshKey,
                    fido2Credentials: cipher.fido2Credentials,
                    attachments: cipher.attachments,
                    collectionIds: cipher.collectionIds,
                    tags: tags,
                    searchableFields: searchableCustomFieldStrings(from: cipher.fields) { decrypt($0, key) }
                )
            }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    private static func decrypt(_ field: String?, _ key: SymmetricCryptoKey?) -> String? {
        guard let key, let field, let encrypted = try? EncString(parsing: field) else { return nil }
        return try? key.decryptUTF8(encrypted)
    }
}

/// How the vault list is ordered. Persisted as a raw string preference.
enum VaultSort: String, CaseIterable, Identifiable {
    case nameAscending
    case nameDescending
    case recentlyUpdated
    case recentlyAdded
    case lastUsed

    var id: String { rawValue }

    var label: String {
        switch self {
        case .nameAscending: "Name (A–Z)"
        case .nameDescending: "Name (Z–A)"
        case .recentlyUpdated: "Recently Updated"
        case .recentlyAdded: "Recently Added"
        case .lastUsed: "Last Used"
        }
    }

    /// Ordering predicate for `sorted(by:)`. Names compare
    /// localized/case-insensitively; dates use the ISO8601 string directly
    /// (lexical order == chronological for a fixed format), newest first, with
    /// missing dates last and ties broken by name for a stable, predictable
    /// list.
    ///
    /// `lastUsed` maps item id → the local last-used timestamp (UX-14;
    /// see ``LastUsed``). Only the `.lastUsed` sort reads it — most recently
    /// used first, with never-used items after every used one, in name order
    /// among themselves. The parameter keeps the predicate pure so
    /// `VaultView.applyingFilters` stays unit-testable.
    func areInOrder(_ a: VaultItem, _ b: VaultItem, lastUsed: [String: Date] = [:]) -> Bool {
        switch self {
        case .nameAscending:
            return a.name.localizedCaseInsensitiveCompare(b.name) == .orderedAscending
        case .nameDescending:
            return a.name.localizedCaseInsensitiveCompare(b.name) == .orderedDescending
        case .recentlyUpdated:
            return Self.newestFirst(a.revisionDate, b.revisionDate, tieA: a.name, tieB: b.name)
        case .recentlyAdded:
            return Self.newestFirst(a.creationDate, b.creationDate, tieA: a.name, tieB: b.name)
        case .lastUsed:
            return Self.newestFirst(lastUsed[a.id], lastUsed[b.id], tieA: a.name, tieB: b.name)
        }
    }

    private static func newestFirst(_ a: String?, _ b: String?, tieA: String, tieB: String) -> Bool {
        switch (a, b) {
        case let (x?, y?) where x != y: return x > y
        case (_?, nil): return true
        case (nil, _?): return false
        default: return tieA.localizedCaseInsensitiveCompare(tieB) == .orderedAscending
        }
    }

    /// Same newest-first semantics for real `Date`s (the last-used map):
    /// a dated item beats an undated one; equal/missing dates fall back to
    /// name order.
    private static func newestFirst(_ a: Date?, _ b: Date?, tieA: String, tieB: String) -> Bool {
        switch (a, b) {
        case let (x?, y?) where x != y: return x > y
        case (_?, nil): return true
        case (nil, _?): return false
        default: return tieA.localizedCaseInsensitiveCompare(tieB) == .orderedAscending
        }
    }
}

/// Editable plaintext of an item, held only while the editor is open.
struct ItemDraft {
    var type: CipherType = .login
    var name = ""
    var username = ""
    var password = ""
    var totp = ""
    var uris: [URIDraft] = []
    var notes = ""
    var favorite = false
    var folderId: String?
    /// The original had a TOTP seed this client couldn't decrypt; preserve
    /// it instead of overwriting with the editor's empty field.
    var totpUnreadable = false
    /// Bitwarden master-password re-prompt on view/fill.
    var reprompt = false
    var card = CardDraft()
    var identity = IdentityDraft()
    var sshKey = SshKeyDraft()
    var customFields: [CustomFieldDraft] = []
    /// Comma-separated tag list (docs/design/TAGS.md); normalized on save
    /// into the reserved `tags` custom field. The adopted field never shows
    /// among the editable custom-field rows.
    var tagsText = ""

    /// A single login URI in the editor: its address plus Bitwarden match
    /// type. A URI that failed to decrypt is carried through `preserved`
    /// verbatim so editing other URIs can't corrupt it.
    struct URIDraft: Identifiable {
        let id = UUID()
        var uri = ""
        var match: URIMatchType?
        var preserved: CipherWriteRequest.UriWrite?

        static func preserved(_ write: CipherWriteRequest.UriWrite) -> URIDraft {
            URIDraft(preserved: write)
        }
    }

    /// Whether the user has entered anything worth preserving as an unsaved
    /// draft. Used to avoid stashing an untouched blank editor.
    var hasContent: Bool {
        !name.isEmpty || !username.isEmpty || !password.isEmpty || !notes.isEmpty || !totp.isEmpty
            || !tagsText.isEmpty
            || !sshKey.privateKey.isEmpty
            || uris.contains { !$0.uri.isEmpty }
            || customFields.contains { !$0.name.isEmpty || !$0.value.isEmpty }
    }

    /// Convenience for the debug hooks and callers that set a single URL.
    var primaryURI: String {
        get { uris.first?.uri ?? "" }
        set {
            if uris.isEmpty {
                uris = [URIDraft(uri: newValue)]
            } else {
                uris[0].uri = newValue
            }
        }
    }

    /// One custom field in the editor. Text and hidden fields decrypt into
    /// editable name/value; boolean, linked, and undecryptable fields are
    /// carried through `preserved` verbatim so the editor can't corrupt them.
    struct CustomFieldDraft: Identifiable {
        enum Kind {
            case text
            case hidden
        }

        let id = UUID()
        var kind: Kind
        var name = ""
        var value = ""
        /// Set for field types the editor doesn't edit; echoed back as-is.
        var preserved: CustomField?
        /// A pre-existing extra text field named `tags` (beyond the adopted
        /// first one). Stays an ordinary custom field per the design's
        /// duplicate rule — exempt from the new-field-named-tags routing.
        var isReservedDuplicate = false

        static func preservedField(_ field: CustomField) -> CustomFieldDraft {
            CustomFieldDraft(kind: .text, preserved: field)
        }
    }

    struct CardDraft {
        var cardholderName = ""
        var brand = ""
        var number = ""
        var expMonth = ""
        var expYear = ""
        var code = ""
    }

    struct IdentityDraft {
        var title = ""
        var firstName = ""
        var middleName = ""
        var lastName = ""
        var address1 = ""
        var address2 = ""
        var address3 = ""
        var city = ""
        var state = ""
        var postalCode = ""
        var country = ""
        var company = ""
        var email = ""
        var phone = ""
        var ssn = ""
        var username = ""
        var passportNumber = ""
        var licenseNumber = ""
    }

    /// SSH-key material for a **new** item (UX-23): generated in-app or pasted.
    /// Editing an existing SSH item never decrypts into the draft — its stored
    /// payload echoes back verbatim on save, so the editor can't corrupt key
    /// material it doesn't manage.
    struct SshKeyDraft {
        /// The OpenSSH private PEM (canonicalized once it parses). A secret —
        /// plaintext only while the editor holds the draft.
        var privateKey = ""
        /// Derived from the private key: the `authorized_keys` line and the
        /// `SHA256:` fingerprint. Never user-edited.
        var publicKey = ""
        var fingerprint = ""

        /// A complete, validated key the encode path can store.
        var hasKey: Bool { !privateKey.isEmpty && !publicKey.isEmpty && !fingerprint.isEmpty }

        /// Interprets `text` as an OpenSSH private key: repairs paste
        /// whitespace mangling, parses (reusing the agent's parser), and fills
        /// the canonical PEM + derived public line + fingerprint. On failure
        /// the derived fields clear and a user-facing error is returned —
        /// the caller blocks Save on it.
        mutating func applyPrivateKey(_ text: String) -> String? {
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else {
                self = SshKeyDraft()
                return nil
            }
            guard let pem = SshKey.normalizedPEM(text) else {
                publicKey = ""
                fingerprint = ""
                return "Not an OpenSSH private key (missing “BEGIN OPENSSH PRIVATE KEY” armor)."
            }
            do {
                let key = try SshKey(openSSHPrivateKey: pem)
                privateKey = pem
                publicKey = key.publicKeyAuthorizedLine
                fingerprint = key.fingerprintSHA256
                return nil
            } catch CryptoError.invalidSshKey(let reason) {
                publicKey = ""
                fingerprint = ""
                return "Invalid SSH key: \(reason)."
            } catch {
                publicKey = ""
                fingerprint = ""
                return "Invalid SSH key."
            }
        }
    }

    /// Combines a duplicate's data into `primary` for a merge: unions URIs (by
    /// address, case-insensitive) and custom fields (by name) and tags, and
    /// fills empty notes/TOTP from `other`. Primary's own name, username, and
    /// password win — the duplicate items are trashed (recoverable), so nothing
    /// is lost even where a field isn't absorbed. Pure, for unit testing.
    static func merged(_ primary: ItemDraft, absorbing other: ItemDraft) -> ItemDraft {
        var result = primary
        var seenURIs = Set(result.uris.map { $0.uri.lowercased() })
        for uri in other.uris where !uri.uri.isEmpty && !seenURIs.contains(uri.uri.lowercased()) {
            result.uris.append(uri)
            seenURIs.insert(uri.uri.lowercased())
        }
        if result.notes.isEmpty { result.notes = other.notes }
        if result.totp.isEmpty, !other.totp.isEmpty {
            result.totp = other.totp
            result.totpUnreadable = false
        }
        var seenFields = Set(result.customFields.map { $0.name.lowercased() })
        for field in other.customFields
        where !field.name.isEmpty && !seenFields.contains(field.name.lowercased()) {
            result.customFields.append(field)
            seenFields.insert(field.name.lowercased())
        }
        let tags = Tags.parse(result.tagsText) + Tags.parse(other.tagsText)
        if !tags.isEmpty { result.tagsText = Tags.parse(tags.joined(separator: ",")).joined(separator: ", ") }
        return result
    }

    static func from(_ item: VaultItem, session: VaultSession) -> ItemDraft {
        // Decrypt every field with the item's own content key (the org key
        // for shared items, the user key for personal ones) so editing an
        // org-shared item round-trips its TOTP/URIs/custom fields/card/
        // identity instead of silently dropping them.
        let totp = session.decryptField(item.encryptedTotp, for: item)
        var draft = ItemDraft(
            type: item.type ?? .login,
            name: item.name,
            username: item.username ?? "",
            password: session.revealPassword(for: item) ?? "",
            totp: totp ?? "",
            notes: item.notes ?? "",
            favorite: item.favorite
        )
        draft.folderId = item.folderId
        draft.totpUnreadable = item.encryptedTotp != nil && totp == nil
        draft.reprompt = item.reprompt == 1

        // The first URI is already decrypted on the item; extras are
        // decrypted here. Any URI that fails to decrypt round-trips verbatim.
        var uris: [URIDraft] = []
        if let first = item.uri {
            uris.append(URIDraft(uri: first, match: item.firstURIMatch.flatMap(URIMatchType.init)))
        }
        for extra in item.extraEncryptedURIs {
            if let plain = session.decryptField(extra.uri, for: item) {
                uris.append(URIDraft(uri: plain, match: extra.match.flatMap(URIMatchType.init)))
            } else {
                uris.append(.preserved(extra))
            }
        }
        draft.uris = uris
        var adoptedTags = false
        draft.customFields = (item.customFields ?? []).compactMap { field in
            // Only text (0) and hidden (1) fields with decryptable content
            // are editable; everything else round-trips untouched.
            let kind: CustomFieldDraft.Kind? = switch field.type {
            case 0: .text
            case 1: .hidden
            default: nil
            }
            guard let kind else { return .preservedField(field) }
            let name = field.name.flatMap { session.decryptField($0, for: item) }
            let value = field.value == nil ? "" : session.decryptField(field.value, for: item)
            guard let name, let value else { return .preservedField(field) }
            // The adopted tags field (first text match) is managed by the
            // tag UI, not the custom-field rows; later duplicates remain
            // ordinary fields per the design's collision rule.
            if kind == .text, Tags.isReservedFieldName(name) {
                if !adoptedTags {
                    adoptedTags = true
                    draft.tagsText = Tags.parse(value).joined(separator: ", ")
                    return nil
                }
                var duplicate = CustomFieldDraft(kind: kind, name: name, value: value)
                duplicate.isReservedDuplicate = true
                return duplicate
            }
            return CustomFieldDraft(kind: kind, name: name, value: value)
        }
        if let card = item.card {
            func value(_ field: String?) -> String { session.decryptField(field, for: item) ?? "" }
            draft.card = CardDraft(
                cardholderName: value(card.cardholderName),
                brand: value(card.brand),
                number: value(card.number),
                expMonth: value(card.expMonth),
                expYear: value(card.expYear),
                code: value(card.code)
            )
        }
        if let identity = item.identity {
            func value(_ field: String?) -> String { session.decryptField(field, for: item) ?? "" }
            draft.identity = IdentityDraft(
                title: value(identity.title),
                firstName: value(identity.firstName),
                middleName: value(identity.middleName),
                lastName: value(identity.lastName),
                address1: value(identity.address1),
                address2: value(identity.address2),
                address3: value(identity.address3),
                city: value(identity.city),
                state: value(identity.state),
                postalCode: value(identity.postalCode),
                country: value(identity.country),
                company: value(identity.company),
                email: value(identity.email),
                phone: value(identity.phone),
                ssn: value(identity.ssn),
                username: value(identity.username),
                passportNumber: value(identity.passportNumber),
                licenseNumber: value(identity.licenseNumber)
            )
        }
        return draft
    }
}
