import SwiftUI
import WardenAPI
import WardenVault

#if os(macOS)
/// Layout constants for the Mac's floating window chrome.
enum MacChrome {
    /// Bottom space the detail Form reserves for the floating appearance
    /// control (VaultView, bottom-right of the detail pane), so an entry's
    /// last row never scrolls under it. Kept in sync with the control's
    /// footprint — pill height plus its bottom padding, with a little slack.
    static let appearancePickerClearance: CGFloat = 48
}
#endif

/// The unlocked vault: a three-column layout — collections sidebar, item
/// list, and detail — that reads as a native Mac/iPad app and collapses to a
/// navigation stack on iPhone.
///
/// This view owns the shared state and coordinates the panes; each pane is
/// its own `View` struct (``VaultSidebar``, ``VaultItemListPane``,
/// ``VaultDetailPane``) so a change to one pane's inputs doesn't re-evaluate
/// the others' bodies.
struct VaultView: View {
    @Bindable var model: AppModel
    let session: VaultSession
    @State private var pendingChanges: PendingChangesModel?

    /// A sidebar collection.
    enum Collection: Hashable {
        case all
        case favorites
        case type(CipherType)
        case noFolder
        case folder(String)
        /// An organization collection (shared items).
        case orgCollection(String)
        /// A personal tag (docs/design/TAGS.md).
        case tag(String)
        /// Archived items (hidden from every other view).
        case archived
        /// Trashed items (server-side trash; restorable until purged).
        case trash
    }

    /// One request to scroll the item list to an item. Each is unique, so
    /// opening the same item twice reveals it twice.
    struct ItemReveal: Equatable {
        let itemID: VaultItem.ID
        private let token = UUID()

        init(itemID: VaultItem.ID) { self.itemID = itemID }
    }

    /// Compact-width (iPhone) top-level tabs; regular widths keep the
    /// three-column split view with the sidebar footer.
    enum VaultTab: Hashable {
        case vault, generator, send, settings
    }

    @State private var collection: Collection? = .all
    @State private var selectedItemID: VaultItem.ID?
    /// Asks the item list to scroll to an item opened from outside it.
    @State private var itemReveal: ItemReveal?
    @State private var selectedTab: VaultTab = .vault
    /// Multi-type filter applied within the current collection. Empty means
    /// "all types"; a single-type sidebar collection ignores it (redundant).
    @State private var typeFilter: Set<CipherType> = []
    /// Multi-tag filter: AND semantics (progressive narrowing — items carry
    /// many tags, unlike the mutually-exclusive types). Empty = no filter.
    @State private var tagFilter: Set<String> = []
    @State private var searchText = ""
    /// Whether search is active (the system search UI is presented). Bound
    /// through `.searchable(text:isPresented:)` so the app has a
    /// deterministic way *out* of search — on iOS the system Cancel button
    /// proved unreliable under the iOS 27 beta (UX-13), and without the
    /// binding nothing but that button could leave the search-active state.
    @State private var searchPresented = false
    @State private var showingSettings = false
    @State private var showingNewItem = false
    /// When starting a new item from a template, the draft to seed it with.
    @State private var newItemDraft: ItemDraft?
    @State private var showingGenerator = false
    @State private var showingSends = false
    @State private var showingHealth = false
    @State private var showingCodes = false
    @State private var itemPendingDeletion: VaultItem?
    @State private var offeringQuickUnlock = false
    @FocusState private var searchFocused: Bool
    /// Memoized results of the per-render derived work (the filter/sort
    /// pipeline, tag list, archive/trash presence), so typing in search pays
    /// one pipeline run per keystroke instead of several full-vault scans.
    /// A reference box: mutating its fields during a body evaluation doesn't
    /// count as a state write (see ``DerivedCache``).
    @State private var derivedCache = DerivedCache()
    #if os(macOS)
    @AppStorage(AppAppearance.storageKey) private var appearance: AppAppearance = .system
    #endif
    /// The selected accent. The macOS list and sidebar paint their *own*
    /// selection in it, because the native selection color follows the static
    /// AccentColor asset rather than the runtime `.tint` and so can't track the
    /// picker. Read on iOS too (passed to the no-op sidebar modifier there).
    @AppStorage(AccentChoice.storageKey) private var accent: AccentChoice = .default
    /// Persisted vault list sort order (raw value of ``VaultSort``).
    @AppStorage("vaultSortOrder") private var sortOrderRaw: String = VaultSort.nameAscending.rawValue
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    /// Compact width presents the vault as tabs (iPhone); regular widths and
    /// macOS keep the split view.
    private var isCompact: Bool {
        #if os(iOS)
        horizontalSizeClass == .compact
        #else
        false
        #endif
    }

    private var isPresentingSheet: Bool {
        showingSettings || showingNewItem || showingGenerator || showingSends
            || showingHealth || offeringQuickUnlock
    }

    var body: some View {
        content
            .sheet(item: $pendingChanges) { PendingChangesView(model: $0) }
            .sheet(isPresented: $showingSettings) {
                SettingsView(model: model, session: session).formStyle(.grouped)
            }
            .sheet(isPresented: $showingNewItem) {
                // Seed ownership from the active org collection (UX-06); nil
                // context keeps the personal-vault default.
                ItemEditorView(
                    model: model, session: session, initialDraft: newItemDraft,
                    initialOrganizationId: newItemOrgContext?.organizationId,
                    initialCollectionIds: newItemOrgContext.map { [$0.collectionId] } ?? []
                )
                .formStyle(.grouped)
            }
            .sheet(isPresented: $showingGenerator) {
                GeneratorView().formStyle(.grouped)
            }
            .sheet(isPresented: $showingSends) {
                SendsView(model: model, session: session).formStyle(.grouped)
            }
            .sheet(isPresented: $showingHealth) {
                SecurityReportView(model: model, session: session).formStyle(.grouped)
            }
            .sheet(isPresented: $showingCodes) {
                VerificationCodesView(model: model, session: session).formStyle(.grouped)
            }
            .sheet(isPresented: $offeringQuickUnlock) {
                QuickUnlockSetupSheet(model: model).formStyle(.grouped)
            }
            .confirmationDialog(
                "Delete Item?",
                isPresented: Binding(
                    get: { itemPendingDeletion != nil },
                    set: { if !$0 { itemPendingDeletion = nil } }
                ),
                titleVisibility: .visible,
                presenting: itemPendingDeletion
            ) { item in
                Button("Move to Trash", role: .destructive) {
                    Task { await model.deleteItem(item) }
                }
            } message: { item in
                Text("\"\(item.name)\" will be moved to the trash.")
            }
            .alert(
                "Sync Failed",
                isPresented: Binding(
                    get: { model.syncError != nil },
                    set: { if !$0 { model.syncError = nil } }
                )
            ) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(model.syncError ?? "")
            }
            .task {
                if model.consumeQuickUnlockOffer() {
                    // Show the one-time offer over the still-compact auth window;
                    // the window grows only once it's dismissed (onChange below),
                    // so the sheet isn't stretched by the resize animation.
                    offeringQuickUnlock = true
                } else {
                    #if os(macOS)
                    MacWindowSizing.growToVaultSize()
                    #endif
                }
                // A command stashed while locked (the Search Vault intent) is
                // waiting when this view first appears after unlock; onChange
                // won't fire for it, so consume it here too.
                handlePendingCommand()
            }
            #if os(macOS)
            // Grow to the vault size after the quick-unlock offer sheet closes.
            .onChange(of: offeringQuickUnlock) { _, showing in
                if !showing { MacWindowSizing.growToVaultSize() }
            }
            #endif
            .onChange(of: model.pendingCommand) {
                handlePendingCommand()
            }
            .onChange(of: selectedItem, initial: true) { _, item in
                publishSelectionSummary(item)
            }
            .task {
                #if DEBUG
                if ProcessInfo.processInfo.environment["IWARDEN_DEBUG_SHOW_GENERATOR"] == "1" {
                    showingGenerator = true
                }
                if let name = ProcessInfo.processInfo.environment["IWARDEN_DEBUG_SELECT_ITEM"] {
                    for _ in 0..<20 {
                        if case .unlocked(let current) = model.state,
                           let match = current.items.first(where: { $0.name == name }) {
                            selectedItemID = match.id
                            break
                        }
                        try? await Task.sleep(for: .milliseconds(500))
                    }
                }
                #endif
            }
    }

    @ViewBuilder
    private var content: some View {
        #if os(iOS)
        if isCompact {
            vaultTabs
        } else {
            splitView
        }
        #else
        splitView
        #endif
    }

    #if os(iOS)
    /// Compact width: the four global surfaces as tabs, so Generator, Send,
    /// and Settings are one tap away instead of behind the sidebar's Back
    /// navigation. Security Report and Lock Vault live in the item list's
    /// More menu (``compactActionsMenu``).
    private var vaultTabs: some View {
        TabView(selection: $selectedTab) {
            Tab("Vault", systemImage: "lock.shield", value: VaultTab.vault) {
                splitView
            }
            Tab("Generator", systemImage: "dice", value: VaultTab.generator) {
                GeneratorView(isTabHosted: true)
            }
            Tab("Send", systemImage: "paperplane", value: VaultTab.send) {
                SendsView(model: model, session: session, isTabHosted: true)
            }
            Tab("Settings", systemImage: "gearshape", value: VaultTab.settings) {
                SettingsView(model: model, session: session, isTabHosted: true)
            }
        }
    }
    #endif

    private var splitView: some View {
        NavigationSplitView {
            // Constrained sidebar/list widths keep the detail column from
            // being squeezed to a sliver by macOS's default distribution.
            sidebar
                .navigationSplitViewColumnWidth(min: 180, ideal: 230, max: 320)
        } content: {
            itemList
                .navigationSplitViewColumnWidth(min: 280, ideal: 340, max: 500)
        } detail: {
            detail
                // Wide enough that the toolbar search field above this
                // column never collides with the list's +/sync buttons
                // (search ≈ 305pt + button capsule ≈ 70pt + margins).
                .navigationSplitViewColumnWidth(min: 440, ideal: 500)
                #if os(macOS)
                // The appearance selector floats in the detail pane's
                // bottom-right corner on the Mac; iOS sets appearance in
                // Settings (a floating control over every item detail reads
                // wrong on a phone-sized screen). It's an overlay — chrome on
                // top, with its own opaque background — and the detail Form
                // reserves matching bottom space (see
                // `MacChrome.appearancePickerClearance`) so entry data never
                // sits under it. A plain `safeAreaInset` here doesn't achieve
                // that: a macOS `Form`/`List` ignores an ancestor's bottom
                // safe-area inset and scrolls its last row under the control.
                .overlay(alignment: .bottomTrailing) {
                    appearancePicker
                        .padding(.trailing, 14)
                        .padding(.bottom, 10)
                }
                #endif
        }
        #if os(macOS)
        // One full-width toolbar band, visually sectioned off from the
        // three panes — without it the toolbar items float as separate
        // islands aligned to their columns and read as disjointed when the
        // detail column narrows.
        .toolbarBackground(.visible, for: .windowToolbar)
        #endif
    }

    /// Publishes the non-secret facts of the current selection that the
    /// menu bar's Item commands key their enablement off.
    private func publishSelectionSummary(_ item: VaultItem?) {
        guard let item else {
            model.selectedItemSummary = nil
            return
        }
        model.selectedItemSummary = .init(
            hasUsername: !(item.username ?? "").isEmpty,
            hasPassword: item.encryptedPassword != nil,
            hasTotp: session.totpGenerator(for: item) != nil,
            needsReprompt: item.reprompt == 1
        )
    }

    /// Fulfills a menu-bar copy command against the selected item. The menu
    /// disables these for re-prompt items; the guard here backstops it so a
    /// raced command can never bypass the master-password re-prompt gate.
    private func copySelectedField(_ command: AppModel.VaultCommand) {
        guard let item = selectedItem else { return }
        let field: AppModel.VaultClipboardField
        switch command {
        case .copyUsername: field = .username
        case .copyPassword: field = .password
        case .copyTotp: field = .totp
        default: return
        }
        model.copyVaultField(field, itemId: item.id, authorization: session.authorization)
    }

    private func handlePendingCommand() {
        guard let command = model.consumePendingCommand() else { return }
        // The copy commands present no UI, so they act on the selection even
        // while a sheet is up — the modal guard below is only about sheets.
        switch command {
        case .copyUsername, .copyPassword, .copyTotp:
            copySelectedField(command)
            return
        default:
            break
        }
        // A sheet is window-modal; a command that would stack a second
        // one is dropped rather than queued.
        guard !isPresentingSheet else { return }
        // On compact width the Generator and Settings surfaces are tabs, so
        // their commands switch tabs instead of presenting sheets; the
        // vault-targeted commands first return to the Vault tab.
        switch command {
        case .settings:
            if isCompact { selectedTab = .settings } else { showingSettings = true }
        case .newItem:
            if isCompact { selectedTab = .vault }
            showingNewItem = true
        case .generator:
            if isCompact { selectedTab = .generator } else { showingGenerator = true }
        case .focusSearch:
            if isCompact { selectedTab = .vault }
            searchPresented = true
            searchFocused = true
        case .search(let query):
            if isCompact { selectedTab = .vault }
            collection = .all
            // Presented in a follow-up tick for the same reason as
            // `.openItem` below: when the collection actually changes, the
            // `onChange(of: collection)` search reset would wipe the query
            // planted here.
            Task { @MainActor in
                searchText = query
                searchPresented = true
                searchFocused = true
            }
        case .filterTag(let tag):
            if isCompact { selectedTab = .vault }
            collection = .tag(tag)
        case .openItem(let id):
            // Show the item regardless of the active filter. Setting the
            // selection in a follow-up tick lets it survive the
            // `onChange(of: collection)` reset when the collection actually
            // changes (a no-op change to `.all` doesn't fire that reset).
            if isCompact { selectedTab = .vault }
            collection = .all
            Task { @MainActor in
                clearFiltersHiding(id)
                selectedItemID = id
                itemReveal = ItemReveal(itemID: id)
            }
        case .copyUsername, .copyPassword, .copyTotp:
            break // handled above the sheet guard
        }
    }

    /// Clears the search and filters if they hide an item All Items would
    /// otherwise show. One that already shows the item is left alone.
    private func clearFiltersHiding(_ id: VaultItem.ID) {
        guard let item = session.item(id: id), !item.isArchived, !item.isTrashed,
              !filteredItems.contains(where: { $0.id == id }) else { return }
        searchText = ""
        #if os(iOS)
        // Leave search too, or its empty field keeps covering the title and
        // toolbar. The Mac keeps its search field presented on purpose.
        searchPresented = false
        #endif
        typeFilter = []
        tagFilter = []
    }

    // MARK: Sidebar

    private var sidebar: some View {
        VaultSidebar(
            model: model,
            session: session,
            collection: $collection,
            selectedItemID: $selectedItemID,
            searchText: $searchText,
            searchPresented: $searchPresented,
            allTags: allTags,
            hasArchivedItems: hasArchivedItems,
            hasTrashedItems: hasTrashedItems,
            isCompact: isCompact,
            accent: accent,
            showingGenerator: $showingGenerator,
            showingSends: $showingSends,
            showingCodes: $showingCodes,
            showingHealth: $showingHealth,
            showingSettings: $showingSettings
        )
    }

    #if os(macOS)
    /// Inline system/light/dark selector. A segmented control rather than
    /// loose buttons so the three choices read as one grouped control
    /// instead of blending into the surrounding controls.
    private var appearancePicker: some View {
        Picker("Appearance", selection: $appearance) {
            ForEach(AppAppearance.allCases) { choice in
                Image(systemName: choice.systemImage)
                    .accessibilityLabel(choice.label)
                    .help(choice.label)
                    .tag(choice)
            }
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        .fixedSize()
        .controlSize(.small)
        .imageScale(.medium)
        // Opaque floating-chrome backing: a material pill with a hairline
        // border and soft shadow, so the control reads as window furniture and
        // stays legible over whatever entry content ends near the pane's
        // bottom edge (belt-and-suspenders with the Form's reserved clearance).
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
        .background(.regularMaterial, in: Capsule())
        .overlay(Capsule().strokeBorder(.separator.opacity(0.6), lineWidth: 0.5))
        .shadow(color: .black.opacity(0.15), radius: 4, y: 1)
    }
    #endif

    // MARK: Item list

    private var itemList: some View {
        VaultItemListPane(
            model: model,
            session: session,
            filteredItems: filteredItems,
            collection: collection ?? .all,
            collectionTitle: collectionTitle,
            collectionSymbol: collectionSymbol,
            filterSubtitle: filterSubtitle,
            searchText: $searchText,
            searchPresented: $searchPresented,
            searchFocused: $searchFocused,
            selectedItemID: $selectedItemID,
            itemReveal: itemReveal,
            sortOrderRaw: $sortOrderRaw,
            typeFilter: $typeFilter,
            tagFilter: $tagFilter,
            allTags: allTags,
            isSingleTypeCollection: isSingleTypeCollection,
            isCompact: isCompact,
            accent: accent,
            newItemDraft: $newItemDraft,
            showingNewItem: $showingNewItem,
            showingCodes: $showingCodes,
            showingHealth: $showingHealth,
            itemPendingDeletion: $itemPendingDeletion,
            pendingChanges: $pendingChanges
        )
    }

    /// Handles a drop of item ids onto a folder: reassigns each editable
    /// personal item. Returns whether anything was accepted.
    @discardableResult
    private func dropItems(_ ids: [String], toFolder folderId: String?) -> Bool {
        let items = ids.compactMap { id in session.items.first { $0.id == id } }
            .filter { !$0.isOrgItem && $0.folderId != folderId }
        guard !items.isEmpty else { return false }
        Task {
            for item in items { await model.moveItem(item, toFolder: folderId) }
        }
        return true
    }

    // MARK: Detail

    private var detail: some View {
        VaultDetailPane(model: model, item: selectedItem, makeSession: { session })
    }

    // MARK: Data

    private var selectedItem: VaultItem? {
        // The session's id index covers allItems, so a selection in the
        // Trash collection resolves too.
        session.item(id: selectedItemID)
    }

    /// The account's icon service, available while online.
    private var iconsBaseURL: URL? {
        session.client?.environment.iconsBaseURL
    }

    /// When the active sidebar collection is an org collection the session can
    /// write into, the ownership context a new item should default to (UX-06).
    /// Nil for every other collection — and for a read-only one, where the
    /// personal default stands.
    private var newItemOrgContext: (organizationId: String, collectionId: String)? {
        guard case .orgCollection(let id) = collection ?? .all,
              let active = session.collections.first(where: { $0.id == id }), !active.readOnly,
              session.writableOrganizations.contains(where: { $0.organization.id == active.organizationId })
        else { return nil }
        return (active.organizationId, id)
    }

    // MARK: Memoized derived data

    /// A keyed memo for the values `body` derives from the whole item set on
    /// every evaluation. Each result is recomputed only when its inputs
    /// change: a keystroke invalidates the filtered list, but scrolling,
    /// selecting, or a sidebar tag scan reuses it instead of re-running the
    /// pipeline.
    ///
    /// Keys use ``VaultSession/itemsRevision``, which changes whenever an item
    /// does, so checking the memo doesn't grow with the vault and never serves
    /// stale data when the vault changes underneath.
    ///
    /// A `@MainActor` class, not a struct, so filling it during a body
    /// evaluation mutates reference identity, not `@State` storage (a struct
    /// mutation there would be an "modifying state during view update" bug).
    /// The view body is main-actor-isolated, so every access is single-threaded.
    @MainActor
    private final class DerivedCache {
        var filtered: (key: FilterKey, items: [VaultItem])?
        var tags: (key: UUID, value: [String])?
        var hasArchived: (key: UUID, value: Bool)?
        var hasTrashed: (key: UUID, value: Bool)?
    }

    /// Inputs of ``filteredItems``: everything that can change the result.
    private struct FilterKey: Equatable {
        let itemsRevision: UUID
        let collection: Collection
        let typeFilter: Set<CipherType>
        let tagFilter: Set<String>
        let searchText: String
        let sort: VaultSort
        let lastUsedRevision: Int
    }

    /// The vault-wide tag list, derived from the in-memory items — nothing
    /// persisted, so it can never drift from the source of truth. Memoized:
    /// the sidebar reads it twice per evaluation and it scans every item.
    /// Built from ``VaultSession/items`` exactly as before (trashed items
    /// carry no visible tags, but this keeps the old behavior verbatim).
    private var allTags: [String] {
        let key = session.itemsRevision
        if let cached = derivedCache.tags, cached.key == key { return cached.value }
        let value = Tags.allTags(in: session.items)
        derivedCache.tags = (key, value)
        return value
    }

    private var hasArchivedItems: Bool {
        let key = session.itemsRevision
        if let cached = derivedCache.hasArchived, cached.key == key { return cached.value }
        let value = session.items.contains(where: \.isArchived)
        derivedCache.hasArchived = (key, value)
        return value
    }

    private var hasTrashedItems: Bool {
        let key = session.itemsRevision
        if let cached = derivedCache.hasTrashed, cached.key == key { return cached.value }
        let value = session.allItems.contains(where: \.isTrashed)
        derivedCache.hasTrashed = (key, value)
        return value
    }

    private var filteredItems: [VaultItem] {
        let key = FilterKey(
            itemsRevision: session.itemsRevision,
            collection: collection ?? .all,
            typeFilter: typeFilter,
            tagFilter: tagFilter,
            searchText: searchText,
            sort: sortOrder,
            lastUsedRevision: sortOrder == .lastUsed ? LastUsed.shared.revision : 0
        )
        if let cached = derivedCache.filtered, cached.key == key { return cached.items }
        let items = Self.applyingFilters(
            to: session.allItems,
            collection: collection ?? .all,
            typeFilter: typeFilter,
            tagFilter: tagFilter,
            searchText: searchText,
            sort: sortOrder,
            // Fetched only when the sort needs it, so the list doesn't
            // observe (and re-sort on) every recorded copy under the other
            // orders.
            lastUsed: sortOrder == .lastUsed
                ? LastUsed.shared.dates(profileId: session.profileId)
                : [:]
        )
        derivedCache.filtered = (key, items)
        return items
    }

    /// The persisted list sort order.
    private var sortOrder: VaultSort {
        VaultSort(rawValue: sortOrderRaw) ?? .nameAscending
    }

    /// True when the sidebar already restricts to one type, so the multi-type
    /// filter would be redundant (and is hidden/ignored).
    private var isSingleTypeCollection: Bool {
        if case .type = collection ?? .all { true } else { false }
    }

    /// Pure filtering: collection → multi-type filter → search. Static and
    /// `nonisolated` (it touches no view state) so it is unit-testable from a
    /// synchronous test context without a live session. `lastUsed` is the
    /// local item-id → last-used-date map that the `.lastUsed` sort orders
    /// by (see ``LastUsed``); the other sorts ignore it.
    nonisolated static func applyingFilters(
        to allItems: [VaultItem],
        collection: Collection,
        typeFilter: Set<CipherType>,
        tagFilter: Set<String> = [],
        searchText: String,
        sort: VaultSort = .nameAscending,
        lastUsed: [String: Date] = [:]
    ) -> [VaultItem] {
        // Archived items are hidden from every view except the Archived
        // collection itself, so the vault, folders, tags, favorites, and search
        // all exclude them. Trashed items are visible only in the Trash
        // collection — Archived included (an item can carry both dates; the
        // trash wins until it's restored).
        let active = allItems.filter { !$0.isArchived && !$0.isTrashed }
        var items: [VaultItem]
        switch collection {
        case .all: items = active
        case .favorites: items = active.filter(\.favorite)
        case .type(let type): items = active.filter { $0.type == type }
        case .noFolder: items = active.filter { $0.folderId == nil }
        case .folder(let id): items = active.filter { $0.folderId == id }
        case .orgCollection(let id): items = active.filter { $0.collectionIds?.contains(id) ?? false }
        case .tag(let name): items = active.filter { $0.hasTag(name) }
        case .archived: items = allItems.filter { $0.isArchived && !$0.isTrashed }
        case .trash: items = allItems.filter(\.isTrashed)
        }
        // The multi-type filter applies within All/Favorites/Folder collections;
        // a single-type collection is already a type filter, so skip it there.
        let singleType: Bool = { if case .type = collection { true } else { false } }()
        if !typeFilter.isEmpty, !singleType {
            items = items.filter { $0.type.map(typeFilter.contains) ?? false }
        }
        // AND: every selected tag must be present (progressive narrowing).
        if !tagFilter.isEmpty {
            items = items.filter { item in tagFilter.allSatisfy(item.hasTag) }
        }
        if !searchText.isEmpty {
            let query = SearchQuery(searchText)
            items = items.filter { $0.matchesSearch(query) }
        }
        return items.sorted { sort.areInOrder($0, $1, lastUsed: lastUsed) }
    }

    private var collectionTitle: String {
        switch collection ?? .all {
        case .all: "All Items"
        case .favorites: "Favorites"
        case .type(.login): "Logins"
        case .type(.card): "Cards"
        case .type(.identity): "Identities"
        case .type(.secureNote): "Secure Notes"
        case .type: "Items"
        case .noFolder: "No Folder"
        case .folder(let id): session.folders.first { $0.id == id }?.name ?? "Folder"
        case .orgCollection(let id): session.collections.first { $0.id == id }?.name ?? "Collection"
        case .tag(let name): name
        case .archived: "Archived"
        case .trash: "Trash"
        }
    }

    private var collectionSymbol: String {
        switch collection ?? .all {
        case .favorites: "star"
        case .type(let type): VaultItem.symbol(for: type)
        case .noFolder, .folder: "folder"
        case .orgCollection: "person.2"
        case .tag: "tag"
        case .archived: "archivebox"
        case .trash: "trash"
        default: "tray"
        }
    }

    /// The subtitle naming how many type/tag filter selections are narrowing
    /// the list; nil when nothing is filtered. The type filter doesn't count
    /// in a single-type collection, where it's ignored.
    private var filterSubtitle: String? {
        var count = tagFilter.count
        if !isSingleTypeCollection { count += typeFilter.count }
        guard count > 0 else { return nil }
        return count == 1 ? "Filtered" : "Filtered · \(count)"
    }
}
