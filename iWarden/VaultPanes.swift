import SwiftUI
import WardenAPI
import WardenVault

// The three panes of the unlocked vault, split out of ``VaultView`` so each
// has its own body and change scope: a keystroke in search re-evaluates the
// item list pane without rebuilding the sidebar or detail, and a selection
// change doesn't rebuild the list. `VaultView` owns the shared state and
// passes leaf values plus bindings.

/// Collections sidebar: All/Favorites/Archived/Trash, types, org collections,
/// tags, and folders, with the footer actions on regular widths.
struct VaultSidebar: View {
    let model: AppModel
    let session: VaultSession
    @Binding var collection: VaultView.Collection?
    @Binding var selectedItemID: VaultItem.ID?
    @Binding var searchText: String
    @Binding var searchPresented: Bool
    let allTags: [String]
    let hasArchivedItems: Bool
    let hasTrashedItems: Bool
    let isCompact: Bool
    let accent: AccentChoice
    @Binding var showingGenerator: Bool
    @Binding var showingSends: Bool
    @Binding var showingCodes: Bool
    @Binding var showingHealth: Bool
    @Binding var showingSettings: Bool

    /// Whether `c` is the currently selected sidebar collection. Reads the
    /// selection through `self`, so it's safe to call from a `ForEach` whose
    /// loop variable shadows the name `collection`.
    private func isSel(_ c: VaultView.Collection) -> Bool { collection == c }

    var body: some View {
        List(selection: $collection) {
            Section {
                Label("All Items", systemImage: "tray.full").tag(VaultView.Collection.all)
                    .accentSidebarSelection(isSel(.all), accent.color)
                Label("Favorites", systemImage: "star").tag(VaultView.Collection.favorites)
                    .accentSidebarSelection(isSel(.favorites), accent.color)
                if hasArchivedItems {
                    Label("Archived", systemImage: "archivebox").tag(VaultView.Collection.archived)
                        .accentSidebarSelection(isSel(.archived), accent.color)
                }
                if hasTrashedItems {
                    Label("Trash", systemImage: "trash").tag(VaultView.Collection.trash)
                        .accentSidebarSelection(isSel(.trash), accent.color)
                }
            }
            Section("Types") {
                Label("Logins", systemImage: "key.fill").tag(VaultView.Collection.type(.login))
                    .accentSidebarSelection(isSel(.type(.login)), accent.color)
                Label("Cards", systemImage: "creditcard").tag(VaultView.Collection.type(.card))
                    .accentSidebarSelection(isSel(.type(.card)), accent.color)
                Label("Identities", systemImage: "person.text.rectangle").tag(VaultView.Collection.type(.identity))
                    .accentSidebarSelection(isSel(.type(.identity)), accent.color)
                Label("Secure Notes", systemImage: "note.text").tag(VaultView.Collection.type(.secureNote))
                    .accentSidebarSelection(isSel(.type(.secureNote)), accent.color)
            }
            if !session.collections.isEmpty {
                Section("Collections") {
                    ForEach(session.collections) { collection in
                        Label(collection.name, systemImage: "person.2")
                            .tag(VaultView.Collection.orgCollection(collection.id))
                            .accentSidebarSelection(isSel(.orgCollection(collection.id)), accent.color)
                    }
                }
            }
            if !allTags.isEmpty {
                Section("Tags") {
                    ForEach(allTags, id: \.self) { tag in
                        Label(tag, systemImage: "tag")
                            .tag(VaultView.Collection.tag(tag))
                            .accentSidebarSelection(isSel(.tag(tag)), accent.color)
                    }
                }
            }
            if !session.folders.isEmpty {
                Section("Folders") {
                    Label("No Folder", systemImage: "folder").tag(VaultView.Collection.noFolder)
                        .dropDestination(for: String.self) { ids, _ in dropItems(ids, toFolder: nil) }
                        .accentSidebarSelection(isSel(.noFolder), accent.color)
                    ForEach(session.folders) { folder in
                        Label(folder.name, systemImage: "folder").tag(VaultView.Collection.folder(folder.id))
                            .dropDestination(for: String.self) { ids, _ in dropItems(ids, toFolder: folder.id) }
                            .accentSidebarSelection(isSel(.folder(folder.id)), accent.color)
                    }
                }
            }
        }
        .navigationTitle("iWarden")
        .onChange(of: collection) {
            selectedItemID = nil
            // The deterministic exit from search (UX-13): picking a
            // collection is a statement of intent to browse it, so the
            // query clears and search dismisses — mirroring the selection
            // reset above. Without this, iOS could strand the list in the
            // search-active state (nav title and toolbar hidden) when the
            // system Cancel button misbehaves.
            searchText = ""
            searchPresented = false
        }
        .safeAreaInset(edge: .bottom) {
            // Compact width replaces the footer's actions with the tab bar
            // (and the item list's More menu for Report/Lock).
            if !isCompact { footer }
        }
    }

    /// Handles a drop of item ids onto a folder: reassigns each editable
    /// personal item. Returns whether anything was accepted.
    @discardableResult
    func dropItems(_ ids: [String], toFolder folderId: String?) -> Bool {
        let items = ids.compactMap { id in session.items.first { $0.id == id } }
            .filter { !$0.isOrgItem && $0.folderId != folderId }
        guard !items.isEmpty else { return false }
        Task {
            for item in items { await model.moveItem(item, toFolder: folderId) }
        }
        return true
    }

    private var footer: some View {
        VStack(spacing: 0) {
            Divider()
            HStack(spacing: 4) {
                Button("Lock Vault", systemImage: "lock.fill") { model.lock() }
                    .accessibilityHint("Locks the vault and returns to sign-in.")
                    .help("Lock the vault")
                Button("Password Generator", systemImage: "dice") { showingGenerator = true }
                    .help("Generate a password")
                Button("Send", systemImage: "paperplane") { showingSends = true }
                    .accessibilityHint("Share text securely with an expiring link.")
                    .help("Create a Send")
                Button("Verification Codes", systemImage: "clock") { showingCodes = true }
                    .accessibilityHint("Show live one-time codes for logins that have them.")
                    .help("Verification Codes")
                Button("Security Report", systemImage: "checkmark.shield") { showingHealth = true }
                    .accessibilityHint("Check for weak, reused, unsecured, or outdated logins.")
                    .help("Open the Security Report")
                Spacer()
                Button("Settings", systemImage: "gearshape") { showingSettings = true }
                    .help("Open Settings")
            }
            .labelStyle(.iconOnly)
            .buttonStyle(.borderless)
            .imageScale(.large)
            .padding(.horizontal, 14)
            .padding(.vertical, 9)
        }
        // Without a material the sidebar's list rows scroll straight
        // through the icon row.
        .background(.bar)
    }
}

/// The item list column: the filtered/sorted list (or its empty state) with
/// search, sort/filter menus, and the add/sync actions.
struct VaultItemListPane: View {
    let model: AppModel
    let session: VaultSession
    let filteredItems: [VaultItem]
    let collection: VaultView.Collection
    let collectionTitle: String
    let collectionSymbol: String
    let filterSubtitle: String?
    @Binding var searchText: String
    @Binding var searchPresented: Bool
    var searchFocused: FocusState<Bool>.Binding
    @Binding var selectedItemID: VaultItem.ID?
    let itemReveal: VaultView.ItemReveal?
    @Binding var sortOrderRaw: String
    @Binding var typeFilter: Set<CipherType>
    @Binding var tagFilter: Set<String>
    let allTags: [String]
    let isSingleTypeCollection: Bool
    let isCompact: Bool
    let accent: AccentChoice
    @Binding var newItemDraft: ItemDraft?
    @Binding var showingNewItem: Bool
    @Binding var showingCodes: Bool
    @Binding var showingHealth: Bool
    @Binding var itemPendingDeletion: VaultItem?
    @Binding var pendingChanges: PendingChangesModel?

    private var iconsBaseURL: URL? {
        session.client?.environment.iconsBaseURL
    }

    var body: some View {
        ScrollViewReader { proxy in
            content
                // Only items opened from outside the list ask for this, so
                // clicking a row never moves the list. With no anchor, a row
                // that is already visible stays where it is. On iPhone the
                // detail is pushed over the list during the scroll, which can
                // then stop a few rows short, so aim for the center there.
                .onChange(of: itemReveal) { _, reveal in
                    guard let reveal else { return }
                    // Next tick: the same update can also change which rows
                    // the list holds.
                    Task { @MainActor in proxy.scrollTo(reveal.itemID, anchor: isCompact ? .center : nil) }
                }
        }
    }

    private var content: some View {
        Group {
            if session.allItems.isEmpty {
                ContentUnavailableView(
                    "Your Vault Is Empty",
                    systemImage: "tray",
                    description: Text("Items you add will appear here.")
                )
            } else if filteredItems.isEmpty {
                // The message names whichever narrowing is active — the type/
                // tag filters, the search term, or both together — so the
                // empty state never looks like the collection is simply empty
                // when filters are hiding its contents.
                if !typeFilter.isEmpty || !tagFilter.isEmpty {
                    ContentUnavailableView(
                        searchText.isEmpty ? "No Matching Items" : "No Results",
                        systemImage: "line.3.horizontal.decrease.circle",
                        description: Text(
                            searchText.isEmpty
                                ? "No items in \(collectionTitle) match the selected filters."
                                : "No items in \(collectionTitle) match “\(searchText)” and the selected filters."
                        )
                    )
                } else if !searchText.isEmpty {
                    ContentUnavailableView.search(text: searchText)
                } else {
                    ContentUnavailableView(
                        "Nothing Here Yet",
                        systemImage: collectionSymbol,
                        description: Text("No items in \(collectionTitle).")
                    )
                }
            } else {
                List(filteredItems, selection: $selectedItemID) { item in
                    row(item)
                }
                #if os(iOS)
                // iOS: floating Harbor cards on the ground (touch, no
                // persistent selection to fight).
                .listStyle(.plain)
                .scrollContentBackground(.hidden)
                .background(Theme.harborGround.ignoresSafeArea())
                #else
                // macOS: a native inset list. The floating-card
                // listRowBackground fights the system selection here — it
                // draws its accent highlight and inverts the row text, which
                // the opaque card then hides (white-on-white when selected).
                // The native list gets selection right (readable text on the
                // accent, now that the app ships a grape AccentColor).
                .listStyle(.inset)
                // The list assumes rows it hasn't drawn are the minimum
                // height (24 pt by default). Selecting a row while the
                // previous selection is off screen drops the heights already
                // measured, so with a wrong minimum the content shrinks and
                // the clicked row jumps out of view.
                .environment(\.defaultMinListRowHeight, Theme.macListRowHeight)
                #endif
            }
        }
        .navigationTitle(collectionTitle)
        // An active filter narrows the list invisibly once the menu closes
        // (the filled menu icon is the only other cue), so name it under
        // the title — a filtered list must not read as a sparse vault.
        .navigationSubtitle(filterSubtitle ?? "")
        .searchable(text: $searchText, isPresented: $searchPresented, prompt: "Search")
        .searchFocused(searchFocused)
        #if os(macOS)
        // Land keyboard focus in Search when the vault first opens, so you
        // can filter by just typing — the behavior of native Mac list apps.
        // macOS-only: on iPhone this would raise the keyboard over the vault
        // on every unlock. The short delay lets the search field attach to
        // the toolbar before the focus request lands.
        .task {
            try? await Task.sleep(for: .milliseconds(150))
            searchPresented = true
            searchFocused.wrappedValue = true
        }
        #endif
        .toolbar {
            ToolbarItemGroup(placement: .iwTrailing) {
                #if os(iOS)
                // Add Item and Sync lead so that when a narrow iPad column
                // folds toolbar items, the (sidebar-redundant) sort/filter
                // menu folds first instead of the primary actions.
                addItemControl
                syncButton
                if isCompact {
                    sortMenu
                    if !isSingleTypeCollection {
                        typeFilterMenu
                    }
                    if !allTags.isEmpty {
                        tagFilterMenu
                    }
                    compactActionsMenu
                } else {
                    // iOS 27 puts the title beside these buttons in an iPad
                    // column. Three separate menus squeeze it to "Al...".
                    listOptionsMenu
                }
                #else
                sortMenu
                if !isSingleTypeCollection {
                    typeFilterMenu
                }
                if !allTags.isEmpty {
                    tagFilterMenu
                }
                addItemControl
                syncButton
                #endif
            }
        }
        .safeAreaInset(edge: .bottom) {
            // The trash's standing caveat, styled like the offline banner below.
            if collection == .trash {
                Label(
                    "Items in the trash are deleted permanently after 30 days.",
                    systemImage: "trash"
                )
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 6)
                    .frame(maxWidth: .infinity)
                    .background(.bar)
            }
        }
        .safeAreaInset(edge: .bottom) {
            // Show when the session is cache-only (cold offline) OR when writes
            // are queued — the latter covers a session that was online at unlock
            // but lost the server mid-use (canSync stays true, yet edits queued).
            if !session.isDemo && (!session.canSync || model.pendingWriteCount > 0 || model.pendingWriteNeedsReview) {
                HStack {
                    Label(
                    model.pendingWriteNeedsReview
                        ? "A save needs review. Your pending changes are kept on this device."
                        : model.pendingWriteCount > 0
                        ? "\(model.pendingWriteCount) pending change\(model.pendingWriteCount == 1 ? "" : "s") waiting to sync"
                        : "Offline: showing the cached vault",
                    systemImage: model.pendingWriteNeedsReview ? "exclamationmark.triangle" : "wifi.slash"
                    )
                    if model.pendingWriteCount > 0 || model.pendingWriteNeedsReview {
                        Button("Review…") { pendingChanges = model.pendingChangesModel() }
                            .accessibilityIdentifier("review-pending-changes")
                    }
                }
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 6)
                    .frame(maxWidth: .infinity)
                    .background(.bar)
            }
        }
        .safeAreaInset(edge: .top) {
            if model.isDemoActive {
                HStack(spacing: 8) {
                    Image(systemName: "eye")
                    Text("Demo vault: sample data, browse only.")
                        .font(.footnote.weight(.medium))
                    Spacer(minLength: 8)
                    Button("Exit") { model.exitDemoVault() }
                        .font(.footnote.weight(.semibold))
                        .buttonStyle(.borderless)
                        .accessibilityIdentifier("demo-exit")
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .frame(maxWidth: .infinity)
                .background(.tint.opacity(0.14))
                .overlay(alignment: .bottom) { Divider() }
            }
        }
    }

    /// One list row, draggable (by item id, never plaintext) so it can be
    /// dropped onto a sidebar folder. Only personal items the user can edit are
    /// draggable. Trashed rows get neither the move-to-trash swipe (they're
    /// already there — Restore/Delete Permanently live in the detail) nor the
    /// folder drag.
    @ViewBuilder
    private func row(_ item: VaultItem) -> some View {
        let isSelected = selectedItemID == item.id
        let base = VaultItemRow(
            item: item,
            hasPendingChange: model.pendingCipherIDs.contains(item.id),
            hasCustomIcon: model.hasCustomIcon(item),
            loadIconData: { await model.iconData(for: $0) },
            iconsBaseURL: iconsBaseURL,
            selected: isSelected
        )
            // Stable automation hook (Round 22, AX-1): positional AX paths
            // to rows break whenever the view tree shifts.
            .accessibilityIdentifier("vault-item-\(item.id)")
            // Harbor (iOS only): each row is a floating card on the ground,
            // not a flush inset-list cell. The listRowBackground carries the
            // surface; separators are off and the insets create the gap
            // between cards.
            #if os(iOS)
            .listRowSeparator(.hidden)
            .listRowInsets(EdgeInsets(top: 3, leading: Theme.contentInset, bottom: 3, trailing: Theme.contentInset))
            .listRowBackground(
                RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
                    .fill(Theme.cardSurface)
                    .overlay(
                        RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
                            .strokeBorder(Theme.cardStroke, lineWidth: 0.75)
                    )
                    // Two-layer lift: a tight contact shadow (crisp, close)
                    // plus a faint ambient halo — reads as float, not a band.
                    .shadow(color: Theme.cardShadowContact, radius: 3, y: 1.5)
                    .shadow(color: Theme.cardShadowAmbient, radius: 7, y: 3)
                    .padding(.vertical, 5)
            )
            #else
            // macOS: the native list-selection color is the static
            // AccentColor asset, not the runtime .tint — so it can't follow
            // the accent picker. Draw the selection ourselves in the picked
            // accent (VaultItemRow flips its text to white when selected, so
            // legibility never depends on the system's white-on-selection
            // inversion). Keeping List(selection:) preserves keyboard nav; the
            // opaque fill replaces the system highlight for the selected row.
            .listRowBackground(
                isSelected
                ? RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(accent.color)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 1)
                : nil
            )
            #endif
            .swipeActions(edge: .trailing) {
                if session.canSync, session.canEdit(item), !item.isTrashed {
                    Button("Delete", systemImage: "trash", role: .destructive) {
                        itemPendingDeletion = item
                    }
                }
            }
        if session.canSync, !item.isOrgItem, !item.isTrashed {
            base.draggable(item.id)
        } else {
            base
        }
    }

    /// Add Item works offline too (in-scope writes queue —
    /// docs/design/OFFLINE_EDITING.md); Sync stays online-only.
    @ViewBuilder
    private var addItemControl: some View {
        if model.isDemoActive {
            EmptyView()
        } else if model.itemTemplates.isEmpty {
            Button("Add Item", systemImage: "plus") {
                newItemDraft = nil
                showingNewItem = true
            }
            .disabled(model.isWorking)
            .help("Add a new item")
            .accessibilityIdentifier("vault-add-item")
        } else {
            Menu {
                Button("Blank Item") { newItemDraft = nil; showingNewItem = true }
                Section("From Template") {
                    ForEach(model.itemTemplates) { template in
                        Button(template.name) {
                            newItemDraft = ItemDraft(template: template)
                            showingNewItem = true
                        }
                    }
                }
            } label: {
                Label("Add Item", systemImage: "plus")
            }
            .disabled(model.isWorking)
            .help("Add a new item")
            .accessibilityIdentifier("vault-add-item")
        }
    }

    @ViewBuilder
    private var syncButton: some View {
        if session.canSync {
            Button("Sync", systemImage: "arrow.clockwise") {
                Task { await model.refresh() }
            }
            .disabled(model.isWorking)
            .help("Sync the vault now")
            .accessibilityIdentifier("vault-sync")
        }
    }

    #if os(iOS)
    /// Compact width only: the two footer actions that didn't become tabs.
    private var compactActionsMenu: some View {
        Menu {
            Button("Verification Codes", systemImage: "clock") { showingCodes = true }
            Button("Security Report", systemImage: "checkmark.shield") { showingHealth = true }
            Divider()
            Button("Lock Vault", systemImage: "lock.fill") { model.lock() }
        } label: {
            Label("More", systemImage: "ellipsis.circle")
        }
        .help("Security Report and Lock Vault")
        .accessibilityIdentifier("vault-more-menu")
    }
    #endif

    /// Toolbar menu to choose the vault list sort order. Sorting and
    /// filtering work offline too, so they aren't gated on sync.
    private var sortMenu: some View {
        Menu { sortOptions } label: {
            Label("Sort", systemImage: "arrow.up.arrow.down")
        }
        // Match the filter menus: with the indicator shown, macOS renders
        // this menu as its own separate toolbar island, splitting it from
        // the filter/add/sync cluster it belongs with.
        .menuIndicator(.hidden)
        // Like the filter menus: without .help the icon-only toolbar menu
        // reads as a bare "menu button" to VoiceOver (Round 22, AX-2).
        .help("Sort the item list")
        .accessibilityIdentifier("vault-sort-menu")
    }

    private var sortOptions: some View {
        Picker("Sort By", selection: $sortOrderRaw) {
            ForEach(VaultSort.allCases) { order in
                Text(order.label).tag(order.rawValue)
            }
        }
    }

    #if os(iOS)
    /// iPad: sorting and both filters in one menu, so the title has room. The
    /// icon fills in when a filter is active.
    private var listOptionsMenu: some View {
        let isFiltered = !tagFilter.isEmpty || (!isSingleTypeCollection && !typeFilter.isEmpty)
        return Menu {
            Menu("Sort By", systemImage: "arrow.up.arrow.down") { sortOptions.pickerStyle(.inline) }
            if !isSingleTypeCollection {
                Menu("Filter by Type", systemImage: "line.3.horizontal.decrease.circle") { typeFilterOptions }
            }
            if !allTags.isEmpty {
                Menu("Filter by Tag", systemImage: "tag") { tagFilterOptions }
            }
        } label: {
            Label(
                "Sort and Filter",
                systemImage: isFiltered
                    ? "line.3.horizontal.decrease.circle.fill"
                    : "line.3.horizontal.decrease.circle"
            )
        }
        .help("Sort and filter the item list")
        .accessibilityIdentifier("vault-list-options-menu")
    }
    #endif

    /// Toolbar menu to filter the list by one or more item types. An empty
    /// selection shows everything; the icon fills in when a filter is active.
    private var typeFilterMenu: some View {
        Menu {
            typeFilterOptions
        } label: {
            Label(
                "Filter by Type",
                systemImage: typeFilter.isEmpty
                    ? "line.3.horizontal.decrease.circle"
                    : "line.3.horizontal.decrease.circle.fill"
            )
        }
        .menuIndicator(.hidden)
        .help("Filter by item type")
        .accessibilityIdentifier("vault-type-filter-menu")
    }

    /// Toolbar menu to narrow the list to items carrying ALL selected tags.
    private var tagFilterMenu: some View {
        Menu {
            tagFilterOptions
        } label: {
            Label(
                "Filter by Tag",
                systemImage: tagFilter.isEmpty ? "tag.circle" : "tag.circle.fill"
            )
        }
        .menuIndicator(.hidden)
        .help("Show only items carrying every selected tag")
        .accessibilityIdentifier("vault-tag-filter-menu")
    }

    @ViewBuilder
    private var typeFilterOptions: some View {
        ForEach(Self.filterableTypes, id: \.self) { type in
            Toggle(isOn: typeFilterBinding(type)) {
                Label(Self.typeLabel(type), systemImage: VaultItem.symbol(for: type))
            }
        }
        if !typeFilter.isEmpty {
            Divider()
            Button("Show All Types", systemImage: "xmark.circle") { typeFilter.removeAll() }
        }
    }

    @ViewBuilder
    private var tagFilterOptions: some View {
        ForEach(allTags, id: \.self) { tag in
            Toggle(isOn: tagFilterBinding(tag)) {
                Label(tag, systemImage: "tag")
            }
        }
        if !tagFilter.isEmpty {
            Divider()
            Button("Clear Tag Filter", systemImage: "xmark.circle") { tagFilter.removeAll() }
        }
    }

    private func tagFilterBinding(_ tag: String) -> Binding<Bool> {
        Binding(
            get: { tagFilter.contains(tag) },
            set: { isOn in
                if isOn { tagFilter.insert(tag) } else { tagFilter.remove(tag) }
            }
        )
    }

    private func typeFilterBinding(_ type: CipherType) -> Binding<Bool> {
        Binding(
            get: { typeFilter.contains(type) },
            set: { isOn in
                if isOn { typeFilter.insert(type) } else { typeFilter.remove(type) }
            }
        )
    }

    /// Types offered in the filter menu, in sidebar order.
    static let filterableTypes: [CipherType] = [.login, .card, .identity, .secureNote, .sshKey]

    static func typeLabel(_ type: CipherType) -> String {
        switch type {
        case .login: "Logins"
        case .card: "Cards"
        case .identity: "Identities"
        case .secureNote: "Secure Notes"
        case .sshKey: "SSH Keys"
        }
    }
}

/// The detail column: the selected item's view, or the no-selection state.
///
/// The session arrives through a closure rather than as a stored property:
/// `VaultSession` carries the whole item array, and copying it into this
/// struct happened on every body evaluation even when nothing was selected.
struct VaultDetailPane: View {
    let model: AppModel
    let item: VaultItem?
    let makeSession: () -> VaultSession

    var body: some View {
        Group {
            if let item {
                VaultItemDetailView(model: model, item: item, session: makeSession())
                    // A fresh identity per selection. Without it the detail
                    // keeps one identity across items, so its child views
                    // (form sections, the TOTP timeline, attachment rows)
                    // mutate in place with stale state while the item swaps
                    // underneath.
                    .id(item.id)
            } else {
                ContentUnavailableView(
                    "No Item Selected",
                    systemImage: "lock.shield",
                    description: Text("Choose an item to see its details.")
                )
            }
        }
        // Fill the column even when the empty state's content is small, so
        // the bottom safe-area inset (the appearance selector on macOS)
        // anchors to the column's bottom edge, not below centered content.
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

/// A single row in the item list: icon, name, and secondary line.
///
/// Takes leaf values rather than the whole `AppModel`: a row observed the
/// entire model, so every unrelated model change invalidated every visible
/// row during scrolling and typing.
struct VaultItemRow: View {
    let item: VaultItem
    /// Whether a local edit for this item is waiting to sync.
    let hasPendingChange: Bool
    let hasCustomIcon: Bool
    let loadIconData: @MainActor (VaultItem) async -> Data?
    let iconsBaseURL: URL?
    /// macOS: when the row is the selected one, its background is painted in
    /// the accent (see `VaultItemListPane.row`), so the text and the initial
    /// flip to white to stay legible. Unused on iOS, where the system handles
    /// selected-row color.
    var selected: Bool = false

    var body: some View {
        HStack(spacing: 13) {
            ItemIconView(
                item: item, hasCustomIcon: hasCustomIcon, loadIconData: loadIconData,
                iconsBaseURL: iconsBaseURL, size: Theme.tileSize, onAccent: isOnAccent
            )
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(item.name)
                        .font(.callout.weight(.medium))
                        .lineLimit(1)
                        .foregroundStyle(primaryTextColor)
                    if hasPendingChange {
                        Label("Pending", systemImage: "clock")
                            .font(.caption2)
                            .foregroundStyle(secondaryTextColor)
                            .fixedSize()
                            .accessibilityLabel("Pending local change")
                    }
                }
                if let secondary = item.secondaryText {
                    Text(secondary)
                        .font(.subheadline)
                        .foregroundStyle(secondaryTextColor)
                        .lineLimit(1)
                }
            }
            Spacer(minLength: 8)
            if item.favorite {
                Image(systemName: "star.fill")
                    .font(.footnote)
                    .foregroundStyle(.yellow)
                    .accessibilityLabel("Favorite")
            }
        }
        // iOS pads the card's content; the native macOS list supplies its
        // own row insets, so it only needs a little vertical breathing room.
        #if os(iOS)
        .padding(.vertical, Theme.rowVerticalPadding)
        .padding(.horizontal, 14)
        #else
        .padding(.vertical, Theme.macRowVerticalPadding)
        #endif
        .accessibilityElement(children: .combine)
    }

    /// On macOS a selected row's background is the accent fill, so its text
    /// flips to white to stay legible. On iOS (and unselected rows) the
    /// standard label colors apply.
    private var primaryTextColor: Color {
        isOnAccent ? .white : .primary
    }

    private var secondaryTextColor: Color {
        isOnAccent ? Color.white.opacity(0.85) : .secondary
    }

    private var isOnAccent: Bool {
        #if os(macOS)
        selected
        #else
        false
        #endif
    }
}

extension VaultItem {
    /// The most useful one-line subtitle for the row: username for logins,
    /// otherwise the item type.
    var secondaryText: String? {
        if let username, !username.isEmpty { return username }
        switch type {
        case .card: return "Card"
        case .identity: return "Identity"
        case .secureNote: return "Secure Note"
        case .sshKey: return "SSH Key"
        default: return nil
        }
    }

    static func symbol(for type: CipherType) -> String {
        switch type {
        case .login: "key.fill"
        case .secureNote: "note.text"
        case .card: "creditcard"
        case .identity: "person.text.rectangle"
        case .sshKey: "terminal"
        }
    }
}
