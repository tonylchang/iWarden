import LocalAuthentication
import SwiftUI
import UniformTypeIdentifiers
import WardenAPI
import WardenCrypto
import WardenVault

/// Label-over-value field layout: the value is why the row exists, so it
/// leads — a larger primary line under a secondary footnote label. Metadata
/// rows (Folder, Last Updated, …) deliberately keep the compact
/// `LabeledContent` look so values stay the visual headline.
struct FieldColumn<Value: View>: View {
    let label: String
    @ViewBuilder var value: Value

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.footnote)
                .foregroundStyle(.secondary)
            value
                .font(.title3)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct VaultItemDetailView: View {
    let model: AppModel
    let item: VaultItem
    let session: VaultSession

    @State private var passwordRevealed = false
    /// The value being shown at large type, if any. `.sheet(item:)` clears it
    /// (and thus releases the plaintext) on dismiss.
    @State private var largeType: LargeTypeView.Payload?
    @State private var cardNumberRevealed = false
    @State private var cardCodeRevealed = false
    @State private var editing = false
    @State private var showingHistory = false
    @State private var confirmingDelete = false
    /// Drives the delete-permanently confirmation (trashed items only).
    @State private var confirmingPermanentDelete = false
    /// Drives the move-to-organization sheet (personal items only).
    @State private var sharing = false
    /// Drives the move-to-personal (unshare) confirmation (org items only).
    @State private var confirmingUnshare = false
    /// The passkey the user asked to remove; drives the confirmation dialog.
    @State private var passkeyPendingDeletion: Fido2Credential?
    /// The attachment the user asked to remove; drives the confirmation dialog.
    @State private var attachmentPendingDeletion: Attachment?
    /// A downloaded, decrypted attachment awaiting the save panel.
    @State private var attachmentExport: AttachmentExport?
    /// A downloaded, decrypted attachment being previewed in memory (released
    /// when the sheet dismisses). See ATTACHMENT_PREVIEW_SECURITY.md.
    @State private var attachmentPreview: AttachmentPreviewPayload?
    @State private var attachmentRead: UUID?
    @State private var importingAttachment = false
    @State private var showingIconDisclosure = false
    @State private var importingIcon = false
    /// Notes rendered as inert inline Markdown; nil when rendering wouldn't
    /// change the display (or hasn't finished).
    @State private var renderedNotes: AttributedString?
    @State private var showRawNotes = false
    /// Cleared until the master-password re-prompt is satisfied for this
    /// item; gates the whole detail (including editing) so no secret is
    /// shown or copied without re-confirmation.
    @State private var repromptSatisfied = false
    @State private var repromptFailed = false
    @State private var repromptRequest: UUID?
    /// Label of the row that just copied, flashing its icon to a checkmark
    /// for a beat — the whole-row click-to-copy needs visible confirmation.
    @State private var copiedField: String?
    /// The item's TOTP generator, decrypted once per item instead of on every
    /// body evaluation (the live code row ticks each second and re-renders).
    @State private var totpGenerator: TotpGenerator?
    @Environment(\.openURL) private var openURL

    private var requiresReprompt: Bool { item.reprompt == 1 && !repromptSatisfied }

    /// Whether the inline custom-icon badge applies: online, editable, and not
    /// a trashed item. Setting/removing an icon is an attachment write, so it
    /// needs `canEdit` too — otherwise a read-only shared org item would offer
    /// an action the server rejects (mirrors ``canAddAttachment``).
    private var canCustomizeIcon: Bool {
        session.canSync && session.canEdit(item) && !item.isTrashed
    }

    /// Whether the user can add an attachment here — online, editable, and not
    /// trashed. Mirrors the remove-attachment gate so add and remove agree.
    private var canAddAttachment: Bool {
        session.canSync && session.canEdit(item) && !item.isTrashed
    }

    /// Records this item as just-used for the "Last Used" sort (UX-14),
    /// called from the detail's copy/reveal/open actions. Metadata only —
    /// the item id and a timestamp (see ``LastUsed``). AutoFill fills happen
    /// in the extension process and aren't recorded; tracking is
    /// client-side.
    private func markUsed() {
        LastUsed.shared.record(item.id, profileId: session.profileId)
    }

    var body: some View {
        Group {
            if requiresReprompt {
                repromptGate
            } else {
                detail
            }
        }
        .navigationTitle(item.name)
        .inlineNavigationTitle()
        .onChange(of: item.id, initial: true) { _, _ in
            passwordRevealed = false
            cardNumberRevealed = false
            cardCodeRevealed = false
            largeType = nil
            attachmentPreview = nil
            attachmentExport = nil
            attachmentRead = nil
            repromptSatisfied = false
            repromptFailed = false
            repromptRequest = nil
            // Decrypt the TOTP seed once per item: the live code row ticks
            // every second, and rebuilding the generator per tick is waste.
            totpGenerator = session.totpGenerator(for: item)
        }
        .onChange(of: item.encryptedTotp) { _, _ in
            // An edit that changes the seed updates the live code.
            totpGenerator = session.totpGenerator(for: item)
        }
        .onDisappear {
            repromptRequest = nil
            attachmentRead = nil
            totpGenerator = nil
        }
    }

    /// The protected-item cover: no secret is rendered behind it.
    private var repromptGate: some View {
        ContentUnavailableView {
            Label("Protected Item", systemImage: "lock.shield")
        } description: {
            Text("This item requires re-authentication to view.")
        } actions: {
            Button("Authenticate") { Task { await authenticateReprompt() } }
                .buttonStyle(.borderedProminent)
            if repromptFailed {
                Text("Authentication failed. Try again.")
                    .font(.footnote)
                    .foregroundStyle(.red)
            }
        }
        .task { await authenticateReprompt() }
    }

    /// Card section, extracted to keep the detail body within the SwiftUI
    /// type-checker's budget.
    private func cardSection(_ card: Cipher.Card) -> some View {
        Section("Card") {
            if let holder = session.decryptField(card.cardholderName, for: item) {
                copyableRow(label: "Cardholder", value: holder)
            }
            if let brand = session.decryptField(card.brand, for: item) {
                FieldColumn(label: "Brand") { Text(brand) }
            }
            if card.number != nil {
                secureRow(label: "Number", encrypted: card.number, revealed: $cardNumberRevealed)
            }
            if let expiration = cardExpiration(card) {
                FieldColumn(label: "Expiration") { Text(expiration) }
            }
            if card.code != nil {
                secureRow(label: "Security Code", encrypted: card.code, revealed: $cardCodeRevealed)
            }
        }
    }

    /// Passkeys section, extracted to keep the detail body within the SwiftUI
    /// type-checker's budget.
    /// SSH-key section: shows the public key and fingerprint (both decrypt for
    /// display). The **private key is never shown or copyable** — it leaves the
    /// vault only as a signature through the agent (see
    /// `docs/design/SSH_AGENT_SECURITY.md`).
    @ViewBuilder
    private func sshKeySection(_ sshKey: Cipher.SshKey) -> some View {
        Section("SSH Key") {
            if let publicKey = session.decryptField(sshKey.publicKey, for: item) {
                copyableRow(label: "Public Key", value: publicKey)
            }
            if let fingerprint = session.decryptField(sshKey.keyFingerprint, for: item) {
                copyableRow(label: "Fingerprint", value: fingerprint)
            }
        }
    }

    private func passkeysSection(_ passkeys: [Fido2Credential]) -> some View {
        Section(passkeys.count == 1 ? "Passkey" : "Passkeys") {
            ForEach(Array(passkeys.enumerated()), id: \.offset) { _, passkey in
                HStack {
                    PasskeyDetailRow(passkey: passkey, item: item, session: session)
                    Spacer()
                    // Always-visible delete button — previously only reachable
                    // via swipe (iOS) or right-click context menu (macOS), which
                    // made the feature undiscoverable.
                    if session.canEdit(item), !item.isTrashed {
                        Button {
                            passkeyPendingDeletion = passkey
                        } label: {
                            Image(systemName: "trash")
                                .foregroundStyle(.red)
                        }
                        .buttonStyle(.borderless)
                        .disabled(model.isWorking)
                        .accessibilityLabel("Remove passkey for \(passkeyLabel(passkey))")
                    }
                }
                .swipeActions(edge: .trailing) {
                    if session.canEdit(item), !item.isTrashed {
                        Button("Remove", systemImage: "trash", role: .destructive) {
                            passkeyPendingDeletion = passkey
                        }
                        .disabled(model.isWorking)
                    }
                }
                .contextMenu {
                    if session.canEdit(item), !item.isTrashed {
                        Button("Remove Passkey", systemImage: "trash", role: .destructive) {
                            passkeyPendingDeletion = passkey
                        }
                        .disabled(model.isWorking)
                    }
                }
            }
        }
    }

    /// Attachments section, extracted for the same reason as ``passkeysSection``.
    private func attachmentsSection(_ attachments: [Attachment]) -> some View {
        Section(attachments.count == 1 ? "Attachment" : "Attachments") {
            ForEach(attachments, id: \.id) { attachment in
                attachmentRow(attachment)
                    .swipeActions(edge: .trailing) {
                        if session.canSync, session.canEdit(item), !item.isTrashed {
                            Button("Remove", systemImage: "trash", role: .destructive) {
                                attachmentPendingDeletion = attachment
                            }
                            .disabled(model.isWorking)
                        }
                    }
                    .contextMenu {
                        if session.canSync, session.canEdit(item), !item.isTrashed {
                            Button("Remove Attachment", systemImage: "trash", role: .destructive) {
                                attachmentPendingDeletion = attachment
                            }
                            .disabled(model.isWorking)
                        }
                    }
            }
            if canAddAttachment {
                Button("Add Attachment…", systemImage: "paperclip") {
                    importingAttachment = true
                }
                .disabled(model.isWorking)
                .accessibilityIdentifier("item-add-attachment")
            }
        }
    }

    /// The live TOTP row, extracted so the detail body stays within the
    /// SwiftUI type-checker's budget.
    private func verificationCodeSection(_ generator: TotpGenerator) -> some View {
        Section("Verification Code") {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                HStack {
                    // Clicking the code area copies the current code (see
                    // copyableRow for why this is a Button, not a tap gesture).
                    Button {
                        copyField("Verification Code", generator.code(at: context.date))
                    } label: {
                        HStack {
                            Text(formattedCode(generator.code(at: context.date)))
                                .font(.title3.monospaced())
                                .contentTransition(.numericText())
                            Spacer()
                            Text("\(generator.secondsUntilRotation(at: context.date))s")
                                .font(.footnote.monospacedDigit())
                                .foregroundStyle(.secondary)
                                .accessibilityLabel("Rotates in \(generator.secondsUntilRotation(at: context.date)) seconds")
                                // Ticks every second; without this VoiceOver
                                // re-announces the countdown on every tick.
                                .accessibilityAddTraits(.updatesFrequently)
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    Button("Copy verification code", systemImage: copyIcon("Verification Code")) {
                        copyField("Verification Code", generator.code(at: context.date))
                    }
                    .rowActionIconStyle(help: "Copy verification code")
                }
            }
        }
    }

    /// The trailing-toolbar mutating controls, extracted so the detail body
    /// stays within the SwiftUI type-checker's budget.
    ///
    /// Visible: Favorite, Edit, More. The rare structural actions and the two
    /// destructive-ish ones live in an **explicit** More menu — left to system
    /// toolbar folding, iPad width unfolded all six controls inline and put
    /// Delete top-level while iPhone folded the tail, so the exposure differed
    /// per platform (UX-16).
    @ViewBuilder
    private var editControls: some View {
        if model.isDemoActive {
            // The demo vault is browse-only: no favorite, edit, or delete.
            EmptyView()
        } else {
        Button(
            item.favorite ? "Remove from Favorites" : "Add to Favorites",
            systemImage: item.favorite ? "star.fill" : "star"
        ) {
            Task { await model.toggleFavorite(item) }
        }
        .tint(item.favorite ? .yellow : nil)
        .disabled(model.isWorking)

        Button("Edit", systemImage: "square.and.pencil") { editing = true }
            .disabled(model.isWorking)
            .accessibilityIdentifier("item-edit")

        #if os(macOS)
        // A Mac toolbar has the width to show these directly — hiding two or
        // three actions behind a ⋯ menu just added a click. Each carries
        // .help, and Delete still confirms, so inline exposure is safe. iOS
        // keeps the explicit menu for its folding behavior (UX-16).
        moreActions
        #else
        Menu("More", systemImage: "ellipsis.circle") {
            moreActions
        }
        .accessibilityIdentifier("item-more")
        #endif
        }
    }

    /// The rarer, structural, and destructive item actions: shown inline in
    /// the macOS toolbar, and inside the explicit ⋯ menu on iOS (UX-16 —
    /// system folding exposed them inconsistently between iPhone and iPad).
    /// Add Attachment and the custom-icon controls used to live here; they're
    /// now inline on the entry itself (an "Add Attachment…" row in the
    /// Attachments section and a pencil badge on the icon), since they act on
    /// the item's own content.
    @ViewBuilder
    private var moreActions: some View {
        // A personal item can be moved into an organization the user can
        // write to. Org-owned items are already shared; moving between
        // orgs isn't offered.
        if session.canSync, !item.isOrgItem, !session.writableOrganizations.isEmpty {
            Button("Move to Organization…", systemImage: "person.2") { sharing = true }
                .disabled(model.isWorking)
                .help("Move this item into a shared organization")
        }

        // A writable org item can be pulled back into the personal vault
        // (a copy-and-trash; see AppModel).
        if item.isOrgItem {
            Button("Move to My Vault…", systemImage: "tray.and.arrow.down") {
                confirmingUnshare = true
            }
            .disabled(model.isWorking)
            .help("Copy this item into your personal vault")
        }

        // Archive is a personal-vault concept (hide without deleting); not
        // offered for org-shared items, and online-only (a server endpoint
        // with no queueable request body).
        if session.canSync, !item.isOrgItem {
            if item.isArchived {
                Button("Unarchive", systemImage: "arrow.up.bin") {
                    Task { await model.setArchived(item, archived: false) }
                }
                .disabled(model.isWorking)
                .help("Return this item to the vault list")
            } else {
                Button("Archive", systemImage: "archivebox") {
                    Task { await model.setArchived(item, archived: true) }
                }
                .disabled(model.isWorking)
                .help("Hide this item from the vault list without deleting it")
            }
        }

        Button("Delete", systemImage: "trash", role: .destructive) { confirmingDelete = true }
            .disabled(model.isWorking)
            .help("Move this item to the trash")
            .accessibilityIdentifier("item-delete")
    }

    /// The trailing-toolbar controls for a trashed item: exactly Restore and
    /// Delete Permanently (with Favorite hidden and no other mutations).
    /// Restore keeps its title visible — with only two controls there's room,
    /// and it's the action the user came to the trash for.
    @ViewBuilder
    private var trashedControls: some View {
        Button("Restore", systemImage: "arrow.uturn.backward") {
            Task { await model.restoreItem(item) }
        }
        .labelStyle(.titleAndIcon)
        .disabled(model.isWorking)
        .help("Restore this item from the trash")
        .accessibilityIdentifier("item-restore")

        Button("Delete Permanently…", systemImage: "trash", role: .destructive) {
            confirmingPermanentDelete = true
        }
        .disabled(model.isWorking)
        .help("Permanently delete this item from the server")
        .accessibilityIdentifier("item-delete-permanently")
    }

    private var unshareMessage: String {
        var text = "\"\(item.name)\" will be copied into your personal vault and the shared copy moved to the trash."
        if !(item.attachments ?? []).isEmpty {
            text += " Its attachments won't be copied."
        }
        return text
    }

    /// The native equivalent of Bitwarden's master-password re-prompt.
    ///
    /// Prefers **biometrics alone** so an enrolled Touch ID / Face ID gate
    /// can't be satisfied by the device's (macOS/iOS) account password — the
    /// same posture as the vault-unlock gate, and the whole point of the
    /// re-prompt (see docs/design/BIOMETRIC_UNLOCK.md). Only where biometrics
    /// are unavailable/unenrolled does it degrade to device-owner auth
    /// (passcode), so the feature still works on a Mac without Touch ID rather
    /// than being impossible to satisfy. Fails closed on a device with no
    /// authentication at all.
    private func authenticateReprompt() async {
        guard repromptRequest == nil else { return }
        let context = LAContext()
        let policy: LAPolicy = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
            ? .deviceOwnerAuthenticationWithBiometrics
            : .deviceOwnerAuthentication
        guard context.canEvaluatePolicy(policy, error: nil) else {
            repromptFailed = true
            return
        }
        // The system Touch ID dialog resigns the app active; keep the
        // app-switcher privacy shield from covering this item's own protected
        // gate for the prompt's duration (Round: §4.4 UX — blank logo cover).
        PrivacyScreen.shared.isPresentingSystemAuth = true
        let request = UUID()
        repromptRequest = request
        defer {
            PrivacyScreen.shared.isPresentingSystemAuth = false
            if repromptRequest == request { repromptRequest = nil }
        }
        do {
            let ok = try await context.evaluatePolicy(
                policy,
                localizedReason: "Confirm it's you to view \"\(item.name)\""
            )
            guard repromptRequest == request else { return }
            if ok {
                try model.withVaultDisclosure(authorization: session.authorization) { _ in repromptSatisfied = true }
            }
            repromptFailed = !ok
        } catch let error as LAError where error.code == .userCancel || error.code == .systemCancel {
            // Backed out; leave the gate in place without a failure banner.
        } catch {
            guard repromptRequest == request else { return }
            repromptFailed = true
        }
    }

    /// The Form of sections, kept in its own opaque `some View` so ``detail``'s
    /// modifier chain doesn't type-check through the whole builder in one
    /// expression (it times out otherwise).
    private var detailForm: some View {
        Form {
            Section {
                itemHeader
            }
            if item.username != nil || item.encryptedPassword != nil {
                Section("Login") {
                    if let username = item.username {
                        copyableRow(label: "Username", value: username)
                    }
                    if item.encryptedPassword != nil {
                        passwordRow
                    }
                    if let history = item.passwordHistory, !history.isEmpty {
                        Button {
                            showingHistory = true
                        } label: {
                            Label("Password History (\(history.count))", systemImage: "clock.arrow.circlepath")
                        }
                    }
                }
            }
            if let passkeys = item.fido2Credentials, !passkeys.isEmpty {
                passkeysSection(passkeys)
            }
            if let card = item.card {
                cardSection(card)
            }
            if let identity = item.identity {
                Section("Identity") {
                    ForEach(identityRows(identity), id: \.0) { label, value in
                        copyableRow(label: label, value: value)
                    }
                }
            }
            if let sshKey = item.sshKey {
                sshKeySection(sshKey)
            }
            if let generator = totpGenerator {
                verificationCodeSection(generator)
            }
            if let uri = item.uri {
                Section("Website") {
                    websiteRow(uri)
                }
            }
            if !visibleCustomFields.isEmpty {
                Section("Custom Fields") {
                    ForEach(visibleCustomFields, id: \.offset) { _, field in
                        CustomFieldDetailRow(model: model, field: field, item: item, session: session)
                    }
                }
            }
            // Attachments sit with the auxiliary content (tags, notes,
            // metadata) — they used to interrupt the credential sections,
            // wedged between Login and Website.
            if !visibleAttachments.isEmpty || canAddAttachment {
                attachmentsSection(visibleAttachments)
            }
            if !item.tags.isEmpty {
                Section("Tags") { tagChips }
            }
            if item.isOrgItem {
                organizationSection
            }
            if let folderName = session.folderName(for: item.folderId) {
                Section {
                    LabeledContent("Folder", value: folderName)
                }
            }
            if let notes = item.notes {
                notesSection(notes)
            }
            if let lastUpdated {
                Section {
                    LabeledContent("Last Updated", value: lastUpdated)
                        .foregroundStyle(.secondary)
                        .font(.footnote)
                }
            }
        }
        .harborScreen()
        .harborSectionSpacing()
    }

    /// Where an org-owned item lives (UX-07): the organization's name and the
    /// collections it's shared into, next to the Folder row. Names resolve
    /// through the session; an id with no matching organization/collection is
    /// omitted rather than shown raw, and the section disappears entirely when
    /// nothing resolves.
    @ViewBuilder
    private var organizationSection: some View {
        let organizationName = session.organizations.first { $0.id == item.organizationId }?.name
        let membership = Set(item.collectionIds ?? [])
        let collectionNames = session.collections.filter { membership.contains($0.id) }.map(\.name)
        if organizationName != nil || !collectionNames.isEmpty {
            Section {
                if let organizationName {
                    LabeledContent("Organization", value: organizationName)
                }
                if !collectionNames.isEmpty {
                    LabeledContent("Collections", value: collectionNames.joined(separator: ", "))
                        .lineLimit(2)
                }
            }
        }
    }

    private var detail: some View {
        detailForm
        #if os(macOS)
        // Reserve bottom space for the floating appearance control in the
        // window's bottom-right (VaultView), so the Form's last row never
        // scrolls under it. Applied here (not via an ancestor `safeAreaInset`)
        // because a macOS `Form`/`List` ignores a bottom safe-area inset
        // injected by an ancestor — the reason the control used to overlap
        // entry data. `detailForm` is already an opaque view here, so this
        // doesn't re-enter the Form builder's (slow) type-check.
        .contentMargins(.bottom, MacChrome.appearancePickerClearance, for: .scrollContent)
        #endif
        .toolbar {
            ToolbarItemGroup(placement: .iwTrailing) {
                // A trashed item is view-only: no Edit/Favorite/Archive/Move/
                // attachment mutations — just Restore and Delete Permanently.
                // Both are server round-trips with no queueable request body,
                // so they're online-only like Archive (docs/design/
                // OFFLINE_EDITING.md); offline the item shows the standard
                // read-only detail with no controls at all.
                if item.isTrashed {
                    if session.canSync, session.canEdit(item) {
                        trashedControls
                    }
                }
                // Mutating controls appear for personal items and for
                // org-shared items the user can write (org key held and a
                // writable collection). Read-only shared items show none.
                // Offline, personal items stay editable (writes queue —
                // docs/design/OFFLINE_EDITING.md); org items need a
                // connection.
                else if session.canEdit(item), session.canSync || !item.isOrgItem {
                    editControls
                }
            }
        }
        .sheet(isPresented: $editing) {
            ItemEditorView(model: model, session: session, editingItem: item)
                .formStyle(.grouped)
        }
        .sheet(isPresented: $showingHistory) {
            PasswordHistoryView(model: model, item: item, session: session)
                .formStyle(.grouped)
        }
        .sheet(isPresented: $sharing) {
            MoveToOrganizationView(model: model, item: item, session: session)
                .formStyle(.grouped)
        }
        .confirmationDialog(
            "Delete Item?",
            isPresented: $confirmingDelete,
            titleVisibility: .visible
        ) {
            Button("Move to Trash", role: .destructive) {
                Task { await model.deleteItem(item) }
            }
        } message: {
            Text("\"\(item.name)\" will be moved to the trash.")
        }
        .confirmationDialog(
            "Delete Permanently?",
            isPresented: $confirmingPermanentDelete,
            titleVisibility: .visible
        ) {
            Button("Delete Permanently", role: .destructive) {
                Task { await model.deleteItemPermanently(item) }
            }
        } message: {
            Text("This permanently deletes \"\(item.name)\" from the server. This can't be undone.")
        }
        .confirmationDialog(
            "Move to My Vault?",
            isPresented: $confirmingUnshare,
            titleVisibility: .visible
        ) {
            Button("Move to My Vault") {
                Task { await model.moveToPersonalVault(item) }
            }
        } message: {
            // The server can't clear org ownership in place, so this copies the
            // item into the personal vault and trashes the shared one.
            Text(unshareMessage)
        }
        .confirmationDialog(
            "Remove Passkey?",
            isPresented: Binding(
                get: { passkeyPendingDeletion != nil },
                set: { if !$0 { passkeyPendingDeletion = nil } }
            ),
            titleVisibility: .visible,
            presenting: passkeyPendingDeletion
        ) { passkey in
            Button("Remove Passkey", role: .destructive) {
                Task { await model.deletePasskey(passkey, from: item) }
            }
        } message: { passkey in
            Text("The passkey for \"\(passkeyLabel(passkey))\" will be permanently removed. Sites using it may lose this sign-in method.")
        }
        .confirmationDialog(
            "Remove Attachment?",
            isPresented: Binding(
                get: { attachmentPendingDeletion != nil },
                set: { if !$0 { attachmentPendingDeletion = nil } }
            ),
            titleVisibility: .visible,
            presenting: attachmentPendingDeletion
        ) { attachment in
            Button("Remove Attachment", role: .destructive) {
                Task { await model.deleteAttachment(attachment, from: item) }
            }
        } message: { attachment in
            Text("\"\(attachmentName(attachment))\" will be permanently removed from this item.")
        }
        .fileImporter(
            isPresented: $importingAttachment,
            allowedContentTypes: [.item]
        ) { result in
            guard case .success(let url) = result else { return }
            // Security-scoped: the sandbox grants access only inside this pair.
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            guard let data = try? Data(contentsOf: url) else {
                model.syncError = "Couldn't read \"\(url.lastPathComponent)\"."
                return
            }
            let fileName = url.lastPathComponent
            Task { await model.addAttachment(to: item, fileName: fileName, data: data) }
        }
        .confirmationDialog("Set a Custom Icon", isPresented: $showingIconDisclosure, titleVisibility: .visible) {
            Button("Choose Image…") { importingIcon = true }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Your image is downscaled, has its metadata removed, and is stored as an encrypted attachment on this item so it syncs to your other devices. A downscaled, encrypted copy is also cached on this device so the icon shows offline.")
        }
        .fileImporter(isPresented: $importingIcon, allowedContentTypes: [.image]) { result in
            guard case .success(let url) = result else { return }
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            guard let data = try? Data(contentsOf: url) else {
                model.syncError = "Couldn't read \"\(url.lastPathComponent)\"."
                return
            }
            Task { await model.setIcon(for: item, imageData: data) }
        }
        .fileExporter(
            isPresented: Binding(
                get: { attachmentExport != nil },
                set: { if !$0 { attachmentExport = nil } }
            ),
            document: attachmentExport?.document,
            // A generic `.data` type imposes no extension of its own, so the
            // save panel keeps the full suggested name — including the
            // attachment's own extension — verbatim. Passing a specific type
            // that isn't in the document's writableContentTypes made SwiftUI
            // fall back and drop the extension (e.g. "proof.txt" → "proof").
            contentType: .data,
            defaultFilename: attachmentExport?.fileName
        ) { _ in
            attachmentExport = nil
        }
        // In-memory preview; the payload (and its decrypted bytes) is released
        // when the sheet dismisses.
        .sheet(item: $attachmentPreview) { payload in
            AttachmentPreviewView(payload: payload)
        }
    }

    /// Human label for a passkey in the removal prompt: the relying party name,
    /// falling back to its id.
    private func passkeyLabel(_ passkey: Fido2Credential) -> String {
        session.decryptField(passkey.rpName, for: item)
            ?? session.decryptField(passkey.rpId, for: item)
            ?? item.name
    }

    /// Chip row for the item's tags; horizontal scroll keeps many tags tidy.
    /// The Notes section, extracted from `detail` to keep that Form's single
    /// result-builder expression within the type-checker's budget.
    @ViewBuilder
    private func notesSection(_ notes: String) -> some View {
        Section {
            // Markdown is display-only (the stored payload and editor
            // stay raw); links/images are inert per the accepted
            // security review. The raw source stays one action away.
            if let renderedNotes, !showRawNotes {
                Text(renderedNotes).textSelection(.enabled)
            } else {
                Text(notes)
                    .font(showRawNotes ? .body.monospaced() : .body)
                    .textSelection(.enabled)
            }
        } header: {
            HStack {
                Text("Notes")
                Spacer()
                // Byte-exact copy of the stored bytes — display
                // selection can diverge when a secret contains
                // Markdown metacharacters.
                Button("Copy Notes", systemImage: "doc.on.doc") {
                    copyField("Notes", notes)
                }
                .rowActionIconStyle(help: "Copy notes")
                if renderedNotes != nil {
                    Button(
                        showRawNotes ? "Show Formatted" : "Show Raw",
                        systemImage: showRawNotes ? "textformat" : "chevron.left.forwardslash.chevron.right"
                    ) {
                        showRawNotes.toggle()
                    }
                    .rowActionIconStyle(help: showRawNotes ? "Show formatted notes" : "Show raw notes")
                }
            }
        }
        .task(id: item.id) {
            // Off-main parse with plain-text fallback; only offer the
            // toggle when rendering actually changes the display.
            showRawNotes = false
            let raw = notes
            let rendered: AttributedString? = await Task.detached(priority: .userInitiated) {
                NotesMarkdown.changesDisplay(raw) ? NotesMarkdown.render(raw) : nil
            }.value
            renderedNotes = rendered
        }
    }

    private var tagChips: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(item.tags, id: \.self) { tag in
                    Button {
                        model.request(.filterTag(tag))
                    } label: {
                        Text(tag)
                            .font(.footnote)
                            .padding(.horizontal, 9)
                            .padding(.vertical, 3)
                            .background(.tint.opacity(0.14), in: Capsule())
                            .foregroundStyle(.tint)
                    }
                    .buttonStyle(.plain)
                    .accessibilityHint("Shows all items tagged \(tag).")
                }
            }
        }
        .accessibilityLabel("Tags: \(item.tags.joined(separator: ", "))")
    }

    // MARK: Attachments

    private func attachmentName(_ attachment: Attachment) -> String {
        session.decryptField(attachment.fileName, for: item) ?? "(unable to decrypt)"
    }

    /// Locale-formatted size ("129 bytes", "1.2 MB") from the byte count —
    /// the server's `sizeName` carries decimals on sub-KB counts ("129.00
    /// bytes"). Falls back to the server string when the count doesn't parse.
    private func attachmentSize(_ attachment: Attachment) -> String? {
        attachment.sizeBytes.map { $0.formatted(.byteCount(style: .file)) } ?? attachment.sizeName
    }

    /// One attachment: name + server-computed size, with a download-and-save
    /// action. Content is fetched and decrypted only on demand.
    private func attachmentRow(_ attachment: Attachment) -> some View {
        HStack(spacing: 12) {
            Label {
                VStack(alignment: .leading, spacing: 1) {
                    Text(attachmentName(attachment))
                        .lineLimit(1)
                    if let size = attachmentSize(attachment) {
                        Text(size)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
            } icon: {
                Image(systemName: "paperclip")
            }
            // Combine only the name + size into one element; the Download
            // button must stay a separate, actionable VoiceOver stop rather
            // than be merged into the row's static text.
            .accessibilityElement(children: .combine)
            Spacer(minLength: 8)
            // Preview in memory (no disk) for image/PDF/text; other types keep
            // only Save. Fetched + decrypted on demand, like Download.
            if AttachmentPreviewKind.of(fileName: attachmentName(attachment)) != .unsupported {
                Button("Preview", systemImage: "eye") {
                    openAttachment(attachment, preview: true)
                }
                .labelStyle(.iconOnly)
                .buttonStyle(.borderless)
                .disabled(!session.canSync || model.isWorking || attachmentRead != nil)
                .help(session.canSync ? "Preview this file" : "Connect to your account to preview")
            }
            Button("Download", systemImage: "arrow.down.circle") {
                openAttachment(attachment, preview: false)
            }
            .labelStyle(.iconOnly)
            .buttonStyle(.borderless)
            .disabled(!session.canSync || model.isWorking || attachmentRead != nil)
            .help(session.canSync ? "Download and save this file" : "Connect to your account to download")
        }
    }

    private func openAttachment(_ attachment: Attachment, preview: Bool) {
        guard attachmentRead == nil, !requiresReprompt else { return }
        let request = UUID()
        attachmentRead = request
        Task {
            defer { if attachmentRead == request { attachmentRead = nil } }
            guard let result = await model.downloadAttachment(attachment, from: item, authorization: session.authorization),
                  attachmentRead == request, !requiresReprompt else { return }
            try? model.withVaultDisclosure(authorization: session.authorization) { _ in
                if preview {
                    attachmentPreview = AttachmentPreviewPayload(fileName: result.fileName, data: result.data)
                } else {
                    attachmentExport = AttachmentExport(fileName: result.fileName,
                        document: AttachmentDocument(data: result.data, access: result.fileAccess))
                }
            }
        }
    }

    /// Attachments shown in the UI — the reserved custom-icon attachment is
    /// filtered out (it's surfaced as the icon, not a downloadable file).
    private var visibleAttachments: [Attachment] {
        (item.attachments ?? []).filter {
            session.decryptField($0.fileName, for: item) != AppModel.reservedIconFileName
        }
    }

    /// Custom fields shown in the UI — the managed `tags` field (the first
    /// text field named `tags`, surfaced as the Tags chips) is hidden; any
    /// pre-existing duplicates beyond it stay visible per the documented
    /// collision rule. Offsets are kept as row identity because duplicate
    /// fields are legal.
    private var visibleCustomFields: [(offset: Int, field: CustomField)] {
        let fields = item.customFields ?? []
        let managed = Tags.managedFieldIndex(in: fields) { session.decryptField($0, for: item) }
        return fields.enumerated()
            .filter { $0.offset != managed }
            .map { (offset: $0.offset, field: $0.element) }
    }

    private var itemHeader: some View {
        HStack(spacing: 14) {
            ItemIconView(
                item: item,
                hasCustomIcon: model.hasCustomIcon(item),
                loadIconData: { await model.iconData(for: $0) },
                iconsBaseURL: session.client?.environment.iconsBaseURL,
                size: 46
            )
            // The custom-icon affordance sits right on the icon it changes:
            // tap to set/replace, right-click (or long-press) to remove.
            .overlay(alignment: .bottomTrailing) {
                if canCustomizeIcon {
                    iconEditBadge
                }
            }
            VStack(alignment: .leading, spacing: 3) {
                Text(item.name)
                    .font(.headline)
                    .lineLimit(2)
                Text(typeName)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                if item.isOrgItem {
                    Label(
                        session.canEdit(item) ? "Shared" : "Shared (read-only)",
                        systemImage: "person.2"
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
            }
            .accessibilityElement(children: .combine)
            Spacer(minLength: 0)
        }
        .padding(.vertical, 4)
    }

    /// The pencil badge overlaid on the item icon. Tapping opens the same
    /// "Set a Custom Icon" flow the ⋯ menu used to host; its context menu
    /// offers Remove when a custom icon is already set.
    private var iconEditBadge: some View {
        Button {
            showingIconDisclosure = true
        } label: {
            // Deliberately quiet: a small, muted pencil on a frosted disc —
            // a discoverable affordance, not a call to action.
            Image(systemName: "pencil")
                .font(.system(size: 9, weight: .semibold))
                .foregroundStyle(.secondary)
                .frame(width: 16, height: 16)
                .background(.regularMaterial, in: Circle())
                .overlay(Circle().strokeBorder(.separator, lineWidth: 0.5))
        }
        .buttonStyle(.plain)
        .offset(x: 3, y: 3)
        .disabled(model.isWorking)
        .help("Set a custom icon")
        .accessibilityLabel(model.hasCustomIcon(item) ? "Change custom icon" : "Set custom icon")
        .accessibilityIdentifier("item-set-custom-icon")
        .contextMenu {
            if model.hasCustomIcon(item) {
                Button("Remove Custom Icon", systemImage: "photo.badge.arrow.down") {
                    Task { await model.removeIcon(for: item) }
                }
                .accessibilityIdentifier("item-remove-custom-icon")
            }
        }
    }

    private var typeName: String {
        switch item.type {
        case .login: "Login"
        case .secureNote: "Secure Note"
        case .card: "Card"
        case .identity: "Identity"
        case .sshKey: "SSH Key"
        case nil: "Item"
        }
    }

    /// The item's server revision as an absolute, localized date and time —
    /// e.g. "Jul 15, 2026 at 4:08 PM" — rather than a relative "yesterday",
    /// which users asked to see precisely. Nil when the vault has no revision
    /// date or it can't be parsed.
    private var lastUpdated: String? {
        guard let raw = item.revisionDate else { return nil }
        // Bitwarden's .NET backend serializes revision dates with up to seven
        // fractional-second digits, which ISO8601DateFormatter won't parse; the
        // shared parser tries with then without fractional seconds, then a
        // fraction of any length is stripped so any precision resolves.
        if let date = ISO8601Parsing.date(from: raw) {
            return date.formatted(date: .abbreviated, time: .shortened)
        }
        if let fraction = raw.range(of: #"\.\d+"#, options: .regularExpression) {
            var stripped = raw
            stripped.removeSubrange(fraction)
            if let date = ISO8601Parsing.date(from: stripped) {
                return date.formatted(date: .abbreviated, time: .shortened)
            }
        }
        return nil
    }

    /// The website as a tappable link (opening the site) plus expiring copy.
    /// A `Button` through the `openURL` action rather than a `Link`, so
    /// opening the site records a use for the Last Used sort — `Link` offers
    /// no hook.
    private func websiteRow(_ uri: String) -> some View {
        HStack {
            if let url = normalizedURL(uri) {
                Button {
                    markUsed()
                    openURL(url)
                } label: {
                    Text(uri)
                        .font(.title3)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .foregroundStyle(.tint)
                }
                .buttonStyle(.plain)
            } else {
                Text(uri).font(.title3).textSelection(.enabled)
            }
            Spacer(minLength: 8)
            Button("Copy website", systemImage: copyIcon("Website")) {
                copyField("Website", uri)
            }
            .rowActionIconStyle(help: "Copy website")
        }
    }

    /// Only web URLs become tappable links; a stored javascript:/data:/file:
    /// URI renders as plain text instead of something openable.
    private func normalizedURL(_ uri: String) -> URL? {
        let trimmed = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if let url = URL(string: trimmed), let scheme = url.scheme {
            return ["http", "https"].contains(scheme.lowercased()) ? url : nil
        }
        return URL(string: "https://" + trimmed)
    }

    private func cardExpiration(_ card: Cipher.Card) -> String? {
        let month = session.decryptField(card.expMonth, for: item)
        let year = session.decryptField(card.expYear, for: item)
        switch (month, year) {
        case (nil, nil): return nil
        case (let month?, nil): return month
        case (nil, let year?): return year
        case (let month?, let year?): return "\(month)/\(year)"
        }
    }

    private func identityRows(_ identity: Cipher.Identity) -> [(String, String)] {
        let fields: [(String, String?)] = [
            ("Title", identity.title),
            ("First Name", identity.firstName),
            ("Middle Name", identity.middleName),
            ("Last Name", identity.lastName),
            ("Company", identity.company),
            ("Email", identity.email),
            ("Phone", identity.phone),
            ("Address 1", identity.address1),
            ("Address 2", identity.address2),
            ("Address 3", identity.address3),
            ("City", identity.city),
            ("State", identity.state),
            ("Postal Code", identity.postalCode),
            ("Country", identity.country),
            ("SSN", identity.ssn),
            ("Username", identity.username),
            ("Passport Number", identity.passportNumber),
            ("License Number", identity.licenseNumber),
        ]
        return fields.compactMap { label, encrypted in
            session.decryptField(encrypted, for: item).map { (label, $0) }
        }
    }

    /// A row whose value stays ciphertext until revealed, with expiring copy.
    private func secureRow(label: String, encrypted: String?, revealed: Binding<Bool>) -> some View {
        HStack {
            // Clicking the value area copies without revealing (see
            // copyableRow for why this is a Button, not a tap gesture).
            Button {
                copyField(label, session.decryptField(encrypted, for: item))
            } label: {
                FieldColumn(label: label) {
                    if revealed.wrappedValue, let value = session.decryptField(encrypted, for: item) {
                        Text(value)
                            .monospaced()
                            // No .textSelection here: the system Copy it enables bypasses
                            // Clipboard.copyExpiring, so the value would be written with no
                            // expiry, no .localOnly, and no concealed type. Use the copy button.
                    } else {
                        Text(String(repeating: "•", count: 8))
                            .accessibilityLabel("\(label) hidden")
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            Button(
                revealed.wrappedValue ? "Hide \(label)" : "Reveal \(label)",
                systemImage: revealed.wrappedValue ? "eye.slash" : "eye"
            ) {
                toggleReveal(revealed)
            }
            .rowActionIconStyle(help: revealed.wrappedValue ? "Hide \(label)" : "Reveal \(label)")
            Button("Copy \(label)", systemImage: copyIcon(label)) {
                copyField(label, session.decryptField(encrypted, for: item))
            }
            .rowActionIconStyle(help: "Copy \(label)")
        }
    }

    private var passwordRow: some View {
        HStack {
            // Clicking the value area copies without revealing (see
            // copyableRow for why this is a Button, not a tap gesture).
            Button {
                copyField("Password", session.revealPassword(for: item))
            } label: {
                FieldColumn(label: "Password") {
                    // Decrypted only while revealed; never rendered on
                    // translucent materials.
                    if passwordRevealed, let password = session.revealPassword(for: item) {
                        Text(password)
                            .monospaced()
                            // No .textSelection here: the system Copy it enables bypasses
                            // Clipboard.copyExpiring, so the value would be written with no
                            // expiry, no .localOnly, and no concealed type. Use the copy button.
                    } else {
                        Text(String(repeating: "•", count: 8))
                            .accessibilityLabel("Password hidden")
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            Button(
                passwordRevealed ? "Hide password" : "Reveal password",
                systemImage: passwordRevealed ? "eye.slash" : "eye"
            ) {
                toggleReveal($passwordRevealed)
            }
            .rowActionIconStyle(help: passwordRevealed ? "Hide password" : "Reveal password")
            Button("Copy password", systemImage: copyIcon("Password")) {
                copyField("Password", session.revealPassword(for: item))
            }
            .rowActionIconStyle(help: "Copy password")
            // textformat.size (the small-A/big-A pair) — the .larger variant
            // renders as a lone letter "A" at row size, which reads as a
            // mystery glyph rather than "show at large type".
            Button("Large Type", systemImage: "textformat.size") {
                guard !requiresReprompt else { return }
                if (try? model.withVaultDisclosure(authorization: session.authorization, { _ in
                    guard let password = session.revealPassword(for: item) else { return false }
                    largeType = .init(title: item.name, value: password)
                    return true
                })) == true {
                    markUsed()
                }
            }
            .rowActionIconStyle(help: "Show at large size for reading or typing elsewhere")
        }
        // Attached here (not the whole detail) so the plaintext lives only as
        // long as the sheet; item-driven presentation releases it on dismiss.
        .sheet(item: $largeType) { payload in
            LargeTypeView(payload: payload, copyValue: { copyField("Password", $0) })
        }
    }

    /// "123 456" reads better than "123456" and matches authenticator apps.
    private func formattedCode(_ code: String) -> String {
        guard code.count.isMultiple(of: 2), code.count >= 6 else { return code }
        let middle = code.index(code.startIndex, offsetBy: code.count / 2)
        return "\(code[..<middle]) \(code[middle...])"
    }

    private func copyableRow(label: String, value: String) -> some View {
        HStack {
            // The label-and-value area is itself the copy control — a plain
            // Button, not `.onTapGesture`: the macOS Form's backing table
            // swallows bare tap gestures on row content, while buttons
            // receive clicks. Costs the value its text selection; the
            // expiring copy is the sanctioned path anyway.
            Button {
                copyField(label, value)
            } label: {
                FieldColumn(label: label) {
                    Text(value)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            Button("Copy \(label)", systemImage: copyIcon(label)) {
                copyField(label, value)
            }
            .rowActionIconStyle(help: "Copy \(label)")
        }
    }

    /// Expiring-copy for a field row plus the transient checkmark. Every
    /// row copy funnels through here so the click-anywhere shortcut and the
    /// explicit button behave identically — including the Last Used mark
    /// (copying any field is a use of the item).
    private func copyField(_ label: String, _ value: @autoclosure () -> String?) {
        guard !requiresReprompt, model.copyVaultValue(authorization: session.authorization, { _ in value() }) else { return }
        markUsed()
        withAnimation { copiedField = label }
        Task {
            try? await Task.sleep(for: .seconds(1.5))
            if copiedField == label {
                withAnimation { copiedField = nil }
            }
        }
    }

    private func toggleReveal(_ visible: Binding<Bool>) {
        if visible.wrappedValue {
            visible.wrappedValue = false
            return
        }
        guard !requiresReprompt else { return }
        do {
            try model.withVaultDisclosure(authorization: session.authorization) { _ in visible.wrappedValue = true }
            markUsed()
        } catch { return }
    }

    private func copyIcon(_ label: String) -> String {
        copiedField == label ? "checkmark" : "doc.on.doc"
    }
}

private extension View {
    /// Compact, subdued styling for a row's trailing copy/reveal icons so
    /// they read as secondary actions instead of competing with the content.
    /// `help` restores the button's name: `.iconOnly` drops the title from
    /// the macOS accessibility tree (Round 22 finding AX-2), so VoiceOver
    /// would otherwise announce a bare "button" — and it doubles as the
    /// hover tooltip.
    func rowActionIconStyle(help: String) -> some View {
        self
            .labelStyle(.iconOnly)
            .buttonStyle(RowActionButtonStyle())
            .imageScale(.small)
            .foregroundStyle(.secondary)
            .help(help)
            .accessibilityLabel(help)
    }
}

/// Borderless-look style whose hit target meets the 44pt HIG minimum on
/// touch platforms even though the glyph itself stays small.
private struct RowActionButtonStyle: ButtonStyle {
    #if os(iOS)
    private static let minimumTarget: CGFloat = 44
    #else
    private static let minimumTarget: CGFloat = 20
    #endif

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .frame(minWidth: Self.minimumTarget, minHeight: Self.minimumTarget)
            .contentShape(Rectangle())
            .opacity(configuration.isPressed ? 0.4 : 1)
    }
}

/// A read-only passkey row: the relying party, the account name, and when it
/// was created. Values are decrypted on demand.
private struct PasskeyDetailRow: View {
    let passkey: Fido2Credential
    let item: VaultItem
    let session: VaultSession

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "person.badge.key.fill")
                .foregroundStyle(Theme.accent)
                .font(.title3)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(relyingParty)
                if let username {
                    Text(username).font(.footnote).foregroundStyle(.secondary)
                }
                if let created {
                    Text("Created \(created)").font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .accessibilityElement(children: .combine)
    }

    private var relyingParty: String {
        decrypt(passkey.rpName) ?? decrypt(passkey.rpId) ?? "Passkey"
    }

    private var username: String? {
        decrypt(passkey.userName) ?? decrypt(passkey.userDisplayName)
    }

    private var created: String? {
        guard let stored = passkey.creationDate else { return nil }
        // Official clients store plain metadata; accept older iWarden dates
        // that were encrypted alongside credential fields.
        let raw = decrypt(stored) ?? stored
        guard let date = ISO8601Parsing.date(from: raw) else { return nil }
        return date.formatted(date: .abbreviated, time: .omitted)
    }

    private func decrypt(_ serialized: String?) -> String? {
        guard let value = session.decryptField(serialized, for: item), !value.isEmpty else { return nil }
        return value
    }
}

/// One custom field in the detail view: text fields copyable, hidden fields
/// masked with reveal + expiring copy, boolean/linked rendered read-only.
private struct CustomFieldDetailRow: View {
    let model: AppModel
    let field: CustomField
    let item: VaultItem
    let session: VaultSession

    @State private var revealed = false
    /// Flashes the copy icon to a checkmark after a copy, like the main rows.
    @State private var copied = false

    private var name: String {
        field.name.flatMap(session.decryptField) ?? "Field"
    }

    /// What a linked field mirrors, from Bitwarden's `LinkedIdType` (100 =
    /// the login's username, 101 = its password). Unknown ids keep the
    /// generic marker rather than guessing.
    private var linkedTargetName: String {
        switch field.linkedId {
        case 100: "→ Username"
        case 101: "→ Password"
        default: "(linked)"
        }
    }

    /// VoiceOver reading for the arrow — appended to, not replacing, the
    /// visible target, so the label stays consistent with what's on screen
    /// (Round 23 D.2: an override that dropped the arrow/target hid the fix
    /// from accessibility inspection and from VoiceOver's field value).
    private var linkedTargetSpoken: String? {
        switch field.linkedId {
        case 100: "Mirrors the login's username"
        case 101: "Mirrors the login's password"
        default: nil
        }
    }

    var body: some View {
        content
            // Rows are identified by position (duplicate fields are legal,
            // so content can't be the identity). If an edit changes which
            // field sits at this position, a lingering `revealed` would
            // expose the wrong field's value — drop it.
            .onChange(of: field) { revealed = false }
    }

    /// Expiring-copy plus the transient checkmark, mirroring the main
    /// detail rows (the flash lives locally; this row is its own view).
    private func copyValue() {
        guard model.copyVaultValue(authorization: session.authorization, { _ in session.decryptField(field.value, for: item) }) else { return }
        withAnimation { copied = true }
        Task {
            try? await Task.sleep(for: .seconds(1.5))
            withAnimation { copied = false }
        }
    }

    private var copyIcon: String { copied ? "checkmark" : "doc.on.doc" }

    @ViewBuilder
    private var content: some View {
        switch field.type {
        case 1: // hidden
            HStack {
                // Clicking the value area copies without revealing, same as
                // the standard rows (a Button, not a tap gesture — the
                // macOS Form's backing table swallows bare tap gestures).
                Button {
                    copyValue()
                } label: {
                    FieldColumn(label: name) {
                        if revealed, let value = session.decryptField(field.value, for: item) {
                            Text(value)
                                .monospaced()
                                // No .textSelection here: the system Copy it enables bypasses
                                // Clipboard.copyExpiring, so the value would be written with no
                                // expiry, no .localOnly, and no concealed type. Use the copy button.
                        } else {
                            Text(String(repeating: "•", count: 8))
                                .accessibilityLabel("\(name) hidden")
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                Button(
                    revealed ? "Hide \(name)" : "Reveal \(name)",
                    systemImage: revealed ? "eye.slash" : "eye"
                ) {
                    if revealed { revealed = false }
                    else { try? model.withVaultDisclosure(authorization: session.authorization) { _ in revealed = true } }
                }
                .rowActionIconStyle(help: revealed ? "Hide \(name)" : "Reveal \(name)")
                Button("Copy \(name)", systemImage: copyIcon) {
                    copyValue()
                }
                .rowActionIconStyle(help: "Copy \(name)")
            }
        case 2: // boolean
            FieldColumn(label: name) {
                Text(session.decryptField(field.value, for: item) == "true" ? "Yes" : "No")
            }
        case 3: // linked
            FieldColumn(label: name) { Text(linkedTargetName) }
                .accessibilityValue([linkedTargetName, linkedTargetSpoken].compactMap { $0 }.joined(separator: ". "))
        default: // text
            HStack {
                Button {
                    copyValue()
                } label: {
                    FieldColumn(label: name) {
                        Text(session.decryptField(field.value, for: item) ?? "")
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                Button("Copy \(name)", systemImage: copyIcon) {
                    copyValue()
                }
                .rowActionIconStyle(help: "Copy \(name)")
            }
        }
    }
}

/// A downloaded, decrypted attachment staged for the save panel. The full
/// `fileName` (with its original extension) is used as the suggested save
/// name; see the `.fileExporter` call for why the generic `.data` type keeps
/// it intact.
private struct AttachmentExport {
    let fileName: String
    let document: AttachmentDocument
}

/// Minimal write-only document so `fileExporter` can hand the decrypted
/// attachment bytes to a user-chosen location.
struct AttachmentDocument: FileDocument {
    static let readableContentTypes: [UTType] = [.data]

    private let data: Data
    private let access: VaultFileAccess?

    init(data: Data, access: VaultFileAccess) {
        self.data = data
        self.access = access
    }

    init(configuration: ReadConfiguration) throws {
        data = configuration.file.regularFileContents ?? Data()
        access = nil
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        try access?.makeFileWrapper(data: data) ?? FileWrapper(regularFileWithContents: data)
    }
}
