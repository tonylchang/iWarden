import SwiftUI
import WardenAPI
import WardenCrypto
import WardenVault

/// Persisted preferences for prefilling a new item. Shared with SettingsView.
enum NewItemDefaults {
    static let usernameKey = "newItem.defaultUsername"
    static let generatePasswordKey = "newItem.generatePassword"
}

/// Add/edit form for Login and Secure Note items. Field plaintext exists
/// only in this view's state; encryption happens in the model on save.
struct ItemEditorView: View {
    let model: AppModel
    let session: VaultSession
    let editingItem: VaultItem?
    /// Whether this new item was seeded from a template (so it starts fresh
    /// rather than restoring an unsaved draft).
    private let isTemplateSeeded: Bool

    @Environment(\.dismiss) private var dismiss
    @State private var draft: ItemDraft
    @State private var showPassword = false
    @State private var showingGenerator = false
    /// Why the pasted SSH private key doesn't parse (UX-23); blocks Save.
    @State private var sshKeyError: String?
    @State private var savingTemplate = false
    @State private var templateName = ""
    /// Set once the item is saved, so dismissal doesn't stash a draft for
    /// work that's already committed.
    @State private var committed = false

    /// Key under which this editor's unsaved draft is stashed in memory.
    private var draftKey: String { editingItem?.id ?? "new" }
    /// Prefill a new item's username/password once, from the saved defaults.
    @State private var didPrefill = false
    @AppStorage(NewItemDefaults.usernameKey) private var defaultUsername = ""
    @AppStorage(NewItemDefaults.generatePasswordKey) private var generatePasswordForNewLogins = true
    /// For a new item, the organization it should belong to (nil = personal),
    /// and the collections to file it into. Only offered when creating.
    @State private var ownerOrganizationId: String?
    @State private var collectionIds: Set<String> = []

    /// `initialDraft` seeds a *new* item (e.g. from a template); ignored when
    /// editing an existing item. `initialOrganizationId`/`initialCollectionIds`
    /// seed the Ownership selection from the caller's context — the active
    /// sidebar org collection (UX-06) — also new-items-only. A context this
    /// session cannot write to is ignored, falling back to the personal vault.
    init(
        model: AppModel, session: VaultSession, editingItem: VaultItem? = nil,
        initialDraft: ItemDraft? = nil,
        initialOrganizationId: String? = nil, initialCollectionIds: Set<String> = []
    ) {
        self.model = model
        self.session = session
        self.editingItem = editingItem
        self.isTemplateSeeded = editingItem == nil && initialDraft != nil
        let base = editingItem.map { ItemDraft.from($0, session: session) } ?? initialDraft ?? ItemDraft()
        self._draft = State(initialValue: base)
        // canSync mirrors the Ownership section's visibility: never seed a
        // shared-item selection the user couldn't see (or change).
        if editingItem == nil, session.canSync, let orgId = initialOrganizationId,
           let entry = session.writableOrganizations.first(where: { $0.organization.id == orgId }) {
            self._ownerOrganizationId = State(initialValue: orgId)
            let writableIds = Set(entry.collections.map(\.id))
            self._collectionIds = State(initialValue: initialCollectionIds.intersection(writableIds))
        }
    }

    private var canSave: Bool {
        guard !model.isWorking,
              !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
        // Creating into an organization requires at least one collection.
        if ownerOrganizationId != nil, collectionIds.isEmpty { return false }
        // A new SSH item must hold a valid key — generated or pasted (UX-23).
        // Editing an existing one never touches key material, so no gate there.
        if editingItem == nil, draft.type == .sshKey,
           sshKeyError != nil || !draft.sshKey.hasKey { return false }
        return true
    }

    /// The writable collections of the chosen organization, empty when the
    /// item is personal.
    private var ownerCollections: [VaultCollection] {
        session.writableOrganizations.first { $0.organization.id == ownerOrganizationId }?.collections ?? []
    }

    /// Known-tag completions for the token being typed, from the session's
    /// in-memory tag index.
    private var tagSuggestions: [String] {
        Tags.suggestions(forText: draft.tagsText, from: Tags.allTags(in: session.items))
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    if editingItem == nil {
                        Picker("Type", selection: $draft.type) {
                            Text("Login").tag(CipherType.login)
                            Text("Secure Note").tag(CipherType.secureNote)
                            Text("Card").tag(CipherType.card)
                            Text("Identity").tag(CipherType.identity)
                            Text("SSH Key").tag(CipherType.sshKey)
                        }
                    }
                    TextField("Name", text: $draft.name)
                    Picker("Folder", selection: $draft.folderId) {
                        Text("None").tag(String?.none)
                        ForEach(session.folders) { folder in
                            Text(folder.name).tag(String?.some(folder.id))
                        }
                    }
                    Toggle("Favorite", isOn: $draft.favorite)
                    Toggle("Require master password re-prompt", isOn: $draft.reprompt)
                } footer: {
                    if let message = model.editorError {
                        Text(message).foregroundStyle(.red)
                    } else if draft.reprompt {
                        Text("iWarden will ask you to re-authenticate before revealing or filling this item.")
                    }
                }

                // Ownership is chosen only at creation. A new item can belong
                // to the personal vault or an organization the user can write
                // to; org items must land in at least one collection.
                if editingItem == nil, session.canSync, !session.writableOrganizations.isEmpty {
                    Section {
                        Picker("Owner", selection: $ownerOrganizationId) {
                            Text("My Vault").tag(String?.none)
                            ForEach(session.writableOrganizations, id: \.organization.id) { entry in
                                Text(entry.organization.name).tag(Optional(entry.organization.id))
                            }
                        }
                        .onChange(of: ownerOrganizationId) { _, _ in collectionIds = [] }
                    } header: {
                        Text("Ownership")
                    } footer: {
                        if ownerOrganizationId != nil {
                            Text("Shared items belong to the organization and can be seen by everyone with access to the selected collections.")
                        }
                    }
                    if ownerOrganizationId != nil {
                        Section {
                            ForEach(ownerCollections) { collection in
                                let isSelected = collectionIds.contains(collection.id)
                                Button {
                                    if isSelected {
                                        collectionIds.remove(collection.id)
                                    } else {
                                        collectionIds.insert(collection.id)
                                    }
                                } label: {
                                    HStack {
                                        Text(collection.name).foregroundStyle(.primary)
                                        Spacer()
                                        if isSelected {
                                            Image(systemName: "checkmark")
                                                .foregroundStyle(.tint)
                                                .accessibilityHidden(true)
                                        }
                                    }
                                }
                                // VoiceOver conveys membership as a trait, since
                                // the checkmark is the only visual cue.
                                .accessibilityAddTraits(isSelected ? .isSelected : [])
                            }
                        } header: {
                            Text("Collections")
                        } footer: {
                            Text("Choose at least one collection to file the item into.")
                        }
                    }
                }

                if draft.type == .login {
                    Section {
                        TextField("Username", text: $draft.username)
                            .fieldRole(.username)
                        HStack {
                            Group {
                                if showPassword {
                                    TextField("Password", text: $draft.password)
                                        .font(.body.monospaced())
                                } else {
                                    SecureField("Password", text: $draft.password)
                                }
                            }
                            .fieldRole(.plain)
                            Button(
                                showPassword ? "Hide password" : "Show password",
                                systemImage: showPassword ? "eye.slash" : "eye"
                            ) {
                                showPassword.toggle()
                            }
                            .labelStyle(.iconOnly)
                            .buttonStyle(.borderless)
                        }
                        // Live strength readout (UX-24): surface a weak choice
                        // at entry time instead of in the Security Report later.
                        if !draft.password.isEmpty {
                            PasswordStrengthRow(rating: PasswordStrength.rating(draft.password))
                        }
                        Button("Generate Password", systemImage: "dice") {
                            showingGenerator = true
                        }
                        if draft.totpUnreadable {
                            LabeledContent("Authenticator Key", value: "(preserved)")
                        } else {
                            TextField("Authenticator Key", text: $draft.totp)
                                .fieldRole(.plain)
                        }
                    } header: {
                        Text("Credentials")
                    } footer: {
                        Text("The authenticator key generates verification codes. Enter a TOTP secret or an otpauth:// URI, or leave it blank if unused.")
                    }

                    Section {
                        ForEach($draft.uris) { $uri in
                            HStack {
                                if uri.preserved != nil {
                                    LabeledContent("Website", value: "(preserved)")
                                } else {
                                    URIEditorRow(uri: $uri)
                                }
                                RemoveRowButton(label: "Remove Website") {
                                    draft.uris.removeAll { $0.id == uri.id }
                                }
                            }
                        }
                        .onDelete { draft.uris.remove(atOffsets: $0) }

                        Button("Add Website", systemImage: "plus.circle") {
                            draft.uris.append(.init())
                        }
                    } header: {
                        Text("Websites")
                    } footer: {
                        Text("Match detection controls when AutoFill offers this login.")
                    }
                }

                if draft.type == .card {
                    Section("Card") {
                        TextField("Cardholder Name", text: $draft.card.cardholderName)
                            .fieldRole(.personName)
                        TextField("Brand", text: $draft.card.brand)
                        TextField("Number", text: $draft.card.number)
                            .fieldRole(.creditCard)
                        HStack {
                            TextField("Month (MM)", text: $draft.card.expMonth)
                                .fieldRole(.number)
                            Divider()
                            TextField("Year (YYYY)", text: $draft.card.expYear)
                                .fieldRole(.number)
                        }
                        MaskedSecretField(label: "Security Code", text: $draft.card.code, role: .number)
                    }
                }

                if draft.type == .identity {
                    Section("Name") {
                        TextField("Title", text: $draft.identity.title)
                        TextField("First Name", text: $draft.identity.firstName)
                            .fieldRole(.givenName)
                        TextField("Middle Name", text: $draft.identity.middleName)
                            .fieldRole(.middleName)
                        TextField("Last Name", text: $draft.identity.lastName)
                            .fieldRole(.familyName)
                    }
                    Section("Contact") {
                        TextField("Email", text: $draft.identity.email)
                            .fieldRole(.email)
                        TextField("Phone", text: $draft.identity.phone)
                            .fieldRole(.phone)
                        TextField("Company", text: $draft.identity.company)
                            .fieldRole(.organization)
                    }
                    Section("Address") {
                        TextField("Address 1", text: $draft.identity.address1)
                            .fieldRole(.street1)
                        TextField("Address 2", text: $draft.identity.address2)
                            .fieldRole(.street2)
                        TextField("Address 3", text: $draft.identity.address3)
                        TextField("City", text: $draft.identity.city)
                            .fieldRole(.city)
                        TextField("State / Province", text: $draft.identity.state)
                            .fieldRole(.state)
                        TextField("Postal Code", text: $draft.identity.postalCode)
                            .fieldRole(.postalCode)
                        TextField("Country", text: $draft.identity.country)
                            .fieldRole(.country)
                    }
                    Section("Identification") {
                        MaskedSecretField(label: "Social Security Number", text: $draft.identity.ssn)
                        TextField("Username", text: $draft.identity.username)
                            .fieldRole(.plain)
                        TextField("Passport Number", text: $draft.identity.passportNumber)
                        TextField("License Number", text: $draft.identity.licenseNumber)
                    }
                }

                // SSH key material is authored only at creation (UX-23):
                // generate in-app or import by pasting an OpenSSH private key.
                // Editing an existing SSH item edits metadata only — its stored
                // payload echoes back verbatim on save (see VaultService).
                if draft.type == .sshKey, editingItem == nil {
                    Section {
                        Button("Generate Ed25519 Key", systemImage: "dice") {
                            draft.sshKey.privateKey = SshKeyGenerator.ed25519().privateKeyPEM
                            // onChange re-derives the public key + fingerprint.
                        }
                        SshPrivateKeyField(text: $draft.sshKey.privateKey)
                        if draft.sshKey.hasKey {
                            sshDerivedRow(label: "Public Key", value: draft.sshKey.publicKey)
                            sshDerivedRow(label: "Fingerprint", value: draft.sshKey.fingerprint)
                        }
                    } header: {
                        Text("SSH Key")
                    } footer: {
                        if let sshKeyError {
                            Text(sshKeyError).foregroundStyle(.red)
                        } else if draft.sshKey.hasKey {
                            Text("The public key and fingerprint are derived from the private key.")
                        } else {
                            Text("Generate a new key, or paste an existing OpenSSH private key (unencrypted) to import it.")
                        }
                    }
                }

                Section {
                    ForEach($draft.customFields) { $field in
                        HStack {
                            if let preserved = field.preserved {
                                // Boolean/linked/undecryptable fields round-trip
                                // untouched; deletable but not editable here.
                                LabeledContent(
                                    preservedLabel(preserved),
                                    value: "(preserved)"
                                )
                            } else {
                                CustomFieldEditorRow(field: $field)
                            }
                            RemoveRowButton(label: "Remove Field") {
                                draft.customFields.removeAll { $0.id == field.id }
                            }
                        }
                    }
                    .onDelete { draft.customFields.remove(atOffsets: $0) }

                    Menu {
                        Button("Text Field", systemImage: "textformat") {
                            draft.customFields.append(.init(kind: .text))
                        }
                        Button("Hidden Field", systemImage: "eye.slash") {
                            draft.customFields.append(.init(kind: .hidden))
                        }
                    } label: {
                        Label("Add Field", systemImage: "plus.circle")
                    }
                } header: {
                    Text("Custom Fields")
                } footer: {
                    Text("Hidden fields are masked like passwords.")
                }

                Section {
                    TextField("finance, work, …", text: $draft.tagsText)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                    if !tagSuggestions.isEmpty {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 6) {
                                ForEach(tagSuggestions, id: \.self) { suggestion in
                                    Button(suggestion) {
                                        draft.tagsText = Tags.applyingSuggestion(suggestion, toText: draft.tagsText)
                                    }
                                    .font(.footnote)
                                    .buttonStyle(.bordered)
                                    .buttonBorderShape(.capsule)
                                }
                            }
                        }
                    }
                } header: {
                    Text("Tags")
                } footer: {
                    Text("Separate with commas. Tags sync as a custom field named \"tags\".")
                }

                Section("Notes") {
                    TextField("Notes", text: $draft.notes, axis: .vertical)
                        .lineLimit(3...8)
                }

                #if os(macOS)
                // A visible in-form action — a macOS `.secondaryAction` toolbar
                // item hides in a hard-to-find overflow (Round 15 A.7). iOS
                // puts this in the nav bar's More menu instead (UX-25).
                Section {
                    Button("Save as Template…") {
                        templateName = ""
                        savingTemplate = true
                    }
                } footer: {
                    Text("Reuse this item's structure (type, folder, and custom-field names) for new items.")
                }
                #endif
            }
            .harborScreen()
            .harborSectionSpacing()
            .sheetTitle(editingItem == nil ? "New Item" : "Edit Item")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .keyboardShortcut(.cancelAction)
                }
                #if os(iOS)
                // Niche action, so not a form row here (UX-25): it folds into
                // the nav bar's More (ellipsis) menu next to Save.
                ToolbarItem(placement: .secondaryAction) {
                    Button("Save as Template…") {
                        templateName = ""
                        savingTemplate = true
                    }
                }
                #endif
                ToolbarItem(placement: .confirmationAction) {
                    // UX-39: ⏎ saves. Safe with the multi-line Notes field —
                    // a vertical-axis TextField submits on plain Return
                    // (Option-Return inserts the newline), so no typing is
                    // stolen.
                    Button("Save") { Task { await save() } }
                        .keyboardShortcut(.defaultAction)
                        .disabled(!canSave)
                }
            }
            .alert("Save as Template", isPresented: $savingTemplate) {
                TextField("Template name", text: $templateName)
                Button("Save") { model.saveTemplate(named: templateName, from: draft) }
                    .disabled(templateName.trimmingCharacters(in: .whitespaces).isEmpty)
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Saves this item's structure (type, folder, custom-field names, and flags) as a reusable template. No passwords or other values are stored.")
            }
            .interactiveDismissDisabled(model.isWorking)
            .sheet(isPresented: $showingGenerator) {
                GeneratorView { generated in
                    draft.password = generated
                    showPassword = true
                }
                .formStyle(.grouped)
            }
        }
        .onChange(of: draft.sshKey.privateKey) { _, newValue in
            // Derive (or clear) the public key + fingerprint from whatever is
            // in the private-key field. applyPrivateKey canonicalizes the PEM
            // in place; the re-fired onChange is then a no-op.
            sshKeyError = draft.sshKey.applyPrivateKey(newValue)
        }
        .onAppear {
            model.editorError = nil
            // Restore an unsaved draft (navigated-away work) for this item;
            // a template-seeded new item (initialDraft) starts fresh instead.
            if !isTemplateSeeded, let pending = model.pendingItemDrafts[draftKey] {
                draft = pending
                didPrefill = true
                // Revalidate restored SSH material so the error state (and the
                // Save gate) match the stashed text.
                if editingItem == nil, draft.type == .sshKey, !draft.sshKey.privateKey.isEmpty {
                    sshKeyError = draft.sshKey.applyPrivateKey(draft.sshKey.privateKey)
                }
            }
            prefillNewItemDefaults()
        }
        .onDisappear {
            // Stash in-progress work on a non-save dismissal (Cancel / swipe);
            // clear it once saved. New items only stash when non-empty.
            if committed {
                model.pendingItemDrafts[draftKey] = nil
            } else if editingItem != nil || draft.hasContent {
                model.pendingItemDrafts[draftKey] = draft
            }
        }
    }

    /// Prefills a brand-new item's username (from the saved default) and, for a
    /// login, a freshly generated password. Runs once, and only for empty
    /// fields, so it never clobbers what the user has typed.
    private func prefillNewItemDefaults() {
        guard !didPrefill, editingItem == nil else { return }
        didPrefill = true
        if draft.username.isEmpty, !defaultUsername.isEmpty {
            draft.username = defaultUsername
        }
        if generatePasswordForNewLogins, draft.type == .login, draft.password.isEmpty,
           let generated = try? PasswordGenerator.password(options: .init()) {
            draft.password = generated
        }
    }

    private func save() async {
        let saved: Bool
        if let editingItem {
            saved = await model.updateItem(editingItem, draft: draft)
        } else if let ownerOrganizationId {
            saved = await model.createItem(
                draft, inOrganization: ownerOrganizationId, collectionIds: Array(collectionIds)
            )
        } else {
            saved = await model.createItem(draft)
        }
        if saved {
            committed = true
            dismiss()
        }
    }

    /// A stable, non-secret label for a field the editor carries verbatim.
    private func preservedLabel(_ field: CustomField) -> String {
        switch field.type {
        case 2: "Boolean field"
        case 3: "Linked field"
        default: "Field"
        }
    }

    /// A read-only derived SSH value (public key / fingerprint): monospaced,
    /// selectable, with an expiring copy — mirroring the detail view's rows.
    private func sshDerivedRow(label: String, value: String) -> some View {
        HStack {
            LabeledContent(label) {
                Text(value)
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
                    .lineLimit(2)
                    .truncationMode(.middle)
            }
            Button("Copy \(label)", systemImage: "doc.on.doc") {
                Clipboard.copyExpiring(value)
            }
            .labelStyle(.iconOnly)
            .buttonStyle(.borderless)
        }
    }
}

/// A masked secret with a reveal toggle — the login password field's
/// SecureField/TextField-swap + eye-button treatment, for the other secrets
/// the editor holds: the card security code and the identity SSN (UX-22).
private struct MaskedSecretField: View {
    let label: String
    @Binding var text: String
    var role: FieldRole = .plain
    @State private var revealed = false

    var body: some View {
        HStack {
            Group {
                if revealed {
                    TextField(label, text: $text)
                        .font(.body.monospaced())
                } else {
                    SecureField(label, text: $text)
                }
            }
            .fieldRole(role)
            Button(
                revealed ? "Hide \(label)" : "Show \(label)",
                systemImage: revealed ? "eye.slash" : "eye"
            ) {
                revealed.toggle()
            }
            .labelStyle(.iconOnly)
            .buttonStyle(.borderless)
        }
    }
}

/// The SSH private key for a new item (UX-23): masked by default with the
/// editor's usual reveal toggle. Hidden, it's a single-line SecureField that
/// accepts a paste (the model repairs the whitespace mangling a one-line field
/// inflicts on a PEM); revealed, it's a multi-line monospaced editor.
private struct SshPrivateKeyField: View {
    @Binding var text: String
    @State private var revealed = false

    var body: some View {
        HStack {
            Group {
                if revealed {
                    TextField("Private Key", text: $text, axis: .vertical)
                        .font(.caption.monospaced())
                        .lineLimit(3...10)
                } else {
                    SecureField("Private Key", text: $text)
                }
            }
            .fieldRole(.plain)
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            #endif
            Button(
                revealed ? "Hide private key" : "Show private key",
                systemImage: revealed ? "eye.slash" : "eye"
            ) {
                revealed.toggle()
            }
            .labelStyle(.iconOnly)
            .buttonStyle(.borderless)
        }
    }
}

/// A compact strength bar + label for the login password (UX-24). Mirrors
/// Create Account's master-password row, which is private to that view.
private struct PasswordStrengthRow: View {
    let rating: PasswordStrength.Rating

    var body: some View {
        HStack(spacing: 8) {
            GeometryReader { geo in
                Capsule()
                    .fill(color.opacity(0.25))
                    .overlay(alignment: .leading) {
                        Capsule().fill(color).frame(width: geo.size.width * fraction)
                    }
            }
            .frame(height: 6)
            .accessibilityHidden(true) // decorative; the label below speaks the rating
            Text(label)
                .font(.caption)
                .foregroundStyle(color)
                .accessibilityLabel("Password strength: \(label)")
        }
    }

    private var fraction: Double { Double(rating.rawValue + 1) / 5.0 }

    private var label: String {
        switch rating {
        case .veryWeak: "Very weak"
        case .weak: "Weak"
        case .fair: "Fair"
        case .strong: "Strong"
        case .veryStrong: "Very strong"
        }
    }

    private var color: Color {
        switch rating {
        case .veryWeak, .weak: .red
        case .fair: .orange
        case .strong, .veryStrong: .green
        }
    }
}

/// Explicit per-row removal for the editor's growable lists. Swipe-to-delete
/// still works on iOS, but macOS form rows have no swipe gesture — without
/// this there was no way to remove a website or custom field on the Mac.
private struct RemoveRowButton: View {
    let label: String
    let action: () -> Void

    var body: some View {
        Button(label, systemImage: "minus.circle.fill", role: .destructive, action: action)
            .labelStyle(.iconOnly)
            .buttonStyle(.borderless)
            .foregroundStyle(.red)
    }
}

/// One editable login URI: the address plus a Bitwarden match-type picker.
private struct URIEditorRow: View {
    @Binding var uri: ItemDraft.URIDraft

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            // Label and prompt are separate so macOS doesn't render the
            // URL example as the field's leading label.
            TextField("Website", text: $uri.uri, prompt: Text("https://example.com"))
                .labelsHidden()
                .fieldRole(.url)
            Picker("Match detection", selection: $uri.match) {
                Text("Default").tag(URIMatchType?.none)
                ForEach(URIMatchType.allEditableCases, id: \.rawValue) { type in
                    Text(type.label).tag(URIMatchType?.some(type))
                }
            }
            .pickerStyle(.menu)
            .font(.footnote)
        }
    }
}

private extension URIMatchType {
    /// The match types offered in the editor, in Bitwarden's order.
    static var allEditableCases: [URIMatchType] {
        [.domain, .host, .startsWith, .exact, .regex, .never]
    }

    var label: String {
        switch self {
        case .domain: "Base domain"
        case .host: "Host"
        case .startsWith: "Starts with"
        case .exact: "Exact"
        case .regex: "Regular expression"
        case .never: "Never"
        }
    }
}

/// Name + value for one editable custom field; hidden values get the same
/// mask/reveal treatment as passwords.
private struct CustomFieldEditorRow: View {
    @Binding var field: ItemDraft.CustomFieldDraft
    @State private var revealed = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            // Explicit prompts: on macOS a TextField's title renders as the
            // row's leading label, leaving the borderless field visually
            // empty — with no prompt the row reads as dead captions with
            // nowhere to type (the LoginView Server URL trap; user-reported
            // post-Round 23).
            TextField("Field name", text: $field.name, prompt: Text("Field name"))
                .labelsHidden()
                .font(.footnote)
                .fieldRole(.plain)
            HStack {
                Group {
                    if field.kind == .hidden && !revealed {
                        SecureField("Value", text: $field.value, prompt: Text("Value"))
                    } else {
                        TextField("Value", text: $field.value, prompt: Text("Value"))
                            .font(field.kind == .hidden ? .body.monospaced() : .body)
                    }
                }
                .labelsHidden()
                .fieldRole(.plain)
                if field.kind == .hidden {
                    Button(
                        revealed ? "Hide value" : "Show value",
                        systemImage: revealed ? "eye.slash" : "eye"
                    ) {
                        revealed.toggle()
                    }
                    .labelStyle(.iconOnly)
                    .buttonStyle(.borderless)
                }
            }
        }
    }
}
