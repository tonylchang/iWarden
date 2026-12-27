import SwiftUI
import WardenPasskey
import WardenSecurity
import WardenVault

struct SettingsView: View {
    @Bindable var model: AppModel
    let session: VaultSession
    /// True when hosted directly in the compact-width tab bar, where there is
    /// nothing to dismiss — suppresses the Done button.
    var isTabHosted = false

    @Environment(\.dismiss) private var dismiss
    @State private var settingPin = false
    @State private var confirmingSignOut = false
    @State private var rotatingKey = false
    @State private var loggingOutSessions = false
    @State private var deletingAccount = false
    @State private var fingerprint: [String]?
    @AppStorage(WebsiteIcons.showKey, store: WebsiteIcons.defaults) private var showWebsiteIcons = true
    @AppStorage(NewItemDefaults.usernameKey) private var defaultUsername = ""
    @AppStorage(NewItemDefaults.generatePasswordKey) private var generatePasswordForNewLogins = true
    @AppStorage(PasskeySettings.algorithmKey, store: PasskeySettings.defaults)
    private var passkeyAlgorithmRaw = PasskeyAlgorithm.es256.rawValue
    #if os(iOS)
    // UX-04: the System/Light/Dark choice lives here on iOS (a set-once
    // preference, not a daily action); macOS keeps its bottom-right control.
    @AppStorage(AppAppearance.storageKey) private var appearance: AppAppearance = .system
    #endif
    @AppStorage(AccentChoice.storageKey) private var accent: AccentChoice = .default

    /// Selected category for the sidebar layout (macOS / regular-width iPad).
    @State private var category: SettingsCategory? = .general
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    var body: some View {
        layout
            .task { fingerprint = model.accountFingerprint() }
            .onAppear { model.quickUnlockError = nil }
            .sheet(isPresented: $settingPin) {
                SetPinSheet(model: model).formStyle(.grouped)
            }
            .sheet(isPresented: $loggingOutSessions) {
                LogOutSessionsSheet(model: model).formStyle(.grouped)
            }
            .sheet(isPresented: $rotatingKey) {
                RotateKeySheet(model: model).formStyle(.grouped)
            }
            .sheet(isPresented: $deletingAccount) {
                DeleteAccountSheet(model: model).formStyle(.grouped)
            }
            .confirmationDialog(
                "Remove the cached vault from this device?",
                isPresented: $confirmingSignOut,
                titleVisibility: .visible
            ) {
                Button("Sign Out", role: .destructive) {
                    dismiss()
                    // Removes this account and switches to another if present.
                    model.signOutActiveAccount()
                }
            } message: {
                Text(model.signOutWarning)
            }
    }

    /// iPhone (compact) keeps the single scrolling list — the iOS convention.
    /// macOS and regular-width iPad get a category sidebar + detail, so a
    /// setting is a click away instead of a scroll away.
    @ViewBuilder
    private var layout: some View {
        #if os(macOS)
        splitBody
        #else
        if horizontalSizeClass == .regular {
            splitBody
        } else {
            stackBody
        }
        #endif
    }

    private var stackBody: some View {
        NavigationStack {
            Form {
                // Matches the sidebar category order (General → Account →
                // Appearance → Data → About); General leads with security.
                securitySection
                newItemsSection
                vaultSection
                accountSection
                fingerprintSection
                appearanceSection
                dataSection
                aboutSection
            }
            .harborScreen()
            .harborSectionSpacing()
            .navigationTitle("Settings")
            .inlineNavigationTitle()
            .toolbar { doneToolbar }
        }
    }

    private var splitBody: some View {
        NavigationSplitView {
            List(selection: $category) {
                ForEach(SettingsCategory.allCases) { cat in
                    Label(cat.label, systemImage: cat.systemImage).tag(cat)
                        .accentSidebarSelection(category == cat, accent.color)
                }
            }
            .navigationTitle("Settings")
            #if os(macOS)
            .navigationSplitViewColumnWidth(min: 170, ideal: 195, max: 240)
            #endif
        } detail: {
            NavigationStack {
                Form {
                    categoryContent
                }
                .harborScreen()
                .harborSectionSpacing()
                .navigationTitle((category ?? .general).label)
                .inlineNavigationTitle()
                .toolbar { doneToolbar }
                #if os(macOS)
                // Let the title bar blend into the Harbor ground instead of
                // reading as a thick white strip above the content.
                .toolbarBackground(.hidden, for: .windowToolbar)
                #endif
            }
        }
        #if os(macOS)
        .frame(minWidth: 680, idealWidth: 740, minHeight: 470, idealHeight: 540)
        #endif
    }

    /// The sections shown for the selected sidebar category.
    @ViewBuilder
    private var categoryContent: some View {
        switch category ?? .general {
        case .general:
            // Security options → New Items → Folders → SSH Agent.
            securitySection
            newItemsSection
            vaultSection
            #if os(macOS)
            if model.localAgentSocketsAvailable {
                sshAgentSection
                cliSection
            }
            #endif
        case .appearance:
            appearanceSection
        case .account:
            accountSection
            fingerprintSection
        case .data:
            dataSection
        case .about:
            aboutSection
        }
    }

    @ToolbarContentBuilder
    private var doneToolbar: some ToolbarContent {
        if !isTabHosted {
            // .confirmationAction puts Done in the sheet's bottom action bar on
            // macOS — matching every other in-app sheet (generator, editors) so
            // Settings doesn't read as the odd one out. On iOS it lands in the
            // top-right nav bar, the platform convention there.
            ToolbarItem(placement: .confirmationAction) {
                // UX-39: Done only dismisses, so it takes Escape.
                Button("Done") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }
        }
    }

    // MARK: - Sections

    @ViewBuilder
    private var securitySection: some View {
        Section {
            if model.biometricsAvailable {
                Toggle(
                    "Unlock with \(model.biometryLabel)",
                    isOn: Binding(
                        get: { model.isBiometricUnlockEnabled },
                        set: { $0 ? model.enableBiometricUnlock() : model.disableBiometricUnlock() }
                    )
                )
            }
            Toggle(
                "Unlock with PIN",
                isOn: Binding(
                    get: { model.isPinUnlockEnabled },
                    set: { $0 ? (settingPin = true) : model.removePin() }
                )
            )
            Picker("Auto-lock", selection: $model.vaultTimeout) {
                ForEach(VaultTimeout.allCases) { timeout in
                    Text(timeout.label).tag(timeout)
                }
            }
            Picker("On timeout", selection: $model.vaultTimeoutAction) {
                ForEach(VaultTimeoutAction.allCases) { action in
                    Text(action.label).tag(action)
                }
            }
        } header: {
            Text("Security")
        } footer: {
            if let message = model.quickUnlockError {
                Text(message).foregroundStyle(.red)
            } else {
                Text(Self.autoLockFooter)
            }
        }
    }

    @ViewBuilder
    private var appearanceSection: some View {
        Section {
            #if os(iOS)
            Picker("Appearance", selection: $appearance) {
                ForEach(AppAppearance.allCases) { choice in
                    Text(choice.label).tag(choice)
                }
            }
            .pickerStyle(.segmented)
            #endif
            AccentSwatchRow(selection: $accent)
                .onChange(of: accent) { AppIconSelection.apply(accent) }
            Toggle("Show Website Icons", isOn: $showWebsiteIcons)
        } header: {
            Text("Appearance")
        } footer: {
            Text(Self.appearanceFooter)
        }
    }

    @ViewBuilder
    private var newItemsSection: some View {
        Section {
            TextField("Default username", text: $defaultUsername)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
            Toggle("Generate a password for new logins", isOn: $generatePasswordForNewLogins)
            Picker("Passkey algorithm", selection: $passkeyAlgorithmRaw) {
                Text("P-256 (ES256)").tag(PasskeyAlgorithm.es256.rawValue)
                Text("Ed25519 (EdDSA)").tag(PasskeyAlgorithm.edDSA.rawValue)
            }
            .pickerStyle(.automatic)
            if !model.itemTemplates.isEmpty {
                NavigationLink("Item Templates (\(model.itemTemplates.count))") {
                    ManageTemplatesView(model: model)
                }
            }
        } header: {
            Text("New Items")
        } footer: {
            Text("A new login is prefilled with this username (e.g. your email) and, when enabled, a freshly generated password. You can change either before saving. Passkey algorithm sets the key type for new passkeys. P-256 is the default and works in every Bitwarden app. Ed25519 passkeys work only in iWarden: other Bitwarden apps can't sign in with them, and system credential exchange exports skip them. If a website doesn't offer the type you choose, iWarden uses the other one, and tells you before saving an Ed25519 passkey you didn't choose.")
        }
    }

    @ViewBuilder
    private var vaultSection: some View {
        if session.canSync {
            Section("Vault") {
                NavigationLink("Folders") {
                    FoldersView(model: model)
                }
            }
        }
    }

    @ViewBuilder
    private var dataSection: some View {
        // Shown even while offline: Import/Export explain that a connection is
        // needed rather than the whole section vanishing.
        Section("Data") {
            NavigationLink("Import") {
                ImportView(model: model, session: session)
            }
            NavigationLink("Export Vault") {
                ExportView(model: model, session: session)
            }
            NavigationLink("Transfer to Another App") {
                CredentialExportView(session: session, transfer: model.credentialExport)
            }
        }
    }

    @ViewBuilder
    private var accountSection: some View {
        Section("Account") {
            LabeledContent("Email", value: session.email)
            if model.knownAccounts.count > 1 {
                AccountSwitcherMenu(model: model, currentEmail: "Switch Account")
            } else {
                Button("Add Account", systemImage: "plus") { dismiss(); model.addAccount() }
            }
            if session.canSync {
                NavigationLink("Emergency Access") {
                    EmergencyAccessView(model: model, session: session)
                }
                NavigationLink("Devices") {
                    DevicesView(model: model)
                }
                Button("Rotate Encryption Key…") { rotatingKey = true }
                    .accessibilityIdentifier("settings-rotate-encryption-key")
                Button("Log Out All Sessions…") { loggingOutSessions = true }
                    .accessibilityIdentifier("settings-log-out-all-sessions")
            }
            Button("Sign Out…", role: .destructive) { confirmingSignOut = true }
                .accessibilityIdentifier("settings-sign-out")
            // Server-side account deletion (App Store 5.1.1(v)); online-only.
            if session.canSync {
                Button("Delete Account…", role: .destructive) { deletingAccount = true }
                    .accessibilityIdentifier("settings-delete-account")
            }
        }
    }

    @ViewBuilder
    private var fingerprintSection: some View {
        if let fingerprint, !fingerprint.isEmpty {
            Section {
                HStack {
                    Text(fingerprint.joined(separator: "-"))
                        .font(.footnote.monospaced())
                        .textSelection(.enabled)
                        .lineLimit(2)
                        .minimumScaleFactor(0.7)
                        // Read word-by-word for out-loud comparison, rather
                        // than as one hyphenated token.
                        .accessibilityLabel("Fingerprint phrase")
                        .accessibilityValue(fingerprint.joined(separator: ", "))
                    Spacer(minLength: 8)
                    Button("Copy", systemImage: "doc.on.doc") {
                        Clipboard.copyExpiring(fingerprint.joined(separator: "-"))
                    }
                    .labelStyle(.iconOnly)
                    .buttonStyle(.borderless)
                    .help("Copy the fingerprint phrase")
                }
            } header: {
                Text("Fingerprint Phrase")
            } footer: {
                Text("Compare this with another signed-in client (or your Bitwarden account's fingerprint phrase). A match confirms both hold the same account keys. It's derived from your public key and reveals no secret.")
            }
        }
    }

    @ViewBuilder
    private var aboutSection: some View {
        // UX-31: the first thing support or a bug report needs.
        Section("About") {
            LabeledContent("Version", value: Self.versionString)
                .monospacedDigit()
        }
    }

    /// The sidebar categories for the macOS / iPad settings layout. Each maps
    /// to one or more of the sections above.
    enum SettingsCategory: String, CaseIterable, Identifiable {
        // Declaration order drives the sidebar order. General absorbs the
        // security options, so there's no separate Security tab.
        case general, account, appearance, data, about

        var id: String { rawValue }

        var label: String {
            switch self {
            case .general: "General"
            case .appearance: "Appearance"
            case .account: "Account"
            case .data: "Data"
            case .about: "About"
            }
        }

        var systemImage: String {
            switch self {
            case .general: "slider.horizontal.3"
            case .appearance: "paintbrush"
            case .account: "person.crop.circle"
            case .data: "arrow.up.arrow.down"
            case .about: "info.circle"
            }
        }
    }

    #if os(macOS)
    /// SSH agent: a toggle that runs the in-process agent socket, plus the
    /// `SSH_AUTH_SOCK` export line to paste into a shell. See
    /// `docs/design/SSH_AGENT_SECURITY.md`.
    @ViewBuilder
    private var sshAgentSection: some View {
        Section {
            Toggle("SSH Agent", isOn: $model.sshAgentEnabled)
            if model.sshAgentEnabled, let path = model.sshAgentSocketPath {
                let exportLine = "export SSH_AUTH_SOCK=\"\(path)\""
                HStack {
                    Text(exportLine)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer(minLength: 8)
                    Button("Copy", systemImage: "doc.on.doc") {
                        Clipboard.copyExpiring(exportLine)
                    }
                    .labelStyle(.iconOnly)
                }
            }
            if let error = model.sshAgentError {
                Text(error).foregroundStyle(.red).font(.caption)
            }
        } header: {
            Text("SSH Agent")
        } footer: {
            Text("Serves your SSH-key items to the terminal for ssh and git. Add the export line to your shell profile. Every signature asks for Touch ID, and keys are served only while the vault is unlocked.")
        }
    }

    /// Command-line tool: a toggle that runs the CLI agent socket. Unlike the ssh
    /// agent there is no env var to export — `iwarden` finds the socket itself.
    /// See `docs/design/CLI.md`.
    @ViewBuilder
    private var cliSection: some View {
        Section {
            Toggle("Command-Line Tool", isOn: $model.cliEnabled)
            if model.cliEnabled {
                Text("Run `iwarden` in a terminal to script your vault: list items, copy a password or code, generate passwords.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if let path = model.cliSocketPath {
                    HStack {
                        Text(path)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Spacer(minLength: 8)
                        Button("Copy", systemImage: "doc.on.doc") {
                            Clipboard.copyExpiring(path)
                        }
                        .labelStyle(.iconOnly)
                        .help("Copy the socket path (for iwarden --socket)")
                    }
                }
            }
            if let error = model.cliError {
                Text(error).foregroundStyle(.red).font(.caption)
            }
        } header: {
            Text("Command-Line Tool")
        } footer: {
            Text("The iwarden tool works only while iWarden is running and unlocked; reading a password or code asks for Touch ID. It never stores a key or token itself.")
        }
    }
    #endif

    /// UX-31: "0.2.0 (1)" — marketing version plus build number from the
    /// bundle, matching what Xcode Cloud stamps into a distributed build.
    private static var versionString: String {
        let info = Bundle.main.infoDictionary
        let version = info?["CFBundleShortVersionString"] as? String ?? "-"
        let build = info?["CFBundleVersion"] as? String ?? "-"
        return "\(version) (\(build))"
    }

    /// The accent moves the app icon on iOS only (see ``AppIconSelection``);
    /// the Mac's icon stays graphite everywhere, so its footer doesn't
    /// promise an icon change.
    private static var appearanceFooter: String {
        let websiteIcons = "Website icons are fetched from your Bitwarden or Vaultwarden server; turn them off to show colored initials instead, with no site requests."
        #if os(iOS)
        return "The accent tints buttons, links, and highlights throughout the app, and the app icon changes to match. \(websiteIcons)"
        #else
        return "The accent tints buttons, links, and highlights throughout the app. \(websiteIcons)"
        #endif
    }

    /// The auto-lock triggers differ per platform (see MacAutoLock).
    private static var autoLockFooter: String {
        let action = "On timeout, the vault locks (keeping its encrypted cache for quick unlock) or logs out entirely, per your choice."
        #if os(macOS)
        return "The vault times out when the screen locks or sleeps, and after the Mac has been idle for the selected time. \(action)"
        #else
        return "The vault times out after the app has been in the background for the selected time. \(action)"
        #endif
    }
}

struct SetPinSheet: View {
    @Bindable var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var pin = ""
    @State private var confirmPin = ""
    @FocusState private var focusedField: Field?

    private enum Field { case pin, confirm }

    private var digitsValid: Bool { pin.count >= 4 && pin.allSatisfy(\.isNumber) }
    private var matches: Bool { pin == confirmPin }
    private var showMismatch: Bool { !confirmPin.isEmpty && !matches }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    SecureField("Enter PIN", text: $pin)
                        .fieldRole(.number)
                        .focused($focusedField, equals: .pin)
                    SecureField("Confirm PIN", text: $confirmPin)
                        .fieldRole(.number)
                        .focused($focusedField, equals: .confirm)
                } footer: {
                    if showMismatch {
                        Text("Those PINs don't match.").foregroundStyle(.red)
                    } else {
                        Text("Use at least 4 digits. The PIN unlocks the vault on this device only and is never sent anywhere.")
                    }
                }
            }
            // Self-applied so every presentation site gets it — the offer
            // sheet (QuickUnlockSetupSheet) was presenting this without the
            // grouped wrapper the Settings sites add.
            .formStyle(.grouped)
            .harborScreen()
            .sheetTitle("Set PIN")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .keyboardShortcut(.cancelAction)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Set PIN") {
                        if model.setPin(pin) { dismiss() }
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!digitsValid || !matches)
                }
            }
            // Pop the number pad immediately.
            .onAppear { focusedField = .pin }
        }
        .macSheetFrame(width: 440, height: 200)
        .mediumDetent()
    }
}

/// Public account context shown above a security confirmation.
private struct SecurityConfirmationAccount: View {
    let model: AppModel
    let request: AccountSecurityRequest?

    var body: some View {
        if let request {
            VStack(alignment: .leading, spacing: 3) {
                Text(request.account.email).font(.headline)
                Text(request.account.apiBaseURL.deletingLastPathComponent().absoluteString)
                    .font(.caption).foregroundStyle(.secondary)
                if model.isCurrentAccountSecurityRequest(request), model.pendingWriteCount > 0 {
                    Text("Close this form and sync or review your pending vault changes before changing account security.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("account-security-context")
        }
    }
}

/// Shared by the account sheet and the Devices navigation destination.
struct LogOutSessionsForm: View {
    let model: AppModel

    @State private var request: AccountSecurityRequest?
    @State private var masterPassword = ""
    @State private var isWorking = false
    @State private var errorMessage: String?

    init(model: AppModel) {
        self.model = model
    }

    var body: some View {
        Form {
            Section {
                SecurityConfirmationAccount(model: model, request: request)
                Text("This signs out every device where your account is logged in, including this one. Everyone has to sign back in with their master password. Use it if you think a session may be compromised. Your vault and encryption key are unchanged.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            Section {
                SecureField("Master password", text: $masterPassword)
                    .onSubmit(logOut)
                    .accessibilityIdentifier("logout-sessions-master-password")
            } header: {
                Text("Master Password")
            } footer: {
                if !model.isCurrentAccountSecurityRequest(request) {
                    Text(AccountSecurityRequest.expiredMessage).foregroundStyle(.red)
                } else if let errorMessage {
                    Text(errorMessage).foregroundStyle(.red)
                }
            }
            Section {
                Button(role: .destructive, action: logOut) {
                    HStack {
                        Text("Log Out All Sessions")
                        if isWorking { Spacer(); ProgressView() }
                    }
                }
                .disabled(masterPassword.isEmpty || isWorking || !model.isCurrentAccountSecurityRequest(request))
                .accessibilityIdentifier("logout-sessions-confirm")
            }
        }
        .harborScreen()
        .harborSectionSpacing()
        .onAppear { if request == nil { request = model.accountSecurityRequest() } }
        .onChange(of: model.isCurrentAccountSecurityRequest(request)) { _, current in
            if !current { masterPassword = ""; request?.cancel() }
        }
        .onDisappear { masterPassword = ""; request?.cancel(); request = nil }
    }

    private func logOut() {
        guard !masterPassword.isEmpty, !isWorking, let request,
              model.isCurrentAccountSecurityRequest(request) else { return }
        let password = masterPassword
        errorMessage = nil
        isWorking = true
        Task {
            let failure = await model.logOutAllSessions(masterPassword: password, request: request)
            guard self.request === request, model.isCurrentAccountSecurityRequest(request) else { return }
            isWorking = false
            if let failure { errorMessage = failure }
            // Success needs no dismissal here: the sign-out drops the app to
            // the login screen, removing the sheet/pushed page with it.
        }
    }
}

struct LogOutSessionsSheet: View {
    let model: AppModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            LogOutSessionsForm(model: model)
                .sheetTitle("Log Out Sessions")
                .toolbar {
                    // UX-39: Escape cancels. The destructive confirm stays
                    // off ⏎ (the password field's onSubmit covers typed flow).
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { dismiss() }
                            .keyboardShortcut(.cancelAction)
                    }
                }
        }
    }
}

/// Permanently deletes the account and its entire server-side vault
/// (App Store Guideline 5.1.1(v)). Master-password gated, with a final
/// confirmation — this is irreversible.
struct DeleteAccountForm: View {
    let model: AppModel

    @State private var request: AccountSecurityRequest?
    @State private var masterPassword = ""
    @State private var isWorking = false
    @State private var errorMessage: String?
    @State private var confirming = false

    init(model: AppModel) {
        self.model = model
    }

    var body: some View {
        Form {
            Section {
                SecurityConfirmationAccount(model: model, request: request)
                Label(
                    "This permanently deletes your account and everything in your vault (logins, cards, notes, attachments, Sends, and any organizations you own) from the server. It can't be undone, and it removes the account from every device.",
                    systemImage: "exclamationmark.triangle.fill"
                )
                .foregroundStyle(.red)
                .font(.footnote)
            }
            Section {
                SecureField("Master password", text: $masterPassword)
                    .fieldRole(.unlockSecret)
                    .onSubmit { if model.isCurrentAccountSecurityRequest(request) { confirming = true } }
                    .accessibilityIdentifier("delete-account-master-password")
            } header: {
                Text("Master Password")
            } footer: {
                if !model.isCurrentAccountSecurityRequest(request) {
                    Text(AccountSecurityRequest.expiredMessage).foregroundStyle(.red)
                } else if let errorMessage {
                    Text(errorMessage).foregroundStyle(.red)
                }
            }
            Section {
                Button(role: .destructive) { confirming = true } label: {
                    HStack {
                        Text("Delete Account")
                        if isWorking { Spacer(); ProgressView() }
                    }
                }
                .disabled(masterPassword.isEmpty || isWorking || !model.isCurrentAccountSecurityRequest(request))
                .accessibilityIdentifier("delete-account-confirm")
            }
        }
        .harborScreen()
        .harborSectionSpacing()
        .onAppear { if request == nil { request = model.accountSecurityRequest() } }
        // Second gate: the destructive confirm stays off ⏎ (the field's
        // onSubmit only opens this dialog; it never deletes on its own).
        .confirmationDialog(
            "Delete your account and everything in it?",
            isPresented: $confirming,
            titleVisibility: .visible
        ) {
            Button("Delete Account", role: .destructive, action: deleteAccount)
        } message: {
            Text("This can't be undone. Your entire vault is permanently erased from the server.")
        }
        .onChange(of: model.isCurrentAccountSecurityRequest(request)) { _, current in
            if !current { masterPassword = ""; confirming = false; request?.cancel() }
        }
        .onDisappear { masterPassword = ""; confirming = false; request?.cancel(); request = nil }
    }

    private func deleteAccount() {
        guard !masterPassword.isEmpty, !isWorking, let request,
              model.isCurrentAccountSecurityRequest(request) else { return }
        let password = masterPassword
        errorMessage = nil
        isWorking = true
        Task {
            let failure = await model.deleteAccount(masterPassword: password, request: request)
            guard self.request === request, model.isCurrentAccountSecurityRequest(request) else { return }
            isWorking = false
            if let failure { errorMessage = failure }
            // Success needs no dismissal: the account switch / sign-out drops
            // the app to another account or the sign-in screen, taking the
            // sheet with it.
        }
    }
}

struct DeleteAccountSheet: View {
    let model: AppModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            DeleteAccountForm(model: model)
                .sheetTitle("Delete Account")
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { dismiss() }
                            .keyboardShortcut(.cancelAction)
                    }
                }
        }
    }
}

struct RotateKeySheet: View {
    let model: AppModel

    @State private var request: AccountSecurityRequest?
    @State private var masterPassword = ""
    @State private var isWorking = false
    @State private var errorMessage: String?
    @Environment(\.dismiss) private var dismiss

    init(model: AppModel) {
        self.model = model
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    SecurityConfirmationAccount(model: model, request: request)
                    Text("This generates a new encryption key and re-encrypts your whole vault under it. Anyone you share with keeps access. It signs you out everywhere (sign back in with your master password) and turns off Face ID / Touch ID and PIN unlock until you set them up again.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                Section {
                    SecureField("Master password", text: $masterPassword)
                        .onSubmit(rotate)
                } header: {
                    Text("Master Password")
                } footer: {
                    if !model.isCurrentAccountSecurityRequest(request) {
                        Text(AccountSecurityRequest.expiredMessage).foregroundStyle(.red)
                    } else if let errorMessage {
                        Text(errorMessage).foregroundStyle(.red)
                    }
                }
                Section {
                    // UX-39: ⏎ confirms. Significant but not destructive, and
                    // gated on the typed master password (disabled until then),
                    // so Return can't fire accidentally — it just matches the
                    // password field's existing onSubmit.
                    Button(role: .destructive, action: rotate) {
                        HStack {
                            Text("Rotate Encryption Key")
                            if isWorking { Spacer(); ProgressView() }
                        }
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(masterPassword.isEmpty || isWorking || !model.isCurrentAccountSecurityRequest(request))
                }
            }
            .harborScreen()
            .harborSectionSpacing()
            .sheetTitle("Rotate Key")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .keyboardShortcut(.cancelAction)
                }
            }
        }
        .onAppear { if request == nil { request = model.accountSecurityRequest() } }
        .onChange(of: model.isCurrentAccountSecurityRequest(request)) { _, current in
            if !current { masterPassword = ""; request?.cancel() }
        }
        .onDisappear { masterPassword = ""; request?.cancel(); request = nil }
    }

    private func rotate() {
        guard !masterPassword.isEmpty, !isWorking, let request,
              model.isCurrentAccountSecurityRequest(request) else { return }
        let password = masterPassword
        errorMessage = nil
        isWorking = true
        Task {
            let failure = await model.rotateAccountKey(masterPassword: password, request: request)
            guard self.request === request, model.isCurrentAccountSecurityRequest(request) else { return }
            isWorking = false
            if let failure {
                errorMessage = failure
            } else {
                dismiss() // success: the app is now signed out for re-auth
            }
        }
    }
}

/// The Harbor accent picker: a full-width strip of color swatches, the
/// selected one ringed. Tapping sets the app-wide accent (``AccentChoice``).
struct AccentSwatchRow: View {
    @Binding var selection: AccentChoice

    var body: some View {
        HStack(spacing: 0) {
            ForEach(AccentChoice.allCases) { choice in
                Button {
                    selection = choice
                } label: {
                    Circle()
                        .fill(choice.color)
                        .frame(width: 26, height: 26)
                        .overlay {
                            Circle()
                                .strokeBorder(.background, lineWidth: choice == selection ? 2.5 : 0)
                            Circle()
                                .strokeBorder(choice == selection ? choice.color : .clear, lineWidth: 1.5)
                                .padding(-2)
                        }
                }
                .buttonStyle(.plain)
                .frame(maxWidth: .infinity)
                .accessibilityLabel("\(choice.label) accent")
                .accessibilityAddTraits(choice == selection ? [.isSelected] : [])
                .help(choice.label)
            }
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Accent color")
    }
}
