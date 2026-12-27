import SwiftUI

public struct CredentialProviderView: View {
    @Bindable var model: ExtensionModel

    public init(model: ExtensionModel) {
        self.model = model
    }

    public var body: some View {
        NavigationStack {
            content
                .navigationTitle("iWarden")
                .inlineNavigationTitle()
                #if os(iOS)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { model.cancel() }
                    }
                }
                #endif
        }
        .safeAreaInset(edge: .top) {
            if model.canChangeAccount {
                Button { model.showAccounts() } label: {
                    HStack {
                        Image(systemName: "person.crop.circle")
                        VStack(alignment: .leading) {
                            Text(model.selectedAccount?.email ?? "Choose an Account")
                            if let account = model.selectedAccount { Text(account.server).font(.caption).foregroundStyle(.secondary) }
                        }
                        Spacer()
                        Image(systemName: "chevron.down")
                    }
                    .padding(12)
                }
                .buttonStyle(.plain)
                .background(.bar)
                .accessibilityLabel("Change vault account")
            }
        }
        .onDisappear { model.invalidate() }
        #if os(macOS)
        // The appex's hosting controller is a child view controller, not a
        // window contentViewController, so a SwiftUI toolbar never attaches
        // to a window toolbar — a toolbar Cancel is invisible on macOS
        // (Round 1 passkey finding C.5: the flow could only be escaped by
        // force-quitting the host app). An in-content bar is always visible,
        // and the shortcut makes Escape work.
        .safeAreaInset(edge: .bottom) {
            VStack(spacing: 0) {
                Divider()
                HStack {
                    Button("Cancel", role: .cancel) { model.cancel() }
                        .keyboardShortcut(.cancelAction)
                    Spacer()
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 9)
            }
            .background(.bar)
        }
        #endif
    }

    @ViewBuilder
    private var content: some View {
        switch model.phase {
        case .loading:
            LoadingStep()
        case .accounts:
            List {
                Section("Choose an Account") {
                    ForEach(model.accounts) { account in
                        Button { model.selectAccount(profileId: account.id) } label: {
                            HStack(spacing: 12) {
                                Image(systemName: "person.crop.circle").font(.title2).foregroundStyle(.secondary)
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(account.email).foregroundStyle(.primary)
                                    Text(account.server).font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer()
                                Image(systemName: "chevron.right").foregroundStyle(.secondary)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .contentShape(Rectangle())
                            .padding(.vertical, 6)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        case .noVault:
            // Terminal screens carry their own dismissal so the flow can
            // never dead-end (the system sheet has no chrome of its own).
            ContentUnavailableView {
                Label("No Vault", systemImage: "lock.slash")
            } description: {
                Text("Open iWarden and sign in before using AutoFill.")
            } actions: {
                Button("Close") { model.cancel() }
                    .buttonStyle(.borderedProminent)
            }
        case .unlock(let info):
            UnlockStep(model: model, info: info).id(info.id)
        case .list(let credentials):
            CredentialListStep(model: model, credentials: credentials)
        case .createLogin:
            CreateLoginStep(model: model)
        case .registration:
            RegistrationStep(model: model)
        case .passkeyList(let passkeys):
            PasskeyListStep(model: model, passkeys: passkeys)
        case .failed(let message):
            ContentUnavailableView {
                Label("Unavailable", systemImage: "exclamationmark.triangle")
            } description: {
                Text(message)
            } actions: {
                Button("Close") { model.cancel() }
                    .buttonStyle(.borderedProminent)
            }
        }
    }
}

/// A bare spinner reads as a freeze if the vault store is slow to open —
/// after five seconds a secondary line says the wait is real (UX-46). The
/// global Cancel remains the exit.
private struct LoadingStep: View {
    @State private var showsSlowHint = false

    var body: some View {
        VStack(spacing: 12) {
            ProgressView()
            if showsSlowHint {
                Text("Still opening the vault…")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .task {
            guard (try? await Task.sleep(for: .seconds(5))) != nil else { return }
            showsSlowHint = true
        }
    }
}

private struct UnlockStep: View {
    @Bindable var model: ExtensionModel
    let info: VaultUnlocker.AccountInfo

    @State private var pin = ""
    @State private var masterPassword = ""
    @State private var usePassword = false

    // PIN lockout flips the form to the master-password field itself
    // (UX-45); the lockout message stays visible in the footer.
    private var showsPin: Bool { info.pinUnlockAvailable && !usePassword && !model.pinLockedOut }
    private var canSubmit: Bool {
        !model.isWorking && (showsPin ? !pin.isEmpty : !masterPassword.isEmpty)
    }

    var body: some View {
        Form {
            Section {
                VStack(spacing: 8) {
                    Image(systemName: "lock.fill")
                        .font(.system(size: 40))
                        .foregroundStyle(.tint)
                    Text(info.email)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity)
                .listRowBackground(Color.clear)
            }

            Section {
                if showsPin {
                    SecureField("PIN", text: $pin)
                        .numberPadKeyboard()
                        .suppressesSystemAutoFill()
                        .onSubmit { if canSubmit { submit() } }
                } else {
                    SecureField("Master password", text: $masterPassword)
                        .suppressesSystemAutoFill()
                        .onSubmit { if canSubmit { submit() } }
                }
            } footer: {
                if let message = model.errorMessage {
                    Text(message).foregroundStyle(.red)
                }
            }

            Section {
                Button(action: submit) {
                    ZStack {
                        Text("Unlock").opacity(model.isWorking ? 0 : 1)
                        if model.isWorking { ProgressView() }
                    }
                    .frame(maxWidth: .infinity)
                }
                .disabled(!canSubmit)

                if info.biometricUnlockAvailable {
                    Button {
                        Task { await model.unlockWithBiometrics() }
                    } label: {
                        Label("Unlock with \(model.biometryLabel)", systemImage: model.biometrySystemImage)
                            .frame(maxWidth: .infinity)
                    }
                    .disabled(model.isWorking)
                }

                // Locked-out PIN attempts fail until a master-password
                // unlock, so the toggle back would only invite them.
                if info.pinUnlockAvailable && !model.pinLockedOut {
                    Button(showsPin ? "Use Master Password" : "Use PIN") {
                        usePassword.toggle()
                        model.clearError()
                    }
                    .frame(maxWidth: .infinity)
                }
            }
        }
        // The auto-prompt waits for the sheet to be on screen: .task runs
        // once the view is in the hierarchy, which is after the system has
        // presented the extension (start() is too early, see ExtensionModel).
        .task { await model.attemptAutoBiometricUnlock() }
    }

    private func submit() {
        Task {
            if showsPin {
                await model.unlockWithPin(pin)
            } else {
                await model.unlockWithMasterPassword(masterPassword)
            }
        }
    }
}

private struct CredentialListStep: View {
    @Bindable var model: ExtensionModel
    let credentials: [LoginCredential]

    @State private var search = ""

    private var filtered: [LoginCredential] {
        guard !search.isEmpty else { return credentials }
        let matcher = SearchMatcher(search)
        return credentials.filter { credential in
            // Matching URIs too, like the main app's search — an item
            // named "GH" still surfaces when the user types "github"
            // (UX-43).
            matcher.matches(any: [credential.name, credential.username] + credential.uris.map(\.uri))
        }
    }

    var body: some View {
        Group {
            if credentials.isEmpty {
                ContentUnavailableView {
                    Label("No Logins", systemImage: "key")
                } description: {
                    Text(
                        model.canCreateLogin
                            ? "Your vault has no login items. Create one for this sign-in now, or open iWarden to add logins."
                            : "Your vault has no login items. Open iWarden to add a login, then return here to fill it."
                    )
                } actions: {
                    if model.canCreateLogin {
                        Button("Create Login") { model.beginCreateLogin() }
                            .buttonStyle(.borderedProminent)
                    }
                }
            } else if filtered.isEmpty {
                ContentUnavailableView.search(text: search)
            } else {
                List(filtered) { credential in
                    Button {
                        model.fill(credential)
                    } label: {
                        HStack(spacing: 12) {
                            MonogramIcon(name: credential.name, size: 32)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(credential.name).foregroundStyle(.primary)
                                if !credential.username.isEmpty {
                                    Text(credential.username)
                                        .font(.footnote)
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityHint("Fills this login.")
                    .disabled(model.isWorking)
                }
            }
        }
        .alwaysVisibleSearchable(text: $search, prompt: "Search logins")
        // A re-prompt credential whose device-owner check fails or is
        // cancelled completes nothing — without this the tap would appear
        // to do nothing at all.
        .alert(
            "Couldn't Fill",
            isPresented: Binding(
                get: { model.errorMessage != nil },
                set: { if !$0 { model.clearError() } }
            )
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(model.errorMessage ?? "")
        }
    }
}

/// The empty-vault escape hatch (UX-42): a minimal new-login form,
/// prefilled from the service the system asked to fill and saved through
/// the share extension's online write path. Saving fills the new login,
/// completing the pending request in the same step.
private struct CreateLoginStep: View {
    @Bindable var model: ExtensionModel

    @State private var name: String
    @State private var urlString: String
    @State private var username = ""
    @State private var password = ""

    init(model: ExtensionModel) {
        self.model = model
        let prefill = model.createLoginPrefill
        _name = State(initialValue: prefill.name)
        _urlString = State(initialValue: prefill.urlString)
    }

    private var canSave: Bool {
        !model.isWorking && !name.trimmingCharacters(in: .whitespaces).isEmpty
    }

    var body: some View {
        Form {
            Section("New Login") {
                TextField("Name", text: $name)
                TextField("URL", text: $urlString)
                    .urlKeyboard()
                TextField("Username", text: $username)
                    .verbatimKeyboard()
                SecureField("Password", text: $password)
            }
            Section {
                Button {
                    Task {
                        await model.saveNewLogin(
                            name: name,
                            username: username,
                            password: password,
                            uri: urlString
                        )
                    }
                } label: {
                    ZStack {
                        Text("Save and Fill").opacity(model.isWorking ? 0 : 1)
                        if model.isWorking { ProgressView() }
                    }
                    .frame(maxWidth: .infinity)
                }
                .disabled(!canSave)

                Button("Back") { model.cancelCreateLogin() }
                    .frame(maxWidth: .infinity)
                    .disabled(model.isWorking)
            } footer: {
                if let message = model.errorMessage {
                    Text(message).foregroundStyle(.red)
                } else {
                    Text("Saved online to your vault, then filled here right away.")
                }
            }
        }
    }
}

private struct RegistrationStep: View {
    @Bindable var model: ExtensionModel
    @State private var search = ""
    private var filtered: [PasskeyRegistrationTarget] {
        guard !search.isEmpty else { return model.registrationTargets }
        let matcher = SearchMatcher(search)
        return model.registrationTargets.filter {
            matcher.matches(any: [$0.name, $0.username])
        }
    }
    var body: some View {
            List {
                if let summary = model.registrationSummary {
                    Section {
                        VStack(alignment: .leading, spacing: 6) {
                            Text(summary.site).font(.headline)
                            Text(summary.username).foregroundStyle(.secondary)
                            if let account = model.selectedAccount {
                                Text(account.email).font(.callout).padding(.top, 4)
                                Text(account.server).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        .padding(.vertical, 4)
                    } header: { Text("Save Passkey") }
                    if model.registrationFallsBackToEd25519 {
                        Section {
                            Label {
                                Text("This site didn't offer P-256, so iWarden will save an Ed25519 passkey. Other Bitwarden apps can't sign in with it, and system credential exchange exports skip it.")
                                    .font(.callout)
                                    .fixedSize(horizontal: false, vertical: true)
                            } icon: {
                                Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }
                Section {
                    Button { Task { await model.createPasskey() } } label: {
                        Label("Create New Login", systemImage: "plus")
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.vertical, 6)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(.tint)
                    .disabled(model.isWorking)
                }
                if !filtered.isEmpty {
                    Section("Add to Existing Login") {
                        ForEach(filtered) { target in
                            Button { Task { await model.createPasskey(in: target.id) } } label: {
                                HStack(spacing: 12) {
                                    Image(systemName: "key").foregroundStyle(.secondary)
                                    VStack(alignment: .leading, spacing: 4) {
                                        Text(target.name).foregroundStyle(.primary)
                                        if !target.username.isEmpty { Text(target.username).font(.caption).foregroundStyle(.secondary) }
                                    }
                                    Spacer()
                                    Image(systemName: "chevron.right").foregroundStyle(.secondary)
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .contentShape(Rectangle())
                                .padding(.vertical, 6)
                            }
                            .buttonStyle(.plain)
                            .disabled(model.isWorking)
                        }
                    }
                }
                if !search.isEmpty && filtered.isEmpty { Text("No matching logins").foregroundStyle(.secondary) }
                if model.isWorking { ProgressView("Saving passkey…") }
                if let error = model.errorMessage { Text(error).foregroundStyle(.red) }
            }
            .alwaysVisibleSearchable(text: $search, prompt: "Search Logins")
    }
}

/// Several passkeys match a generic request: the user picks which one signs.
private struct PasskeyListStep: View {
    @Bindable var model: ExtensionModel
    let passkeys: [PasskeyCredential]

    @State private var search = ""

    private var filtered: [PasskeyCredential] {
        guard !search.isEmpty else { return passkeys }
        let matcher = SearchMatcher(search)
        return passkeys.filter { passkey in
            matcher.matches(any: [passkey.userName, passkey.name, passkey.rpId])
        }
    }

    var body: some View {
        Group {
            if filtered.isEmpty {
                ContentUnavailableView.search(text: search)
            } else {
                List(filtered, id: \.credentialId) { passkey in
                    Button {
                        model.assertPasskey(passkey)
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "person.badge.key.fill")
                                .font(.title3)
                                .foregroundStyle(.tint)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(passkey.userName.isEmpty ? passkey.name : passkey.userName)
                                    .foregroundStyle(.primary)
                                Text(passkey.rpId)
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityHint("Signs in with this passkey.")
                    .disabled(model.isWorking)
                }
            }
        }
        .alwaysVisibleSearchable(text: $search, prompt: "Search passkeys")
        // A failed pick keeps the picker up (UX-44) — the other passkeys
        // are still usable, so the error must not be terminal.
        .alert(
            "Couldn't Sign In",
            isPresented: Binding(
                get: { model.errorMessage != nil },
                set: { if !$0 { model.clearError() } }
            )
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(model.errorMessage ?? "")
        }
    }
}

/// Platform-conditional niceties: keyboard tweaks exist only on iOS, and
/// search needs a different always-visible treatment per platform.
private extension View {
    func inlineNavigationTitle() -> some View {
        #if os(iOS)
        return navigationBarTitleDisplayMode(.inline)
        #else
        return self
        #endif
    }

    /// The default searchable placement makes search undiscoverable or
    /// invisible in the appex: on iOS it collapses into the nav-bar drawer
    /// until the list is dragged down (which nobody does in the compact
    /// AutoFill sheet), and on macOS it attaches to a window toolbar the
    /// appex doesn't have — the same trap as the Cancel button above — so
    /// no field renders at all. iOS pins the drawer open; macOS gets an
    /// in-content field.
    func alwaysVisibleSearchable(text: Binding<String>, prompt: LocalizedStringKey) -> some View {
        #if os(iOS)
        return searchable(text: text, placement: .navigationBarDrawer(displayMode: .always), prompt: prompt)
        #else
        return safeAreaInset(edge: .top, spacing: 0) {
            VStack(spacing: 0) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .foregroundStyle(.secondary)
                    TextField(prompt, text: text)
                        .textFieldStyle(.plain)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 9)
                Divider()
            }
            .background(.bar)
        }
        #endif
    }

    func numberPadKeyboard() -> some View {
        #if os(iOS)
        return keyboardType(.numberPad)
        #else
        return self
        #endif
    }

    func urlKeyboard() -> some View {
        #if os(iOS)
        return keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
        #else
        return self
        #endif
    }

    func verbatimKeyboard() -> some View {
        #if os(iOS)
        return textInputAutocapitalization(.never).autocorrectionDisabled()
        #else
        return self
        #endif
    }
}

private extension View {
    /// Keeps the system password manager from offering to fill iWarden's
    /// own unlock secret (UX-09) — a password manager must not ask another
    /// password manager for its master key. `.oneTimeCode` is the content
    /// type that opts a secure field out of password AutoFill on both
    /// platforms without the keychain/strong-password UI that `.password`
    /// and `.newPassword` invite; code AutoFill only engages off incoming
    /// SMS, which never targets this field.
    func suppressesSystemAutoFill() -> some View {
        textContentType(.oneTimeCode)
    }
}
