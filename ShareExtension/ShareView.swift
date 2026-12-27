import SwiftUI
import WardenVault

/// The share sheet UI: unlock, then a prefilled new-login form. Every phase
/// carries a visible dismissal (the AutoFill Round 2 lesson: an extension
/// sheet must never dead-end).
struct ShareView: View {
    @Bindable var model: ShareModel

    var body: some View {
        NavigationStack {
            content
                .navigationTitle("Save to iWarden")
                #if os(iOS)
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { model.cancel() }
                    }
                }
                #endif
        }
        #if os(macOS)
        // The appex host is not a window contentViewController, so a toolbar
        // Cancel would never render — use an in-content bar with Escape.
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
        case .noVault:
            ContentUnavailableView {
                Label("No Vault", systemImage: "lock.slash")
            } description: {
                Text("Open iWarden and sign in before saving logins.")
            } actions: {
                Button("Close") { model.cancel() }
                    .buttonStyle(.borderedProminent)
            }
        case .unlock(let info):
            UnlockForm(model: model, info: info)
        case .form:
            SaveLoginForm(model: model)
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

private struct UnlockForm: View {
    @Bindable var model: ShareModel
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
    }

    private func submit() {
        guard canSubmit else { return }
        Task {
            if showsPin {
                await model.unlockWithPin(pin)
            } else {
                await model.unlockWithMasterPassword(masterPassword)
            }
        }
    }
}

private struct SaveLoginForm: View {
    @Bindable var model: ShareModel

    var body: some View {
        Form {
            Section("New Login") {
                TextField("Name", text: $model.name)
                TextField("URL", text: $model.urlString)
                    #if os(iOS)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    #endif
                TextField("Username", text: $model.username)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                SecureField("Password", text: $model.password)
            }
            Section {
                Button {
                    Task { await model.save() }
                } label: {
                    ZStack {
                        Text("Save to Vault").opacity(model.isWorking ? 0 : 1)
                        if model.isWorking { ProgressView() }
                    }
                    .frame(maxWidth: .infinity)
                }
                .disabled(!model.canSave)
            } footer: {
                if let message = model.errorMessage {
                    Text(message).foregroundStyle(.red)
                } else if model.savesWithoutCredentials {
                    // A deliberate bookmark-shaped save stays allowed; this
                    // line just confirms the empty fields are intended
                    // (UX-48).
                    Text("Saving without credentials; you can add them later in iWarden.")
                } else {
                    Text("Saved online to your vault and available for AutoFill right away.")
                }
            }
        }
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

    func numberPadKeyboard() -> some View {
        #if os(iOS)
        return keyboardType(.numberPad)
        #else
        return self
        #endif
    }
}
