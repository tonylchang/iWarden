import LocalAuthentication
import SwiftUI
import UniformTypeIdentifiers
#if os(macOS)
import AppKit
#endif

/// Unlocks the cached vault — master password, PIN, or biometrics — fully
/// offline.
struct UnlockView: View {
    @Bindable var model: AppModel
    let account: LockedAccount

    @State private var masterPassword = ""
    @State private var pin = ""
    @State private var useMasterPassword = false
    @State private var attemptedBiometrics = false
    @State private var confirmingSignOut = false
    @State private var exportingRotationRecovery = false
    @State private var rotationRecoveryCopy: EncryptedPendingRecoveryDocument?

    private var showsPinEntry: Bool { model.isPinUnlockEnabled && !useMasterPassword }

    private var canSubmit: Bool {
        !model.isWorking && (showsPinEntry ? !pin.isEmpty : !masterPassword.isEmpty)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    header
                        .frame(maxWidth: .infinity)
                        .listRowBackground(Color.clear)
                }

                if model.keyRotationNeedsRecovery {
                    Section {
                        Text("This account's key rotation needs an online check. Its encrypted vault and recovery data are kept on this device.")
                        Button("Check Key Rotation…") { model.beginKeyRotationRecovery() }
                            .accessibilityIdentifier("check-key-rotation")
                        Button("Save Encrypted Recovery Copy…") {
                            do {
                                rotationRecoveryCopy = EncryptedPendingRecoveryDocument(data: try model.encryptedKeyRotationRecoveryCopy())
                                exportingRotationRecovery = true
                            } catch { model.unlockError = error.localizedDescription }
                        }
                        if let message = model.unlockError { Text(message).foregroundStyle(.red) }
                    } header: {
                        Text("Check Key Rotation")
                    } footer: {
                        Text("Your master password is needed to read this recovery copy.")
                        if model.knownAccounts.count > 1 { Text("Your other accounts remain available from the account menu.") }
                    }
                } else {
                Section {
                    if showsPinEntry {
                        SecureField("PIN", text: $pin)
                            .accessibilityIdentifier("unlock-pin")
                            .fieldRole(.unlockPin)
                            .onSubmit { if canSubmit { submit() } }
                    } else {
                        SecureField("Master password", text: $masterPassword)
                            .accessibilityIdentifier("unlock-master-password")
                            .fieldRole(.unlockSecret)
                            .onSubmit { if canSubmit { submit() } }
                    }
                } footer: {
                    if let message = model.unlockError {
                        Text(message).foregroundStyle(.red)
                    }
                }
                }

                if !model.keyRotationNeedsRecovery {
                Section {
                    Button(action: submit) {
                        ZStack {
                            Text("Unlock").opacity(model.isWorking ? 0 : 1)
                            if model.isWorking { ProgressView() }
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .dimsWhenDisabled()
                    .disabled(!canSubmit)

                    if model.isBiometricUnlockEnabled && model.biometricsAvailable {
                        Button {
                            Task { await model.unlockWithBiometrics() }
                        } label: {
                            Label("Unlock with \(model.biometryLabel)", systemImage: biometryIcon)
                                .frame(maxWidth: .infinity)
                        }
                        .disabled(model.isWorking)
                    }

                    if model.isPinUnlockEnabled {
                        Button(showsPinEntry ? "Use Master Password" : "Use PIN") {
                            useMasterPassword.toggle()
                            model.unlockError = nil
                        }
                        .frame(maxWidth: .infinity)
                    }
                }
                }

                Section {
                    Button("Sign Out…", role: .destructive) { confirmingSignOut = true }
                        .frame(maxWidth: .infinity)
                } footer: {
                    if model.keyRotationNeedsRecovery {
                        Text("If the check keeps failing, you can sign out and sign in again. Save a recovery copy first.")
                    } else {
                        Text(model.knownAccounts.count > 1
                             ? "Signing out removes this account's cached vault from this device. Your other accounts stay signed in."
                             : "Signing out removes the cached vault from this device.")
                    }
                }
            }
            .navigationTitle("Locked")
            .inlineNavigationTitle()
            .fileExporter(isPresented: $exportingRotationRecovery, document: rotationRecoveryCopy,
                contentType: .json, defaultFilename: "iwarden-key-rotation-recovery") { result in
                    rotationRecoveryCopy = nil
                    if case .failure(let error) = result { model.unlockError = error.localizedDescription }
                }
            .confirmationDialog(
                "Remove the cached vault from this device?",
                isPresented: $confirmingSignOut,
                titleVisibility: .visible
            ) {
                // Per-account: removes only this account and switches to another
                // if one remains (Round 16 B.5 — this previously wiped all
                // accounts and dropped to the full sign-in).
                Button("Sign Out", role: .destructive) {
                    if model.keyRotationNeedsRecovery { model.signOutDiscardingKeyRotation() }
                    else { model.signOutActiveAccount() }
                }
            } message: {
                Text(model.signOutWarning)
            }
            .harborScreen()
            .authCardWidth()
        }
        .task {
            autofillFromDebugEnvironment()
            attemptAutoBiometricUnlock()
        }
        // The vault can lock with nobody at the machine (idle / screen-lock
        // policy), and this view appears at that moment — so the auto-prompt
        // must wait for the user to actually be back. Presence flipping true
        // covers screen unlock and resumed input; app activation covers
        // clicking over from another app while already present.
        .onChange(of: model.isUserPresent) { _, present in
            if present { attemptAutoBiometricUnlock() }
        }
        #if os(macOS)
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            attemptAutoBiometricUnlock()
        }
        #endif
    }

    /// Standard convenience: offer biometrics as soon as the lock screen is
    /// in front of the user — once per lock, and only while the app is
    /// frontmost and the user is demonstrably present, so the Touch ID sheet
    /// never sits on an unattended desktop.
    private func attemptAutoBiometricUnlock() {
        guard !attemptedBiometrics, model.isBiometricUnlockEnabled, model.biometricsAvailable,
              model.isUserPresent, appIsActive else { return }
        attemptedBiometrics = true
        Task { await model.unlockWithBiometrics() }
    }

    private var appIsActive: Bool {
        #if os(macOS)
        NSApp.isActive
        #else
        // iOS: presence already implies the app is foregrounded (it is driven
        // by scenePhase), so there is no separate frontmost check.
        true
        #endif
    }

    private var biometryIcon: String {
        switch model.biometryType {
        case .touchID: "touchid"
        case .opticID: "opticid"
        default: "faceid"
        }
    }

    private var header: some View {
        VStack(spacing: 10) {
            BrandMark(size: 60)
                .accessibilityHidden(true)
            Text("Vault Locked")
                .font(.wardenTitle(.title2))
                .accessibilityAddTraits(.isHeader)
            // The account line is a switcher: change account or add one.
            AccountSwitcherMenu(model: model, currentEmail: account.email)
                .font(.subheadline)
                .buttonStyle(.borderless)
        }
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .contain)
    }

    private func submit() {
        Task {
            if showsPinEntry {
                await model.unlockWithPin(pin)
                // Clear the field whether or not it succeeded, so a wrong PIN
                // isn't left on screen and each attempt starts fresh. If the
                // limiter disabled PIN unlock, fall back to the password field.
                pin = ""
                if !model.isPinUnlockEnabled { useMasterPassword = true }
            } else {
                await model.unlock(masterPassword: masterPassword)
                if case .unlocked = model.state { masterPassword = "" }
            }
        }
    }

    /// Development convenience mirroring LoginView's headless flow.
    private func autofillFromDebugEnvironment() {
        #if DEBUG
        let environment = ProcessInfo.processInfo.environment
        if let debugPin = environment["IWARDEN_DEBUG_PIN"], model.isPinUnlockEnabled {
            pin = debugPin
            useMasterPassword = false
        } else if let debugPassword = environment["IWARDEN_DEBUG_PASSWORD"] {
            masterPassword = debugPassword
            useMasterPassword = true
        } else {
            return
        }
        if environment["IWARDEN_DEBUG_AUTOSUBMIT"] == "1" {
            submit()
        }
        #endif
    }
}
