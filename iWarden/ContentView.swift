import SwiftUI
#if os(macOS)
import AppKit
#endif

struct ContentView: View {
    let model: AppModel
    @Environment(\.scenePhase) private var scenePhase
    @AppStorage(AppAppearance.storageKey) private var appearance: AppAppearance = .system
    @AppStorage(AccentChoice.storageKey) private var accent: AccentChoice = .default

    var body: some View {
        Group {
            if let failure = model.storeFailure {
                StoreFailureView(failure: failure)
                    .authWindowFrame()
            } else if model.credentialImport.isPresented {
                CredentialImportView(app: model, transfer: model.credentialImport)
            } else if model.isAddingAccount {
                // Adding another account: the sign-in screen over the current
                // (still-cached) account, cancellable back to it.
                LoginView(model: model)
                    .authWindowFrame()
            } else {
                switch model.state {
                case .signedOut:
                    LoginView(model: model)
                        .authWindowFrame()
                case .locked(let account):
                    UnlockView(model: model, account: account)
                        .authWindowFrame()
                case .unlocked(let session):
                    VaultView(model: model, session: session)
                }
            }
        }
        // The selected accent, applied once at the root: every control and
        // `.tint`-based fill in the app follows it (Harbor personalization).
        .tint(accent.color)
        // A default Form renders as two-column labels on macOS but grouped
        // sections on iOS. Forcing the grouped style at the root aligns every
        // form across both platforms (it propagates through the environment).
        .formStyle(.grouped)
        .defaultAppStorage(model.preferences)
        .safeAreaInset(edge: .top) {
            if model.isSystemAcceptanceBuild {
                Text("Test Vault · Generated Credentials Only")
                    .font(.caption).padding(6).frame(maxWidth: .infinity).background(.orange.opacity(0.15))
            }
            if model.credentialImport.phase == .waitingForUnlock, model.storeFailure == nil {
                HStack {
                    Text("Unlock or sign in to continue importing credentials.")
                    Spacer()
                    Button("Cancel Import") { model.credentialImport.cancel() }
                }.padding().background(.regularMaterial)
            }
            if model.pendingVerificationCodeSetup != nil, !model.isUnlocked, model.storeFailure == nil {
                HStack {
                    Text("Unlock or sign in to set up this verification code.")
                    Spacer()
                    Button("Cancel Setup") { model.cancelVerificationCodeSetup() }
                }.padding().background(.regularMaterial)
            }
        }
        .sheet(isPresented: Binding(get: { model.verificationCodeSetupSession != nil }, set: {
            if !$0 { model.cancelVerificationCodeSetup() }
        })) {
            if let request = model.pendingVerificationCodeSetup, let session = model.verificationCodeSetupSession {
                VerificationCodeSetupView(model: model, request: request, session: session)
                    .id(request.id)
            }
        }
        .alert("Verification Code Setup", isPresented: Binding(get: { model.verificationCodeSetupError != nil }, set: {
            if !$0 { model.verificationCodeSetupError = nil }
        })) {
            Button("OK") { model.verificationCodeSetupError = nil }
        } message: { Text(model.verificationCodeSetupError ?? "") }
        .alert("Import Stopped", isPresented: Binding(get: {
            model.credentialImport.interruptionNotice != nil || model.fileImport.interruptionNotice != nil
        }, set: {
            if !$0 { clearImportNotice() }
        })) {
            Button("OK") { clearImportNotice() }
        } message: { Text(model.credentialImport.interruptionNotice ?? model.fileImport.interruptionNotice ?? "") }
        #if os(iOS)
        .preferredColorScheme(appearance.colorScheme)
        #else
        // App-level so every window/sheet/panel restyles together; see
        // AppAppearance.nsAppearance for why not preferredColorScheme.
        .onChange(of: appearance, initial: true) {
            NSApp.appearance = appearance.nsAppearance
        }
        #endif
        .onChange(of: scenePhase) { _, phase in
            switch phase {
            case .background:
                model.sceneDidEnterBackground()
            case .active:
                model.sceneDidBecomeActive()
            default:
                break
            }
        }
        // The app-switcher privacy shield is a dedicated window (see
        // PrivacyScreen) so it also covers presented sheets; arm it whenever
        // an unlocked vault is on screen.
        .task {
            PrivacyScreen.shared.start()
            #if os(macOS)
            // scenePhase doesn't reflect screen lock/sleep/idle on macOS;
            // MacAutoLock feeds those into the same auto-lock policy.
            MacAutoLock.shared.start(model: model)
            #endif
        }
        .onAppear { PrivacyScreen.shared.isArmed = model.isUnlocked }
        .onChange(of: model.isUnlocked) { _, unlocked in
            PrivacyScreen.shared.isArmed = unlocked
            // macOS window growth to the vault size is owned by VaultView (it
            // knows whether the one-time quick-unlock offer sheet is up, and
            // defers the grow until that sheet dismisses so the sheet isn't
            // stretched by the resize animation).
        }
    }

    private func clearImportNotice() {
        model.credentialImport.interruptionNotice = nil
        model.fileImport.interruptionNotice = nil
    }
}

#Preview {
    ContentView(model: AppModel())
}
