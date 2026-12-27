import SwiftUI
import WardenCrypto

struct LoginView: View {
    @Bindable var model: AppModel

    @State private var server: ServerChoice = .bitwardenUS
    @State private var selfHostedURL = ""
    @State private var email = ""
    @State private var masterPassword = ""
    @State private var twoFactorCode = ""
    @State private var twoFactorMethod: TwoFactorMethod = .authenticator
    /// Whether an email code has been requested for the current challenge,
    /// so switching methods back and forth doesn't spam the user's inbox.
    @State private var emailCodeRequested = false
    @State private var rememberTwoFactor = true
    @State private var newDeviceCode = ""
    @FocusState private var focusedField: FocusField?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    /// Scroll anchors: on iPhone the account section can sit under the
    /// keyboard when it appears, and Form does not always scroll the newly
    /// focused field into view on its own.
    private enum FocusField: Hashable {
        case email, masterPassword, twoFactorCode, newDeviceCode
    }

    private var canSubmit: Bool {
        !email.isEmpty && !masterPassword.isEmpty
            && (server != .selfHosted || !selfHostedURL.isEmpty)
            && (!model.needsTwoFactor || twoFactorMethod.usesNativePrompt || !twoFactorCode.isEmpty)
            && (!model.needsNewDeviceVerification || !newDeviceCode.isEmpty)
            && !model.isWorking
    }

    /// SSO still needs the email + master password (Vaultwarden's default SSO
    /// keeps the master password for vault decryption) and the server URL when
    /// self-hosted. Offered only outside a second-factor/device challenge.
    private var canStartSSO: Bool {
        !email.isEmpty && !masterPassword.isEmpty
            && (server != .selfHosted || !selfHostedURL.isEmpty)
            && !model.isWorking
    }

    var body: some View {
        NavigationStack {
            ScrollViewReader { proxy in
            Form {
                Section {
                    header
                        .frame(maxWidth: .infinity)
                        .listRowBackground(Color.clear)
                }

                if let recovery = model.rotationRecoveryAccount {
                    Section("Check Key Rotation") {
                        Text(recovery.email).font(.headline)
                        Text(recovery.apiBaseURL.deletingLastPathComponent().absoluteString)
                        Text("Sign in online to check the new key. Recovery data stays on this device until the matching key and vault are confirmed.")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                } else {
                Section("Server") {
                    Picker("Server", selection: $server) {
                        ForEach(ServerChoice.allCases) { choice in
                            Text(choice.rawValue).tag(choice)
                        }
                    }
                    if server == .selfHosted {
                        ServerURLField(selfHostedURL: $selfHostedURL)
                    }
                }
                }

                Section {
                    TextField("Email address", text: $email)
                        .disabled(model.rotationRecoveryAccount != nil)
                        .accessibilityIdentifier("login-email")
                        .fieldRole(.emailLogin)
                        .focused($focusedField, equals: .email)
                    SecureField("Master password", text: $masterPassword)
                        .accessibilityIdentifier("login-master-password")
                        .fieldRole(.unlockSecret)
                        .focused($focusedField, equals: .masterPassword)
                        .id(FocusField.masterPassword)
                        .onSubmit { if canSubmit { submit() } }
                } header: {
                    Text("Account")
                } footer: {
                    if let message = model.authError {
                        Text(message).foregroundStyle(.red)
                    }
                }

                if model.needsTwoFactor {
                    Section {
                        if model.availableTwoFactorMethods.count > 1 {
                            Picker("Method", selection: $twoFactorMethod) {
                                ForEach(model.availableTwoFactorMethods) { method in
                                    Text(method.label).tag(method)
                                }
                            }
                            .pickerStyle(.segmented)
                        }
                        if !twoFactorMethod.usesNativePrompt {
                            TextField(
                                twoFactorMethod == .yubiKeyOTP ? "Security key code" : "Verification code",
                                text: $twoFactorCode
                            )
                                .fieldRole(.oneTimeCode)
                                .focused($focusedField, equals: .twoFactorCode)
                                .id(FocusField.twoFactorCode)
                                .onSubmit { if canSubmit { submit() } }
                        }
                        Toggle("Remember this device", isOn: $rememberTwoFactor)
                        if twoFactorMethod == .email {
                            Button(emailCodeRequested ? "Resend Code" : "Send Code") {
                                requestEmailCode()
                            }
                            .disabled(model.isWorking)
                        }
                    } header: {
                        Text("Two-step Login")
                    } footer: {
                        Text(twoFactorMethod.prompt)
                    }
                }

                if model.needsNewDeviceVerification {
                    Section {
                        TextField("Verification code", text: $newDeviceCode)
                            .fieldRole(.oneTimeCode)
                            .focused($focusedField, equals: .newDeviceCode)
                            .id(FocusField.newDeviceCode)
                            .onSubmit { if canSubmit { submit() } }
                    } header: {
                        Text("Verify This Device")
                    } footer: {
                        Text("Bitwarden emailed a code to confirm this new device. Enter it to continue.")
                    }
                }

                Section {
                    Button(action: primaryAction) {
                        ZStack {
                            Text(primaryActionLabel)
                                .opacity(model.isWorking ? 0 : 1)
                            if model.isWorking { ProgressView() }
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .dimsWhenDisabled()
                    .disabled(!canSubmit)
                    if model.rotationRecoveryAccount == nil && !model.needsTwoFactor && !model.needsNewDeviceVerification {
                        Button(action: submitSSO) {
                            Text("Log in with SSO").frame(maxWidth: .infinity)
                        }
                        .controlSize(.large)
                        .disabled(!canStartSSO)
                        Button("Create Account") { model.isCreatingAccount = true }
                            .frame(maxWidth: .infinity)
                            .disabled(model.isWorking)
                        Button("Try the Demo Vault") { model.enterDemoVault() }
                            .frame(maxWidth: .infinity)
                            .disabled(model.isWorking)
                            .accessibilityIdentifier("login-demo-vault")
                    }
                    if model.needsTwoFactor || model.needsNewDeviceVerification {
                        Button("Cancel") {
                            twoFactorCode = ""
                            newDeviceCode = ""
                            model.cancelTwoFactor()
                        }
                        .frame(maxWidth: .infinity)
                    }
                }
            }
            .navigationTitle(model.rotationRecoveryAccount != nil ? "Check Key Rotation" : model.isAddingAccount ? "Add Account" : "iWarden")
            .inlineNavigationTitle()
            .toolbar {
                if model.isAddingAccount {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { model.cancelAddAccount() }
                            .keyboardShortcut(.cancelAction)
                    }
                }
            }
            // Keep the focused field visible above the keyboard; on iPhone
            // the password field otherwise ends up underneath it.
            .onChange(of: focusedField) { _, focused in
                guard let focused else { return }
                if reduceMotion {
                    proxy.scrollTo(focused, anchor: .center)
                } else {
                    withAnimation {
                        proxy.scrollTo(focused, anchor: .center)
                    }
                }
            }
            // When a challenge section appears mid-form, its code field and
            // the Verify button can land below the fold (UX-05 — the
            // screen-walker's tap on Verify failed until it scrolled). Bring
            // the field into view and hand it focus so the code can be typed
            // immediately. One runloop hop lets the section join the
            // hierarchy (and the outer onChange settle the method) first.
            .onChange(of: model.needsTwoFactor) { _, needed in
                guard needed else { return }
                Task { @MainActor in
                    revealChallenge(.twoFactorCode, proxy: proxy,
                                    focusable: !twoFactorMethod.usesNativePrompt)
                }
            }
            .onChange(of: model.needsNewDeviceVerification) { _, needed in
                guard needed else { return }
                Task { @MainActor in
                    revealChallenge(.newDeviceCode, proxy: proxy, focusable: true)
                }
            }
            .harborScreen()
            .authCardWidth()
            }
        }
        .task {
            if let recovery = model.rotationRecoveryAccount {
                email = recovery.email
                if let us = try? ServerChoice.bitwardenUS.environment(selfHostedURL: ""),
                   us.apiBaseURL == recovery.apiBaseURL, us.identityBaseURL == recovery.identityBaseURL { server = .bitwardenUS }
                else if let eu = try? ServerChoice.bitwardenEU.environment(selfHostedURL: ""),
                        eu.apiBaseURL == recovery.apiBaseURL, eu.identityBaseURL == recovery.identityBaseURL { server = .bitwardenEU }
                else { server = .selfHosted; selfHostedURL = recovery.apiBaseURL.deletingLastPathComponent().absoluteString }
                focusedField = .masterPassword
            } else { autofillFromDebugEnvironment() }
        }
        .onDisappear {
            masterPassword = ""; twoFactorCode = ""; newDeviceCode = ""
            if model.rotationRecoveryAttempt != nil { model.cancelAddAccount() }
        }
        .sheet(isPresented: $model.isCreatingAccount, onDismiss: { model.authError = nil }) {
            CreateAccountView(model: model, server: server, selfHostedURL: selfHostedURL, email: email)
        }
        .onChange(of: model.needsTwoFactor) { _, needed in
            guard needed else {
                emailCodeRequested = false
                return
            }
            // Default to the account's best supported method; email-only
            // accounts need the code requested before they can enter one.
            twoFactorMethod = model.availableTwoFactorMethods.first ?? .authenticator
            if twoFactorMethod == .email, !emailCodeRequested {
                requestEmailCode()
            }
        }
        .onChange(of: twoFactorMethod) { _, method in
            twoFactorCode = ""
            if method == .email, !emailCodeRequested {
                requestEmailCode()
            }
        }
    }

    /// Scrolls a newly revealed challenge field to the middle of the form —
    /// leaving room below for the primary button — and focuses it (UX-05).
    /// `focusable` is false for methods with no code field (FIDO2's native
    /// prompt), where focusing/scrolling a nonexistent anchor is a no-op.
    private func revealChallenge(_ field: FocusField, proxy: ScrollViewProxy, focusable: Bool) {
        if focusable { focusedField = field }
        if reduceMotion {
            proxy.scrollTo(field, anchor: .center)
        } else {
            withAnimation {
                proxy.scrollTo(field, anchor: .center)
            }
        }
    }

    private func requestEmailCode() {
        emailCodeRequested = true
        Task {
            await model.requestTwoFactorEmailCode(
                server: server,
                selfHostedURL: selfHostedURL,
                email: email,
                masterPassword: masterPassword
            )
        }
    }

    private var header: some View {
        VStack(spacing: 10) {
            BrandMark(size: 60)
            Text("iWarden")
                .font(.wardenTitle(.title))
            Text("Sign in to your Bitwarden or Vaultwarden account.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
    }

    /// The prominent button reads "Use Security Key" during a FIDO2 challenge
    /// (it triggers the native prompt), else "Verify"/"Unlock Vault".
    private var primaryActionLabel: String {
        if model.needsTwoFactor, twoFactorMethod.usesNativePrompt { return "Use Security Key" }
        return model.needsTwoFactor || model.needsNewDeviceVerification ? "Verify"
            : model.rotationRecoveryAccount != nil ? "Check Online" : "Unlock Vault"
    }

    private func primaryAction() {
        if model.needsTwoFactor, twoFactorMethod.usesNativePrompt {
            Task {
                await model.authenticateWithSecurityKey(
                    server: server, selfHostedURL: selfHostedURL, email: email,
                    masterPassword: masterPassword, rememberTwoFactor: rememberTwoFactor
                )
                if case .unlocked = model.state {
                    masterPassword = ""
                    twoFactorCode = ""
                    newDeviceCode = ""
                }
            }
            return
        }
        submit()
    }

    private func submitSSO() {
        Task {
            await model.signInWithSSO(
                server: server,
                selfHostedURL: selfHostedURL,
                email: email,
                masterPassword: masterPassword
            )
            if case .unlocked = model.state {
                masterPassword = ""
            }
        }
    }

    private func submit() {
        Task {
            await model.signIn(
                server: server,
                selfHostedURL: selfHostedURL,
                email: email,
                masterPassword: masterPassword,
                twoFactorCode: model.needsTwoFactor ? twoFactorCode : nil,
                twoFactorProvider: model.needsTwoFactor ? twoFactorMethod.rawValue : nil,
                rememberTwoFactor: rememberTwoFactor,
                newDeviceOtp: model.needsNewDeviceVerification ? newDeviceCode : nil
            )
            if case .unlocked = model.state {
                masterPassword = ""
                twoFactorCode = ""
                newDeviceCode = ""
            }
            #if DEBUG
            // Headless verification: complete a pending challenge with a
            // code computed from the fixture secret.
            if model.needsTwoFactor, twoFactorCode.isEmpty,
               let secret = ProcessInfo.processInfo.environment["IWARDEN_DEBUG_2FA_SECRET"],
               let generator = TotpGenerator(bitwardenField: secret) {
                twoFactorCode = generator.code()
                if ProcessInfo.processInfo.environment["IWARDEN_DEBUG_AUTOSUBMIT"] == "1" {
                    submit()
                }
            }
            #endif
        }
    }

    /// Development convenience: prefill and submit from the environment so
    /// the flow can be exercised headlessly against a local Vaultwarden.
    ///
    /// WARNING: this auto-submits whatever credentials the environment
    /// provides to whatever server is selected. Stripped from Release builds
    /// by `#if DEBUG`, but never point a debug build with these variables set
    /// at the production Bitwarden cloud or a real account.
    private func autofillFromDebugEnvironment() {
        #if DEBUG
        let environment = ProcessInfo.processInfo.environment
        guard let debugEmail = environment["IWARDEN_DEBUG_EMAIL"],
              let debugPassword = environment["IWARDEN_DEBUG_PASSWORD"] else { return }
        if let debugServer = environment["IWARDEN_DEBUG_SERVER_URL"] {
            server = .selfHosted
            selfHostedURL = debugServer
        }
        email = debugEmail
        masterPassword = debugPassword
        if environment["IWARDEN_DEBUG_AUTOSUBMIT"] == "1" {
            submit()
        }
        #endif
    }
}

/// The self-hosted "Server URL" row, shared by sign-in and Create Account.
/// On macOS the example URL reads as the row's *value*: trailing-aligned in
/// the user's accent, matching the accent-colored server picker value above
/// it. A `prompt` can't do that there — prompts ignore the field's alignment
/// and resolve `.tint` to the system default — so the example is a trailing
/// overlay instead. iOS keeps the conventional in-field placeholder.
struct ServerURLField: View {
    @Binding var selfHostedURL: String
    @AppStorage(AccentChoice.storageKey) private var accent: AccentChoice = .default

    var body: some View {
        #if os(macOS)
        TextField("Server URL", text: $selfHostedURL)
            .multilineTextAlignment(.trailing)
            .fieldRole(.url)
            .overlay(alignment: .trailing) {
                if selfHostedURL.isEmpty {
                    Text("https://vault.example.com")
                        .foregroundStyle(accent.color)
                        .allowsHitTesting(false)
                }
            }
        #else
        TextField(
            "Server URL",
            text: $selfHostedURL,
            prompt: Text("https://vault.example.com")
        )
        .fieldRole(.url)
        #endif
    }
}

#Preview {
    LoginView(model: AppModel())
}
