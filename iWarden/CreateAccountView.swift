import SwiftUI
import WardenCrypto

/// Registers a new account. In-app creation targets **self-hosted** servers
/// (see `WardenClient.createAccount`); for Bitwarden cloud — which requires a
/// captcha iWarden can't present — it points the user to the web instead.
struct CreateAccountView: View {
    @Bindable var model: AppModel
    // Server + URL are editable here (initialized from the sign-in screen) so
    // the sheet is self-contained — the user can pick/fix the server without
    // backing out, rather than silently inheriting a stale or wrong URL.
    @State private var server: ServerChoice
    @State private var selfHostedURL: String
    @State private var email: String
    @State private var masterPassword = ""
    @State private var confirmPassword = ""
    @State private var hint = ""
    @State private var name = ""
    @Environment(\.dismiss) private var dismiss

    init(model: AppModel, server: ServerChoice, selfHostedURL: String, email: String) {
        self.model = model
        _server = State(initialValue: server)
        _selfHostedURL = State(initialValue: selfHostedURL)
        _email = State(initialValue: email)
    }

    private var strength: PasswordStrength.Rating { PasswordStrength.rating(masterPassword) }

    private var canSubmit: Bool {
        server == .selfHosted
            && !selfHostedURL.isEmpty
            && !email.isEmpty
            && masterPassword.count >= 8
            && masterPassword == confirmPassword
            && strength > .veryWeak
            && !model.isWorking
    }

    var body: some View {
        NavigationStack {
            Form {
                serverSection
                if server == .selfHosted {
                    formFields
                } else {
                    cloudNotice
                }
            }
            // Grouped, not the macOS default columns style: the label column
            // would exceed the sheet's width and clip the leading labels.
            .formStyle(.grouped)
            .sheetTitle("Create Account")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
            .harborScreen()
            .authCardWidth()
        }
        .macSheetFrame(width: 460, height: 580)
    }

    @ViewBuilder
    private var serverSection: some View {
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

    @ViewBuilder
    private var formFields: some View {
        Section {
            TextField("Email address", text: $email)
                .fieldRole(.emailLogin)
            TextField("Name (optional)", text: $name)
                .fieldRole(.personName)
        } header: {
            Text("Account")
        }

        Section {
            SecureField("Master password", text: $masterPassword)
                .fieldRole(.password)
            SecureField("Confirm master password", text: $confirmPassword)
                .fieldRole(.password)
            if !masterPassword.isEmpty {
                MasterPasswordStrengthRow(rating: strength)
            }
            TextField("Password hint (optional)", text: $hint)
        } header: {
            Text("Master Password")
        } footer: {
            VStack(alignment: .leading, spacing: 4) {
                Text("Your master password can't be recovered. If you forget it, your vault can't be decrypted. Use something strong and memorable.")
                if !confirmPassword.isEmpty && masterPassword != confirmPassword {
                    Text("Passwords don't match.").foregroundStyle(.red)
                }
                if let message = model.authError {
                    Text(message).foregroundStyle(.red)
                }
            }
        }

        Section {
            Button(action: submit) {
                ZStack {
                    Text("Create Account").opacity(model.isWorking ? 0 : 1)
                    if model.isWorking { ProgressView() }
                }
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .dimsWhenDisabled()
            .disabled(!canSubmit)
        }
    }

    @ViewBuilder
    private var cloudNotice: some View {
        Section {
            Text("iWarden can create accounts on **self-hosted** servers. On \(displayServer), sign up on the web first (it requires a captcha iWarden can't show), then come back and sign in.")
            Link("Open \(displayServer)", destination: cloudSignupURL)
        }
    }

    private var displayServer: String { server.rawValue }

    private var cloudSignupURL: URL {
        switch server {
        case .bitwardenEU: URL(string: "https://vault.bitwarden.eu/#/register")!
        default: URL(string: "https://vault.bitwarden.com/#/register")!
        }
    }

    private func submit() {
        Task {
            await model.createAccount(
                server: server, selfHostedURL: selfHostedURL,
                email: email, masterPassword: masterPassword,
                hint: hint, name: name
            )
        }
    }
}

/// A compact strength bar + label for the master password.
private struct MasterPasswordStrengthRow: View {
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
