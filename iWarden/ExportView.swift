import SwiftUI
import SwiftData
import UniformTypeIdentifiers
import WardenSecurity
import WardenStore
import WardenVault

/// Exports the vault. Account-encrypted JSON is the default; password-protected
/// JSON is portable; unencrypted JSON and CSV write secrets in the clear and
/// sit behind a destructive confirmation.
struct ExportView: View {
    let model: AppModel
    let session: VaultSession

    private enum Choice: Hashable {
        case account, password, plaintext, csv

        /// Whether choosing this writes secrets in plain text.
        var isPlaintext: Bool { self == .plaintext || self == .csv }
    }

    @State private var choice: Choice = .account
    @State private var password = ""
    @State private var isWorking = false
    @State private var confirmingPlaintext = false
    @State private var document: ExportFileDocument?
    @State private var suggestedName = "iwarden-export-encrypted.json"
    @State private var contentType: UTType = .json
    @State private var showingExporter = false
    @State private var errorMessage: String?
    @State private var omissions: [String] = []
    @State private var confirmingOmissions = false
    @Environment(\.dismiss) private var dismiss

    private var passwordMissing: Bool { choice == .password && password.isEmpty }

    var body: some View {
        Form {
            Section {
                Picker("Format", selection: $choice) {
                    Text("Encrypted JSON (this account)").tag(Choice.account)
                    Text("Password-protected JSON").tag(Choice.password)
                    Text("Unencrypted JSON").tag(Choice.plaintext)
                    Text("Unencrypted CSV").tag(Choice.csv)
                }
                .pickerStyle(.inline)
            } header: {
                Text("Format")
            } footer: {
                footer
            }

            if choice == .password {
                Section {
                    SecureField("Export password", text: $password)
                } footer: {
                    Text("You'll need this password to restore the file. It can be imported into any account; it isn't your master password.")
                }
            }

            Section {
                Button {
                    if choice.isPlaintext {
                        confirmingPlaintext = true
                    } else {
                        Task { await prepareExport() }
                    }
                } label: {
                    HStack {
                        Text("Export…")
                        if isWorking {
                            Spacer()
                            ProgressView()
                        }
                    }
                }
                .disabled(isWorking || !session.canSync || passwordMissing)
            } footer: {
                if !session.canSync {
                    Text("Connect to your account to export.")
                }
            }
        }
        .harborScreen()
        .harborSectionSpacing()
        .navigationTitle("Export Vault")
        .inlineNavigationTitle()
        .confirmationDialog(
            "Export an unencrypted vault?",
            isPresented: $confirmingPlaintext,
            titleVisibility: .visible
        ) {
            Button("Export Plain Text", role: .destructive) {
                Task { await prepareExport() }
            }
        } message: {
            Text("The file will contain your logins and other secrets in plain text. Store it somewhere safe and delete it when you're done.")
        }
        .confirmationDialog(
            "This export is incomplete",
            isPresented: $confirmingOmissions,
            titleVisibility: .visible
        ) {
            Button("Export with These Omissions") { showingExporter = true }
            Button("Cancel", role: .cancel) { document = nil; omissions = [] }
        } message: {
            Text("Some data will not be preserved:\n\n" + omissions.joined(separator: "\n")
                + "\n\nKeep another backup for the omitted data.")
        }
        .fileExporter(
            isPresented: $showingExporter,
            document: document,
            contentType: contentType,
            defaultFilename: suggestedName
        ) { result in
            document = nil  // drop the in-memory export once written/cancelled
            omissions = []
            if case let .failure(error) = result {
                errorMessage = error.localizedDescription
            } else {
                dismiss()
            }
        }
        .alert(
            "Export Failed",
            isPresented: Binding(
                get: { errorMessage != nil },
                set: { if !$0 { errorMessage = nil } }
            )
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(errorMessage ?? "")
        }
    }

    @ViewBuilder
    private var footer: some View {
        switch choice {
        case .account:
            Text("Encrypted with your account key. Only this account can restore it.")
        case .password:
            Text("Encrypted with a password you choose. Restorable to any account with the password.")
        case .plaintext:
            plaintextWarning("Every password, note, and card is written in plain text.")
        case .csv:
            plaintextWarning("Plain-text CSV of logins and notes (cards and identities are not included).")
        }
    }

    private func plaintextWarning(_ text: String) -> some View {
        Label(text, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
    }

    private func mode() -> ExportService.Mode {
        switch choice {
        case .account: .encrypted
        case .password: .passwordProtected(password)
        case .plaintext: .plaintext
        case .csv: .csv
        }
    }

    private func prepareExport() async {
        isWorking = true
        defer { isWorking = false }
        do {
            let selectedMode = mode()
            let (prepared, file) = try await model.prepareVaultExport(session: session, mode: selectedMode)
            try session.authorization.check()
            document = file
            suggestedName = prepared.filename
            omissions = prepared.omissions
            contentType = selectedMode == .csv ? .commaSeparatedText : .json
            if omissions.isEmpty { showingExporter = true }
            else { confirmingOmissions = true }
        } catch is CancellationError {
            document = nil
            omissions = []
        } catch {
            errorMessage = (error as? LocalizedError)?.errorDescription ?? "Export failed."
        }
    }
}

/// Retains the account and unlock authorization for a system save callback.
struct VaultFileAccess: Sendable {
    private let account: VaultAccountContext
    private let authorization: SessionAuthorization
    private let container: ModelContainer
    private let securityLock: URL?

    @MainActor
    init(account: VaultAccountContext, authorization: SessionAuthorization, store: VaultStore) {
        self.account = account
        self.authorization = authorization
        container = store.container
        securityLock = store.accountSecurityLockURL
    }

    func makeFileWrapper(data: Data) throws -> FileWrapper {
        try authorization.check()
        func deliver() throws -> FileWrapper {
            try account.validatePersisted(in: container)
            return try authorization.withAuthorization { FileWrapper(regularFileWithContents: data) }
        }
        do {
            guard let url = securityLock else { return try deliver() }
            return try ProcessFileLock.withLock(at: url, mode: .shared, timeout: .zero, deliver)
        } catch ProcessFileLock.Failure.timeout {
            throw ExportService.Failure.accountSecurityBusy
        } catch VaultUnlockError.accountChanged {
            throw ExportService.Failure.accountChanged
        }
    }
}

/// A file wrapper backing `.fileExporter` for JSON or CSV exports.
struct ExportFileDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.json, .commaSeparatedText] }

    private let data: Data
    private let access: VaultFileAccess?

    @MainActor
    init(data: Data, account: VaultAccountContext, authorization: SessionAuthorization, store: VaultStore) {
        self.data = data
        access = VaultFileAccess(account: account, authorization: authorization, store: store)
    }

    init(configuration: ReadConfiguration) throws {
        data = configuration.file.regularFileContents ?? Data()
        access = nil  // An existing file is already outside the vault.
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        try makeFileWrapper()
    }

    func makeFileWrapper() throws -> FileWrapper {
        try access?.makeFileWrapper(data: data) ?? FileWrapper(regularFileWithContents: data)
    }
}
