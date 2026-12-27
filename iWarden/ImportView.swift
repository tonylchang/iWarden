import SwiftUI
import UniformTypeIdentifiers
import WardenPortability
import WardenSecurity

/// Imports a file exported from another password manager. The user picks the
/// source app (files don't self-identify), then a file; a password-protected
/// Bitwarden JSON export prompts for its password. Shows a result summary.
struct ImportView: View {
    let model: AppModel
    let session: VaultSession

    enum Source: String, CaseIterable, Identifiable {
        case bitwarden = "Bitwarden"
        case lastpass = "LastPass"
        case onePassword = "1Password"
        case applePasswords = "Apple Passwords"

        var id: String { rawValue }

        var contentTypes: [UTType] {
            switch self {
            case .bitwarden: [.json, .commaSeparatedText]
            case .onePassword: [.commaSeparatedText, .onePux]
            default: [.commaSeparatedText]
            }
        }

        var hint: String {
            switch self {
            case .bitwarden: "A Bitwarden `.json` (encrypted or not) or `.csv` export."
            case .lastpass: "A LastPass `.csv` export."
            case .onePassword: "A 1Password `.csv` or `.1pux` export."
            case .applePasswords: "An Apple Passwords or iCloud Keychain `.csv` export."
            }
        }
    }

    @State private var source: Source = .bitwarden
    @State private var showingFilePicker = false
    @State private var pendingPasswordData: Data?
    @State private var password = ""
    @State private var isWorking = false
    @State private var operation = SessionAuthorization()
    @State private var work: Task<Void, Never>?

    /// Upper bound on a file we'll even read into memory, matching
    /// `ZipLimits.maxArchiveBytes` — the largest any importer accepts.
    private static let maxImportBytes = 512 * 1024 * 1024
    @State private var deduplicate = false
    @State private var summary: ImportCoordinator.Summary?
    @State private var errorMessage: String?

    var body: some View {
        Form {
            if let summary {
                resultSection(summary)
            } else if pendingPasswordData != nil {
                passwordSection
            } else {
                chooseSection
            }
        }
        .harborScreen()
        .onAppear { if !operation.isActive { operation = SessionAuthorization() } }
        .onDisappear {
            model.fileImport.cancel(authorization: operation)
            operation.revoke()
            work?.cancel()
            work = nil
            isWorking = false
            pendingPasswordData = nil
            password = ""
        }
        .navigationTitle("Import")
        .inlineNavigationTitle()
        .fileImporter(
            isPresented: $showingFilePicker,
            allowedContentTypes: source.contentTypes,
            allowsMultipleSelection: false
        ) { result in
            start { await handlePickedFile(result) }
        }
        .alert(
            "Import Failed",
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

    // MARK: Sections

    private var chooseSection: some View {
        Section {
            Picker("From", selection: $source) {
                ForEach(Source.allCases) { Text($0.rawValue).tag($0) }
            }
            Toggle("Skip items already in my vault", isOn: $deduplicate)
            Button {
                showingFilePicker = true
            } label: {
                HStack {
                    Text("Choose File…")
                    if isWorking {
                        Spacer()
                        ProgressView()
                    }
                }
            }
            .disabled(isWorking || !session.canSync)
        } header: {
            Text("Import From")
        } footer: {
            Text(session.canSync ? source.hint : "Connect to your account to import.")
        }
    }

    private var passwordSection: some View {
        Section {
            SecureField("Export password", text: $password)
            Button {
                if let data = pendingPasswordData {
                    start { await importBitwardenJSON(data, unlock: .password(password)) }
                }
            } label: {
                HStack {
                    Text("Import")
                    if isWorking {
                        Spacer()
                        ProgressView()
                    }
                }
            }
            .disabled(isWorking || password.isEmpty)
            Button("Cancel", role: .cancel) {
                pendingPasswordData = nil
                password = ""
            }
        } header: {
            Text("Password Required")
        } footer: {
            Text("This file is password-protected. Enter the password it was exported with.")
        }
    }

    private func resultSection(_ summary: ImportCoordinator.Summary) -> some View {
        Section {
            LabeledContent("Items imported", value: "\(summary.imported)")
            if summary.foldersCreated > 0 {
                LabeledContent("Folders created", value: "\(summary.foldersCreated)")
            }
            if !summary.failedFolders.isEmpty {
                LabeledContent("Folders not created", value: "\(summary.failedFolders.count)").foregroundStyle(.orange)
            }
            if summary.skippedDuplicates > 0 {
                LabeledContent("Skipped (already in vault)", value: "\(summary.skippedDuplicates)")
            }
            if !summary.failed.isEmpty {
                LabeledContent("Failed", value: "\(summary.failed.count)").foregroundStyle(.orange)
                ForEach(Array(summary.failed.enumerated()), id: \.offset) { _, item in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(item.name).font(.footnote)
                        Text(item.reason).font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
        } header: {
            Label("Import Complete", systemImage: "checkmark.circle")
        } footer: {
            if summary.usedFallback {
                Text("The server doesn't support bulk import, so items were added one at a time.")
            }
        }
    }

    private func check() throws {
        try session.authorization.check()
        try operation.check()
    }

    private func start(_ action: @escaping @MainActor () async -> Void) {
        guard !isWorking, (try? check()) != nil else { return }
        isWorking = true
        let lease = operation
        work = Task {
            await action()
            if operation == lease { isWorking = false; work = nil }
        }
    }

    // MARK: Actions

    private func handlePickedFile(_ result: Result<[URL], Error>) async {
        guard (try? check()) != nil else { return }
        guard case let .success(urls) = result, let url = urls.first else { return }

        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }

        // The importers' own caps (512 MB archive, 64 MB CSV) only apply once
        // the file is already resident, so check the size before reading it.
        let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
        guard size <= Self.maxImportBytes else {
            errorMessage = "That file is too large to import."
            return
        }

        guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else {
            errorMessage = "Couldn't read the selected file."
            return
        }

        // Bitwarden JSON can be encrypted; detect and route accordingly.
        if source == .bitwarden, url.pathExtension.lowercased() == "json" {
            do {
                switch try BitwardenJSONImporter.inspect(data) {
                case .unencrypted:
                    await importBitwardenJSON(data, unlock: .none)
                case .accountEncrypted:
                    await importBitwardenJSON(data, unlock: .userKey(session.userKey))
                case .passwordProtected:
                    try check()
                    pendingPasswordData = data
                }
            } catch {
                errorMessage = "This doesn't look like a Bitwarden JSON export."
            }
            return
        }

        // Everything else is a CSV importer, except a 1Password .1pux (a ZIP).
        do {
            let is1pux = source == .onePassword && url.pathExtension.lowercased() == "1pux"
            let importer: VaultImporter = switch source {
            case .bitwarden: BitwardenCSVImporter()
            case .lastpass: LastPassCSVImporter()
            case .onePassword: is1pux ? OnePassword1puxImporter() : OnePasswordCSVImporter()
            case .applePasswords: ApplePasswordsCSVImporter()
            }
            // `View` is @MainActor, so parsing here would run on the main
            // thread: a large archive or CSV freezes the UI with no progress
            // and no cancel (the ProgressView can't even render, because the
            // main thread never yields). Importers are value types over
            // Sendable state, so the work moves off cleanly.
            let vault = try await Task.detached(priority: .userInitiated) {
                try importer.parse(data)
            }.value
            try check()
            await runImport(vault)
        } catch {
            guard (try? check()) != nil else { return }
            errorMessage = "Couldn't read that file as a \(source.rawValue) export."
        }
    }

    private func importBitwardenJSON(_ data: Data, unlock: BitwardenJSONImporter.Unlock) async {
        do {
            // Off the main actor: this path includes PBKDF2 for a
            // password-protected export, which is CPU-bound by design.
            let vault = try await Task.detached(priority: .userInitiated) {
                try BitwardenJSONImporter().parse(data, unlock: unlock)
            }.value
            try check()
            await runImport(vault)
        } catch {
            guard (try? check()) != nil else { return }
            errorMessage = (error as? LocalizedError)?.errorDescription
                ?? "Couldn't read the file (wrong password, or it's not a Bitwarden export)."
        }
    }

    private func runImport(_ vault: PortableVault) async {
        do {
            try check()
            let result = try await model.fileImport.run(vault, session: session, deduplicate: deduplicate, authorization: operation)
            try check()
            summary = result
            pendingPasswordData = nil
            password = ""
            await model.refresh()  // pull the newly created items
        } catch {
            guard (try? check()) != nil else { return }
            errorMessage = (error as? LocalizedError)?.errorDescription ?? "Import failed."
        }
    }
}

private extension UTType {
    /// 1Password's `.1pux` export (a ZIP); falls back to the generic ZIP type
    /// so the file picker can still select it if the dynamic type is absent.
    static let onePux = UTType(filenameExtension: "1pux") ?? .zip
}
