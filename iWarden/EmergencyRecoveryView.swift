import SwiftUI
import WardenAPI
import WardenCrypto

/// Read-only view of a grantor's vault via emergency access: fetches the
/// grantor's ciphers plus their user key (RSA-wrapped to this account),
/// unwraps the key, and decrypts under it. Purely read-only — no writes are
/// offered on someone else's vault.
struct EmergencyRecoveryView: View {
    let model: AppModel
    let session: VaultSession
    let grantor: EmergencyAccessGrantor

    @State private var items: [VaultItem] = []
    @State private var grantorKey: SymmetricCryptoKey?
    @State private var isLoading = true
    @State private var errorMessage: String?
    @State private var selected: VaultItem?

    var body: some View {
        Group {
            if isLoading {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let errorMessage {
                ContentUnavailableView("Couldn't Load Vault", systemImage: "exclamationmark.triangle", description: Text(errorMessage))
            } else if items.isEmpty {
                ContentUnavailableView("Empty Vault", systemImage: "tray", description: Text("This account has no items."))
            } else {
                List(items) { item in
                    Button { selected = item } label: {
                        Label(item.name, systemImage: item.iconName)
                            .foregroundStyle(.primary)
                    }
                }
                .harborScreen()
            }
        }
        #if os(macOS)
        .frame(minWidth: 420, minHeight: 420)
        #endif
        .navigationTitle(grantor.email)
        .inlineNavigationTitle()
        .task { await load() }
        .sheet(item: $selected) { item in
            if let grantorKey {
                EmergencyItemDetailView(item: item, grantorKey: grantorKey).formStyle(.grouped)
            }
        }
    }

    private func load() async {
        guard let client = session.client, let token = session.accessToken else {
            isLoading = false
            errorMessage = "You're offline."
            return
        }
        defer { isLoading = false }
        do {
            let view = try await client.emergencyAccessView(id: grantor.id, accessToken: token)
            guard let rsa = model.accountRsaPrivateKey() else {
                errorMessage = "Your key is unavailable."
                return
            }
            let key = try rsa.decryptSharedKey(EncString(parsing: view.keyEncrypted))
            grantorKey = key
            items = VaultItem.items(from: view.ciphers, userKey: key)
        } catch {
            errorMessage = "Couldn't open \(grantor.email)'s vault."
        }
    }
}

/// Minimal read-only item detail for a recovered vault. Fields already decrypt
/// under the grantor key at map time; the password stays encrypted until
/// revealed.
private struct EmergencyItemDetailView: View {
    let item: VaultItem
    let grantorKey: SymmetricCryptoKey

    @State private var revealed = false
    @Environment(\.dismiss) private var dismiss

    private var password: String? {
        guard let encrypted = item.encryptedPassword,
              let parsed = try? EncString(parsing: encrypted) else { return nil }
        return try? grantorKey.decryptUTF8(parsed)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Label(item.name, systemImage: item.iconName).font(.headline)
                }
                if let username = item.username, !username.isEmpty {
                    Section("Username") {
                        copyRow(username)
                    }
                }
                if let password, !password.isEmpty {
                    Section("Password") {
                        HStack {
                            Text(revealed ? password : String(repeating: "•", count: 10))
                                .font(.body.monospaced())
                                // No .textSelection here: the system Copy it enables bypasses
                                // Clipboard.copyExpiring, so the value would be written with no
                                // expiry, no .localOnly, and no concealed type. Use the copy button.
                            Spacer(minLength: 8)
                            Button(revealed ? "Hide" : "Reveal", systemImage: revealed ? "eye.slash" : "eye") {
                                revealed.toggle()
                            }
                            .labelStyle(.iconOnly).buttonStyle(.borderless)
                            Button("Copy", systemImage: "doc.on.doc") { Clipboard.copyExpiring(password) }
                                .labelStyle(.iconOnly).buttonStyle(.borderless)
                        }
                    }
                }
                if let uri = item.uri, !uri.isEmpty {
                    Section("Website") { Text(uri).textSelection(.enabled) }
                }
                if let notes = item.notes, !notes.isEmpty {
                    Section("Notes") { Text(notes).textSelection(.enabled) }
                }
            }
            .harborScreen()
            .harborSectionSpacing()
            .sheetTitle("Item")
            .toolbar {
                // UX-39: Done only dismisses, so it takes Escape.
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                        .keyboardShortcut(.cancelAction)
                }
            }
        }
    }

    private func copyRow(_ value: String) -> some View {
        HStack {
            Text(value).textSelection(.enabled)
            Spacer(minLength: 8)
            Button("Copy", systemImage: "doc.on.doc") { Clipboard.copyExpiring(value) }
                .labelStyle(.iconOnly).buttonStyle(.borderless)
        }
    }
}
