import SwiftUI
import WardenAPI
import WardenSecurity

/// A login's previous passwords (Bitwarden keeps the five most recent, adding
/// one each time the password changes). Each can be revealed, copied, or restored as
/// the current password. Reached from the item detail, so it's already past
/// the master-password re-prompt gate.
struct PasswordHistoryView: View {
    let model: AppModel
    let item: VaultItem
    let session: VaultSession

    @State private var pendingRestore: Entry?
    @Environment(\.dismiss) private var dismiss

    /// A decrypted history entry. `password` is decrypted here for display and
    /// restore; it lives only for the lifetime of this sheet.
    struct Entry: Identifiable {
        let id = UUID()
        let date: Date?
        let password: String
    }

    /// Newest first.
    private var entries: [Entry] {
        PasswordHistoryEntry.newestFirst(item.passwordHistory ?? []).map {
            Entry(date: PasswordHistoryEntry.date(from: $0.lastUsedDate),
                  password: session.decryptField($0.password, for: item) ?? "")
        }
    }

    private var canRestore: Bool { session.canSync && session.canEdit(item) }

    var body: some View {
        NavigationStack {
            content
                .sheetTitle("Password History")
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        // UX-39: Done only dismisses, so it takes Escape.
                        Button("Done") { dismiss() }
                            .keyboardShortcut(.cancelAction)
                    }
                }
        }
        .confirmationDialog(
            "Restore this password?",
            isPresented: Binding(
                get: { pendingRestore != nil },
                set: { if !$0 { pendingRestore = nil } }
            ),
            titleVisibility: .visible,
            presenting: pendingRestore
        ) { entry in
            Button("Restore Password") {
                Task {
                    if await model.restorePassword(item, to: entry.password) { dismiss() }
                }
            }
        } message: { _ in
            Text("This replaces the current password. The current one is added to history, so you can undo it.")
        }
    }

    @ViewBuilder
    private var content: some View {
        if entries.isEmpty {
            ContentUnavailableView(
                "No History",
                systemImage: "clock.arrow.circlepath",
                description: Text("Previous passwords appear here after you change this login's password.")
            )
        } else {
            Form {
                Section {
                    ForEach(entries) { entry in
                        PasswordHistoryRow(
                            model: model,
                            authorization: session.authorization,
                            entry: entry,
                            canRestore: canRestore,
                            isWorking: model.isWorking
                        ) { pendingRestore = entry }
                    }
                } footer: {
                    Text("Up to five previous passwords, newest first. Restoring one makes it current again.")
                }
            }
            .harborScreen()
        }
    }
}

private struct PasswordHistoryRow: View {
    let model: AppModel
    let authorization: SessionAuthorization
    let entry: PasswordHistoryView.Entry
    let canRestore: Bool
    let isWorking: Bool
    let onRestore: () -> Void

    @State private var revealed = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(revealed ? entry.password : String(repeating: "•", count: 10))
                    .font(.body.monospaced())
                    // No .textSelection here: the system Copy it enables bypasses
                    // Clipboard.copyExpiring, so the value would be written with no
                    // expiry, no .localOnly, and no concealed type. Use the copy button.
                    .lineLimit(1)
                Spacer(minLength: 8)
                Button(revealed ? "Hide" : "Reveal", systemImage: revealed ? "eye.slash" : "eye") {
                    if revealed { revealed = false }
                    else { try? model.withVaultDisclosure(authorization: authorization) { _ in revealed = true } }
                }
                .labelStyle(.iconOnly)
                .buttonStyle(.borderless)
                Button("Copy", systemImage: "doc.on.doc") {
                    model.copyVaultValue(authorization: authorization) { _ in entry.password }
                }
                    .labelStyle(.iconOnly)
                    .buttonStyle(.borderless)
                    .help("Copy this password (clipboard clears after 60 seconds)")
            }
            HStack {
                if let date = entry.date {
                    Text("Changed \(date.formatted(date: .abbreviated, time: .shortened))")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if canRestore {
                    Button("Restore", systemImage: "arrow.uturn.backward", action: onRestore)
                        .buttonStyle(.borderless)
                        .disabled(isWorking)
                }
            }
        }
        .padding(.vertical, 2)
    }
}
