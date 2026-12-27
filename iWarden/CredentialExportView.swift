// The SDK manager predates Sendable annotations. Access is serialized by the
// main-actor transfer model, with one request followed by one handoff.
@preconcurrency import AuthenticationServices
import SwiftUI

struct CredentialExportView: View {
    let session: VaultSession
    @Bindable var transfer: CredentialExportModel
    @Environment(\.credentialExportManager) private var manager

    var body: some View {
        Form {
            Section("Source") {
                Text(session.email)
                Text(session.client?.environment.apiBaseURL.absoluteString ?? "Offline").font(.caption).foregroundStyle(.secondary)
            }
            switch transfer.phase {
            case .selection:
                Section {
                    ForEach(CredentialExportModel.eligibleItems(in: session)) { item in
                        Toggle(item.name, isOn: Binding(get: { transfer.selectedIDs.contains(item.id) }, set: { selected in
                            if selected { transfer.selectedIDs.insert(item.id) } else { transfer.selectedIDs.remove(item.id) }
                        }))
                    }
                } header: { Text("Choose Items") } footer: {
                    Text("Passwords, supported passkeys, verification codes and notes can be transferred. Shared items, archived items, cards, identities and SSH keys stay in this vault.")
                        .fixedSize(horizontal: false, vertical: true)
                }
                Section {
                    Button("Review Transfer (\(transfer.selectedIDs.count))") { transfer.prepareSelection(session: session) }
                        .disabled(transfer.selectedIDs.isEmpty || !session.canSync || session.isDemo)
                    if !session.canSync { Text("Connect to your account to transfer credentials.") }
                }
            case .preview:
                Section("Transfer Preview") { Text("\(transfer.itemCount) items ready to transfer") }
                omissions
                Section {
                    Button(transfer.omissions.isEmpty ? "Choose Destination App…" : "Continue with These Omissions…") {
                        transfer.handoff(request: { try await manager.requestExport().formatVersion },
                            send: { try await manager.exportCredentials($0) })
                    }
                } footer: {
                    Text("The system sends the credentials directly to the app you choose. Keep your original vault until you have checked the transferred items.")
                        .fixedSize(horizontal: false, vertical: true)
                }
            case .preparing, .requesting, .sending:
                Section { ProgressView(transfer.phase == .preparing ? "Preparing credentials…" : "Transferring credentials…") }
            case .finished:
                Section { Label("Credentials handed to the destination app", systemImage: "checkmark.circle") }
                Text("Open that app to finish importing and check your items.")
            case .failed, .cancelled:
                Section { Text(transfer.message ?? "The transfer could not be completed.") }
                omissions
            }
            if transfer.phase != .finished, transfer.phase != .cancelled {
                Section { Button("Cancel Transfer", role: .cancel) { transfer.cancel() } }
            }
        }
        .harborScreen().harborSectionSpacing()
        .navigationTitle("Transfer to Another App").inlineNavigationTitle()
        .onDisappear { transfer.reset() }
    }

    @ViewBuilder private var omissions: some View {
        if !transfer.omissions.isEmpty {
            Section("Not preserved") { ForEach(transfer.omissions, id: \.self) { Text($0) } }
        }
    }
}
