import SwiftUI

struct CredentialImportView: View {
    let app: AppModel
    @Bindable var transfer: CredentialImportModel

    var body: some View {
        NavigationStack {
            Form {
                switch transfer.phase {
                case .choosingAccount:
                    Section("Import into") {
                        ForEach(app.knownAccounts) { account in
                            Button {
                                transfer.select(profileID: account.profileId)
                                app.switchTo(profileId: account.profileId)
                                app.resumeCredentialImport()
                            } label: {
                                VStack(alignment: .leading) {
                                    Text(account.email)
                                    Text(account.server).font(.caption).foregroundStyle(.secondary)
                                }
                            }
                        }
                        Button("Sign In to Another Account") {
                            transfer.select(profileID: nil)
                            app.addAccount()
                        }
                    }
                case .receiving:
                    Section { ProgressView("Receiving credentials…") }
                case .waitingForConnection:
                    Section("Destination") { Text(transfer.accountEmail) }
                    Section {
                        ProgressView("Connecting to your account…")
                        Button("Retry Connection") { Task { await app.refresh() } }
                    } footer: {
                        Text("Credentials will be received after your account reconnects. You can cancel and try again later.")
                    }
                case .preview, .importing:
                    Section("Destination") {
                        Text(transfer.accountEmail)
                        Text(transfer.accountServer).font(.caption).foregroundStyle(.secondary)
                    }
                    Section("Items (\(transfer.itemNames.count))") {
                        ForEach(Array(transfer.itemNames.prefix(100).enumerated()), id: \.offset) { _, name in Text(name) }
                        if transfer.itemNames.count > 100 { Text("And \(transfer.itemNames.count - 100) more") }
                    }
                    if !transfer.omissions.isEmpty {
                        Section("Not preserved") {
                            ForEach(transfer.omissions, id: \.self) { Text($0) }
                        }
                    }
                    Section {
                        Toggle("Skip items with matching names and accounts", isOn: $transfer.deduplicate)
                        if transfer.deduplicate {
                            Text("Items with the same name, username and first website are skipped, even if their passwords or passkeys differ.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Button(transfer.omissions.isEmpty ? "Import Items" : "Import with These Omissions") {
                            transfer.confirm { await app.refresh() }
                        }
                        .disabled(transfer.itemNames.isEmpty || transfer.isBusy)
                        if transfer.isBusy { ProgressView("Importing…") }
                    } footer: {
                        Text("New items are added to this account. Existing items are not replaced. Keep the source app until you have checked the imported items.")
                    }
                    .disabled(transfer.isBusy)
                case .finished:
                    if let summary = transfer.summary {
                        Section("Import Complete") {
                            Text("\(summary.imported) items imported")
                            Text("\(summary.skippedDuplicates) existing items skipped")
                            if summary.failedItems > 0 { Text("\(summary.failedItems) items could not be imported") }
                            if summary.failedFolders > 0 { Text("\(summary.failedFolders) folders could not be created") }
                        }
                    }
                case .failed:
                    Section { Text(transfer.message ?? "The transfer could not be completed.") }
                default: EmptyView()
                }
            }
            .harborScreen()
            .navigationTitle("Import Credentials")
            .inlineNavigationTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(transfer.phase == .finished || transfer.phase == .failed ? "Done" : "Cancel") { transfer.cancel() }
                }
            }
        }
        .frame(minWidth: 360, idealWidth: 480, minHeight: 360, idealHeight: 540)
        .onDisappear {
            if transfer.phase != .waitingForUnlock, transfer.phase != .idle { transfer.cancel() }
        }
    }
}
