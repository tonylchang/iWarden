import SwiftUI
import UniformTypeIdentifiers

struct PendingChangesView: View {
    @Bindable var model: PendingChangesModel
    @Environment(\.dismiss) private var dismiss
    @State private var decision: PendingChangesModel.Decision = .discard
    @State private var selected: PendingChangesModel.Change?
    @State private var recovery: EncryptedPendingRecoveryDocument?
    @State private var exporting = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text(model.email).font(.headline).textSelection(.enabled)
                    Text("An unconfirmed save may already be on the server. Checking the server does not resend any edits. Keep this account signed in until its changes are recovered.")
                    Button("Check Server", systemImage: "arrow.clockwise") { model.requestServerCheck() }
                        .disabled(model.busy)
                }
                if let error = model.error { Section { Text(error).foregroundStyle(.red) } }
                Section("Saved on This Device") {
                    if model.changes.isEmpty { Text("No pending changes.").foregroundStyle(.secondary) }
                    ForEach(model.changes) { change in
                        VStack(alignment: .leading, spacing: 8) {
                            Text(change.title).font(.headline)
                            Text(change.date, style: .date).font(.caption).foregroundStyle(.secondary)
                            Text(change.unreadable ? "This edit couldn't be read. Its original encrypted data is still saved."
                                 : change.uncertain ? "The server's confirmation was lost. This edit will not be sent again automatically."
                                 : "Waiting to sync.")
                            HStack {
                                if change.uncertain && !change.unreadable {
                                    Button("Retry…") { decision = .retry; selected = change }
                                        .disabled(model.checkedAt == nil)
                                        .help("Check the server before deciding whether to retry.")
                                }
                                Button("Discard Local Edit…", role: .destructive) { decision = .discard; selected = change }
                            }.disabled(model.busy)
                        }.padding(.vertical, 4)
                    }
                }
                Section {
                    Button("Save Encrypted Recovery Copy…", systemImage: "square.and.arrow.up") {
                        do { recovery = EncryptedPendingRecoveryDocument(data: try model.encryptedRecoveryCopy()); exporting = true }
                        catch { model.error = AppModel.describe(error) }
                    }
                    Text("This copy contains encrypted edit data and needs this account's vault key. It is not a complete vault backup.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                if let date = model.checkedAt {
                    Section("Personal Items on the Server") {
                        Text("Checked \(date.formatted(date: .abbreviated, time: .shortened)). Review the relevant item before deciding; similar names do not establish whether a save succeeded.")
                            .font(.footnote)
                        ForEach(model.serverItems) { item in
                            VStack(alignment: .leading) {
                                Text(item.name)
                                if let username = item.username { Text(username).font(.caption).foregroundStyle(.secondary) }
                            }
                        }
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle("Pending Changes")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
            .overlay { if model.busy { ProgressView().accessibilityLabel("Checking saved changes") } }
            .confirmationDialog(decision == .retry ? "Retry this unconfirmed save?" : "Discard this local edit?",
                isPresented: Binding(get: { selected != nil }, set: { if !$0 { selected = nil } }), titleVisibility: .visible) {
                    if let selected {
                        Button(decision == .retry ? "Retry Save" : "Discard Local Edit", role: .destructive) {
                            let confirmed = selected; let choice = decision
                            self.selected = nil
                            model.requestResolution(confirmed, decision: choice)
                        }
                    }
                } message: {
                    Text(decision == .retry
                        ? "The previous save may already have succeeded. Retrying can create a duplicate or replace a newer version. Check the server first."
                        : "The saved local edit will be permanently removed. The app will fetch the current server vault without changing it. Save an encrypted recovery copy first if you need to keep these bytes.")
                }
            .fileExporter(isPresented: $exporting, document: recovery, contentType: .json,
                defaultFilename: "iWarden Encrypted Pending Changes") { result in
                    if case .failure(let error) = result { model.error = AppModel.describe(error) }
                    recovery = nil
                }
        }
        .frame(idealWidth: 600, idealHeight: 640)
        .task { model.reload() }
        .onDisappear { model.cancel() }
    }
}

struct EncryptedPendingRecoveryDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.json] }
    let data: Data
    init(data: Data) { self.data = data }
    init(configuration: ReadConfiguration) throws { data = configuration.file.regularFileContents ?? Data() }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper { FileWrapper(regularFileWithContents: data) }
}
