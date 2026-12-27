import SwiftUI

struct VerificationCodeSetupView: View {
    let model: AppModel
    let request: VerificationCodeSetup.Request
    let session: VaultSession

    private enum Destination {
        case newLogin, existing(VaultItem)
    }

    @State private var destination: Destination?
    @State private var filter = ""
    @State private var newLoginName = ""
    @State private var error: String?

    private var matches: [VaultItem] {
        let query = SearchQuery(filter)
        return session.items.filter { item in
            VerificationCodeSetup.canUpdate(item, in: session) &&
                (filter.isEmpty || [item.name, item.username ?? "", item.uri ?? ""]
                    .contains { query.matchesFolded($0.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: .current)) })
        }.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Setup Details") {
                    if let issuer = request.setup.issuer { LabeledContent("Service", value: issuer) }
                    LabeledContent("Username", value: request.setup.accountName)
                    LabeledContent("Vault", value: session.email)
                }
                switch destination {
                case nil:
                    Section("Save To") {
                        Button("Create New Login") {
                            newLoginName = request.setup.suggestedName
                            destination = .newLogin
                        }
                        if session.canSync {
                            TextField("Find an existing login", text: $filter)
                            ForEach(matches) { item in
                                Button { destination = .existing(item) } label: {
                                    VStack(alignment: .leading) {
                                        Text(item.name)
                                        if let username = item.username, !username.isEmpty {
                                            Text(username).font(.caption).foregroundStyle(.secondary)
                                        }
                                    }
                                }
                            }
                        } else {
                            Text("Reconnect to add a code to an existing login.")
                                .foregroundStyle(.secondary)
                        }
                    }
                case .newLogin:
                    Section("New Login") {
                        TextField("Name", text: $newLoginName)
                        Button("Save Verification Code") { save(to: nil) }
                            .disabled(newLoginName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                case .existing(let item):
                    Section("Selected Login") {
                        LabeledContent("Name", value: item.name)
                        if let username = item.username, !username.isEmpty {
                            LabeledContent("Username", value: username)
                        }
                        if let website = item.uri, !website.isEmpty {
                            LabeledContent("Website", value: website)
                        }
                        if item.encryptedTotp == nil {
                            Button("Save Verification Code") { save(to: item) }
                        } else {
                            Text("This login already has a verification code. Saving replaces its existing setup key.")
                                .foregroundStyle(.secondary)
                            Button("Replace Verification Code", role: .destructive) { save(to: item) }
                        }
                    }
                }
                if model.isWorking { ProgressView("Saving…") }
                if let error { Text(error).foregroundStyle(.red) }
            }
            .disabled(model.isWorking)
            .navigationTitle("Set Up Verification Code")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { model.cancelVerificationCodeSetup() }
                        .disabled(model.isWorking)
                }
                if destination != nil {
                    ToolbarItem {
                        Button("Change Destination") {
                            destination = nil
                            error = nil
                        }
                        .disabled(model.isWorking)
                    }
                }
            }
        }
        .interactiveDismissDisabled(model.isWorking)
        #if os(macOS)
        .frame(width: 490, height: 500)
        #endif
    }

    private func save(to item: VaultItem?) {
        error = nil
        Task {
            error = await model.saveVerificationCode(requestID: request.id, to: item, newLoginName: newLoginName)
        }
    }
}
