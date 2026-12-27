import SwiftUI
import UniformTypeIdentifiers
import WardenAPI
import WardenCrypto
import WardenVault

/// Which kind of Send the compose sheet is creating.
private enum SendComposition: String, Identifiable {
    case text, file
    var id: String { rawValue }
}

/// Bitwarden Send: one-off encrypted text or file shares. The share link's
/// fragment carries the decryption key — the server (and anyone without the
/// link) never sees the content. Recipients need no account.
struct SendsView: View {
    let model: AppModel
    let session: VaultSession
    /// True when hosted directly in the compact-width tab bar, where there is
    /// nothing to dismiss — suppresses the Done button.
    var isTabHosted = false

    @State private var sends: [Send] = []
    @State private var isLoading = false
    @State private var isWorking = false
    @State private var errorMessage: String?
    @State private var composing: SendComposition?
    @State private var sendPendingDeletion: Send?
    /// Set after a link lands on the clipboard, for the inline confirmation.
    @State private var copiedSendId: String?
    /// UX-30: shows the transient "Link copied" banner after a compose sheet
    /// puts a fresh link on the (60-second) expiring clipboard.
    @State private var showsCopiedBanner = false
    /// The banner's auto-hide timer; replaced if another Send is created
    /// before the previous banner fades.
    @State private var copiedBannerTask: Task<Void, Never>?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            content
                .sheetTitle("Send")
                .overlay(alignment: .bottom) { copiedBanner }
                .toolbar {
                    if !isTabHosted {
                        ToolbarItem(placement: .cancellationAction) {
                            // UX-39: Done only dismisses, so it takes Escape.
                            Button("Done") { dismiss() }
                                .keyboardShortcut(.cancelAction)
                        }
                    }
                    ToolbarItem(placement: .primaryAction) {
                        Menu {
                            Button("Text Send", systemImage: "text.alignleft") { composing = .text }
                            Button("File Send", systemImage: "doc") { composing = .file }
                        } label: {
                            Label("New Send", systemImage: "plus")
                        }
                        .disabled(!session.canSync || isWorking)
                    }
                }
        }
        .sheet(item: $composing) { kind in
            Group {
                switch kind {
                case .text:
                    CreateTextSendView(model: model, session: session, onCreated: handleCreated)
                case .file:
                    CreateFileSendView(model: model, session: session, onCreated: handleCreated)
                }
            }
            .formStyle(.grouped)
        }
        .task { await reload() }
        .confirmationDialog(
            "Delete Send?",
            isPresented: Binding(
                get: { sendPendingDeletion != nil },
                set: { if !$0 { sendPendingDeletion = nil } }
            ),
            titleVisibility: .visible,
            presenting: sendPendingDeletion
        ) { send in
            Button("Delete Send", role: .destructive) {
                Task { await delete(send) }
            }
        } message: { send in
            Text("\"\(displayName(send))\" will be deleted; its link stops working immediately.")
        }
        .alert(
            "Send Failed",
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
    private var content: some View {
        if !session.canSync {
            ContentUnavailableView(
                "Offline",
                systemImage: "wifi.slash",
                description: Text("Connect to your account to use Send.")
            )
        } else if isLoading && sends.isEmpty {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if sends.isEmpty {
            ContentUnavailableView {
                Label("No Sends", systemImage: "paperplane")
            } description: {
                Text("Share text or a file securely with a link that expires. Recipients don't need an account.")
            } actions: {
                Menu {
                    Button("Text Send", systemImage: "text.alignleft") { composing = .text }
                    Button("File Send", systemImage: "doc") { composing = .file }
                } label: {
                    Text("New Send")
                }
                .buttonStyle(.borderedProminent)
            }
        } else {
            Form {
                Section {
                    ForEach(sends, id: \.id) { send in
                        row(send)
                    }
                } footer: {
                    Text("The link contains the decryption key; anyone with it can read the Send until it expires or is deleted.")
                }
            }
            .harborScreen()
        }
    }

    /// UX-30: transient confirmation that "Create and Copy Link" really did
    /// copy — the sheet dismisses on success, so without this the only
    /// evidence is the silent clipboard. Fades out after a few seconds; the
    /// per-row Copy Link button covers recovery once the clipboard clears.
    @ViewBuilder
    private var copiedBanner: some View {
        if showsCopiedBanner {
            Label("Link copied, clears in 60 seconds", systemImage: "checkmark.circle")
                .font(.footnote)
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(.regularMaterial, in: Capsule())
                .padding(.bottom, 12)
                .allowsHitTesting(false)
                .transition(.opacity)
                .accessibilityIdentifier("send-copied-banner")
        }
    }

    private func row(_ send: Send) -> some View {
        HStack(spacing: 12) {
            // Icon + text form one VoiceOver element; the type icon is
            // decorative (the metadata line already says "· password"/file).
            // The Copy Link button stays a separate, actionable stop.
            HStack(spacing: 12) {
                Image(systemName: iconName(send))
                    .foregroundStyle(.tint)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(displayName(send)).lineLimit(1)
                    if let fileSubtitle = fileSubtitle(send) {
                        Text(fileSubtitle)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    HStack(spacing: 6) {
                        if let deletion = parseDate(send.deletionDate) {
                            Text("expires \(deletion.formatted(date: .abbreviated, time: .shortened))")
                        }
                        if let max = send.maxAccessCount {
                            Text("· \(send.accessCount ?? 0)/\(max) views")
                        }
                        if send.password != nil {
                            Text("· password")
                        }
                    }
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                }
            }
            .accessibilityElement(children: .combine)
            Spacer(minLength: 8)
            if copiedSendId == send.id {
                Text("Copied")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            Button("Copy Link", systemImage: "link") { copyLink(send) }
                .labelStyle(.iconOnly)
                .buttonStyle(.borderless)
                .help("Copy the share link (clipboard clears after 60 seconds)")
        }
        .swipeActions(edge: .trailing) {
            Button("Delete", systemImage: "trash", role: .destructive) {
                sendPendingDeletion = send
            }
        }
        .contextMenu {
            Button("Copy Link", systemImage: "link") { copyLink(send) }
            Button("Delete Send", systemImage: "trash", role: .destructive) {
                sendPendingDeletion = send
            }
        }
    }

    // MARK: Actions

    private func handleCreated(_ newSendId: String) {
        copiedSendId = newSendId
        withAnimation { showsCopiedBanner = true }
        copiedBannerTask?.cancel()
        copiedBannerTask = Task {
            try? await Task.sleep(for: .seconds(3))
            guard !Task.isCancelled else { return }
            withAnimation { showsCopiedBanner = false }
        }
        Task { await reload() }
    }

    private func reload() async {
        guard let client = session.client, let accessToken = session.accessToken else { return }
        isLoading = true
        defer { isLoading = false }
        do {
            sends = try await client.sends(accessToken: accessToken)
        } catch {
            errorMessage = "Couldn't load your Sends."
        }
    }

    private func copyLink(_ send: Send) {
        guard let client = session.client else { return }
        do {
            try model.withVaultDisclosure(authorization: session.authorization) { current in
                let url = try SendEngine.shareURL(
                    for: send,
                    userKey: current.userKey,
                    webVaultBase: client.environment.webVaultBaseURL
                )
                Clipboard.copyExpiring(url.absoluteString)
            }
            copiedSendId = send.id
        } catch {
            errorMessage = "Couldn't rebuild this Send's link."
        }
    }

    private func delete(_ send: Send) async {
        isWorking = true
        defer { isWorking = false }
        do {
            try await model.withVaultMutation(session: session) { client, accessToken, _ in
                try await client.deleteSend(id: send.id, accessToken: accessToken)
            }
            await reload()
        } catch is CancellationError {
            return
        } catch {
            errorMessage = AppModel.describe(error)
        }
    }

    // MARK: Display

    private func displayName(_ send: Send) -> String {
        (try? SendEngine.name(of: send, userKey: session.userKey)) ?? "(unable to decrypt)"
    }

    private func iconName(_ send: Send) -> String {
        if send.password != nil { return "lock.badge.clock" }
        return send.type == 1 ? "doc.fill" : "paperplane"
    }

    /// For a file Send, the decrypted filename plus its human-readable size
    /// (e.g. "report.pdf · 2.1 MB"); nil for text Sends.
    private func fileSubtitle(_ send: Send) -> String? {
        guard send.type == 1 else { return nil }
        let fileName = (try? SendEngine.fileName(of: send, userKey: session.userKey)) ?? "File"
        if let size = send.file?.sizeName { return "\(fileName) · \(size)" }
        return fileName
    }

    private func parseDate(_ iso: String?) -> Date? {
        ISO8601Parsing.date(from: iso)
    }
}

/// Creates a text Send; on success the share link is already on the clipboard.
/// Shared deletion-window choices for the Send compose forms.
private enum SendLifetime: Int, CaseIterable, Identifiable {
    case hour = 1, day = 24, week = 168, month = 720
    var id: Int { rawValue }
    var label: String {
        switch self {
        case .hour: "1 hour"
        case .day: "1 day"
        case .week: "7 days"
        case .month: "30 days"
        }
    }
}

private struct CreateTextSendView: View {
    let model: AppModel
    let session: VaultSession
    /// Called with the created Send's id after the link is copied.
    let onCreated: (String) -> Void

    @State private var name = ""
    @State private var text = ""
    @State private var hidden = false
    @State private var lifetime: SendLifetime = .week
    @State private var limitViews = false
    @State private var maxViews = 1
    @State private var password = ""
    @State private var isWorking = false
    @State private var errorMessage: String?
    @Environment(\.dismiss) private var dismiss

    private var canCreate: Bool {
        !isWorking && !name.trimmingCharacters(in: .whitespaces).isEmpty && !text.isEmpty
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Name") {
                    TextField("What is this Send?", text: $name)
                }
                Section {
                    TextEditor(text: $text)
                        .frame(minHeight: 90)
                        .font(.body.monospaced())
                    Toggle("Hide text by default when opened", isOn: $hidden)
                } header: {
                    Text("Text")
                } footer: {
                    Text("Encrypted before upload; the key travels only in the link.")
                }
                Section("Options") {
                    Picker("Delete after", selection: $lifetime) {
                        ForEach(SendLifetime.allCases) { choice in
                            Text(choice.label).tag(choice)
                        }
                    }
                    Toggle("Limit views", isOn: $limitViews)
                    if limitViews {
                        Stepper("Maximum views: \(maxViews)", value: $maxViews, in: 1...100)
                    }
                    SecureField("Password (optional)", text: $password)
                }
                Section {
                    // UX-39: ⌘⏎ creates. Not plain Return (.defaultAction) —
                    // on macOS that key equivalent would steal Return from the
                    // focused TextEditor, where it must keep inserting
                    // newlines.
                    Button {
                        Task { await create() }
                    } label: {
                        HStack {
                            Text("Create and Copy Link")
                            if isWorking {
                                Spacer()
                                ProgressView()
                            }
                        }
                    }
                    .keyboardShortcut(.return, modifiers: .command)
                    .disabled(!canCreate)
                } footer: {
                    if let errorMessage {
                        Text(errorMessage).foregroundStyle(.red)
                    }
                }
            }
            .harborScreen()
            .harborSectionSpacing()
            .sheetTitle("New Text Send")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .keyboardShortcut(.cancelAction)
                }
            }
        }
    }

    private func create() async {
        let title = name.trimmingCharacters(in: .whitespaces)
        let content = text
        let hidesContent = hidden
        let deletionDate = Date().addingTimeInterval(TimeInterval(lifetime.rawValue) * 3600)
        let accessLimit = limitViews ? maxViews : nil
        let sendPassword = password.isEmpty ? nil : password
        errorMessage = nil
        isWorking = true
        defer { isWorking = false }
        do {
            let sendId = try await model.withVaultMutation(session: session) { client, accessToken, check in
                let created = try await SendEngine.createTextSend(
                    name: title,
                    text: content,
                    hidden: hidesContent,
                    deletionDate: deletionDate,
                    maxAccessCount: accessLimit,
                    password: sendPassword,
                    userKey: session.userKey,
                    client: client,
                    accessToken: accessToken,
                    authorization: session.authorization
                )
                try check()
                if let url = created.shareURL(webVaultBase: client.environment.webVaultBaseURL) {
                    Clipboard.copyExpiring(url.absoluteString)
                }
                return created.send.id
            }
            onCreated(sendId)
            dismiss()
        } catch is CancellationError {
            return
        } catch {
            errorMessage = AppModel.describe(error)
        }
    }
}

/// Creates a file Send; on success the share link is already on the clipboard.
/// Mirrors the text form, swapping the text editor for a file picker.
private struct CreateFileSendView: View {
    let model: AppModel
    let session: VaultSession
    /// Called with the created Send's id after the link is copied.
    let onCreated: (String) -> Void

    @State private var name = ""
    @State private var pickedFileName: String?
    @State private var pickedData: Data?
    @State private var importing = false
    @State private var lifetime: SendLifetime = .week
    @State private var limitViews = false
    @State private var maxViews = 1
    @State private var password = ""
    @State private var isWorking = false
    @State private var errorMessage: String?
    @Environment(\.dismiss) private var dismiss

    private var canCreate: Bool {
        !isWorking && !name.trimmingCharacters(in: .whitespaces).isEmpty && pickedData != nil
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Name") {
                    TextField("What is this Send?", text: $name)
                }
                Section {
                    Button {
                        importing = true
                    } label: {
                        Label(pickedFileName ?? "Choose File…", systemImage: pickedFileName == nil ? "paperclip" : "doc")
                    }
                    if let pickedData {
                        Text(ByteCountFormatter.string(fromByteCount: Int64(pickedData.count), countStyle: .file))
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                } header: {
                    Text("File")
                } footer: {
                    Text("Encrypted before upload; the key travels only in the link. Up to 500 MB.")
                }
                Section("Options") {
                    Picker("Delete after", selection: $lifetime) {
                        ForEach(SendLifetime.allCases) { choice in
                            Text(choice.label).tag(choice)
                        }
                    }
                    Toggle("Limit views", isOn: $limitViews)
                    if limitViews {
                        Stepper("Maximum views: \(maxViews)", value: $maxViews, in: 1...100)
                    }
                    SecureField("Password (optional)", text: $password)
                }
                Section {
                    // UX-39: ⌘⏎ creates — matching the text-Send form so the
                    // two compose sheets share one shortcut.
                    Button {
                        Task { await create() }
                    } label: {
                        HStack {
                            Text("Create and Copy Link")
                            if isWorking {
                                Spacer()
                                ProgressView()
                            }
                        }
                    }
                    .keyboardShortcut(.return, modifiers: .command)
                    .disabled(!canCreate)
                } footer: {
                    if let errorMessage {
                        Text(errorMessage).foregroundStyle(.red)
                    }
                }
            }
            .harborScreen()
            .harborSectionSpacing()
            .sheetTitle("New File Send")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .keyboardShortcut(.cancelAction)
                }
            }
            .fileImporter(isPresented: $importing, allowedContentTypes: [.data]) { result in
                guard case .success(let url) = result else { return }
                // Security-scoped: the sandbox grants access only inside this pair.
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                guard let data = try? Data(contentsOf: url) else {
                    errorMessage = "Couldn't read \"\(url.lastPathComponent)\"."
                    return
                }
                pickedData = data
                pickedFileName = url.lastPathComponent
                // Prefill the Send name from the filename if the user hasn't typed one.
                if name.trimmingCharacters(in: .whitespaces).isEmpty {
                    name = url.lastPathComponent
                }
            }
        }
    }

    private func create() async {
        guard let data = pickedData, let fileName = pickedFileName else { return }
        let title = name.trimmingCharacters(in: .whitespaces)
        let deletionDate = Date().addingTimeInterval(TimeInterval(lifetime.rawValue) * 3600)
        let accessLimit = limitViews ? maxViews : nil
        let sendPassword = password.isEmpty ? nil : password
        errorMessage = nil
        isWorking = true
        defer { isWorking = false }
        do {
            let sendId = try await model.withVaultMutation(session: session) { client, accessToken, check in
                let created = try await SendEngine.createFileSend(
                    name: title,
                    fileName: fileName,
                    data: data,
                    deletionDate: deletionDate,
                    maxAccessCount: accessLimit,
                    password: sendPassword,
                    userKey: session.userKey,
                    client: client,
                    accessToken: accessToken,
                    authorization: session.authorization
                )
                try check()
                if let url = created.shareURL(webVaultBase: client.environment.webVaultBaseURL) {
                    Clipboard.copyExpiring(url.absoluteString)
                }
                return created.send.id
            }
            onCreated(sendId)
            dismiss()
        } catch is CancellationError {
            return
        } catch SendEngine.SendError.fileTooLarge {
            errorMessage = "That file is larger than the 500 MB Send limit."
        } catch {
            errorMessage = AppModel.describe(error)
        }
    }
}
