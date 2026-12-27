import SwiftUI
import WardenAPI
import WardenCrypto

/// Emergency access. Grantor side: invite trusted contacts and confirm them
/// after verifying their fingerprint; approve/reject recovery requests.
/// Grantee side ("Shared With You"): request access, then read-only View or,
/// for a takeover grant, reset the grantor's master password. Online-only.
struct EmergencyAccessView: View {
    let model: AppModel
    let session: VaultSession

    @State private var contacts: [EmergencyAccessGrantee] = []
    @State private var grantors: [EmergencyAccessGrantor] = []
    @State private var isLoading = false
    @State private var errorMessage: String?
    @State private var inviting = false
    @State private var confirmContext: ConfirmContext?
    @State private var takeoverTarget: EmergencyAccessGrantor?
    @State private var pendingRemoval: EmergencyAccessGrantee?

    /// A grantee whose public key has been fetched and fingerprinted, awaiting
    /// the grantor's out-of-band verification before the key is shared.
    struct ConfirmContext: Identifiable {
        let grantee: EmergencyAccessGrantee
        let publicKeySPKI: Data
        let fingerprint: [String]
        var id: String { grantee.id }
    }

    var body: some View {
        // ContentUnavailableView lives *outside* the List (matching FoldersView)
        // so the content has a real ideal size — otherwise an empty List
        // collapses the content-sized macOS sheet to a sliver that hides the
        // toolbar's Invite button and clipped rows (Round 12 D.1/D.3).
        Group {
            if contacts.isEmpty, grantors.isEmpty {
                ContentUnavailableView {
                    Label("No Emergency Contacts", systemImage: "person.badge.shield.checkmark")
                } description: {
                    Text("Invite someone you trust to access your vault in an emergency, after a waiting period you set.")
                } actions: {
                    // The empty-state action is the reliable way to start the
                    // grantor flow: on macOS a NavigationStack-detail toolbar
                    // button inside a sheet doesn't always render (Round 13
                    // A.2). The toolbar Invite below still serves the populated
                    // state.
                    Button("Invite a Contact") { inviting = true }
                        .buttonStyle(.borderedProminent)
                        .disabled(isLoading)
                }
            } else {
                List {
                    if !contacts.isEmpty {
                        Section {
                            ForEach(contacts) { row($0) }
                        } header: {
                            Text("Your Trusted Contacts")
                        } footer: {
                            Text("Confirm a contact only after verifying their fingerprint phrase with them directly; it proves you're sharing your key with the right person, not an imposter.")
                        }
                    }
                    if !grantors.isEmpty {
                        Section {
                            ForEach(grantors) { grantorRow($0) }
                        } header: {
                            Text("Shared With You")
                        } footer: {
                            Text("Accounts that trust you with emergency access. Request access to start their waiting period; you can view their vault once approved.")
                        }
                    }
                }
                .harborScreen()
            }
        }
        #if os(macOS)
        .frame(minWidth: 420, minHeight: 420)
        #endif
        .navigationTitle("Emergency Access")
        .inlineNavigationTitle()
        .toolbar {
            ToolbarItem(placement: .iwTrailing) {
                Button("Invite", systemImage: "plus") { inviting = true }
                    .disabled(isLoading)
            }
        }
        .task { await reload() }
        .sheet(isPresented: $inviting) {
            InviteEmergencyContactView(model: model, session: session) { Task { await reload() } }
                .formStyle(.grouped)
        }
        .sheet(item: $confirmContext) { context in
            ConfirmEmergencyContactView(model: model, session: session, context: context) { Task { await reload() } }
                .formStyle(.grouped)
        }
        .sheet(item: $takeoverTarget) { grantor in
            TakeoverAccountView(model: model, session: session, grantor: grantor) { Task { await reload() } }
                .formStyle(.grouped)
        }
        .confirmationDialog(
            "Remove Emergency Contact?",
            isPresented: Binding(get: { pendingRemoval != nil }, set: { if !$0 { pendingRemoval = nil } }),
            titleVisibility: .visible,
            presenting: pendingRemoval
        ) { contact in
            Button("Remove", role: .destructive) { Task { await remove(contact) } }
        } message: { contact in
            Text("\(contact.email) will no longer have emergency access.")
        }
        .alert(
            "Emergency Access",
            isPresented: Binding(get: { errorMessage != nil }, set: { if !$0 { errorMessage = nil } })
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(errorMessage ?? "")
        }
    }

    private func row(_ contact: EmergencyAccessGrantee) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(contact.email).lineLimit(1)
            HStack(spacing: 6) {
                Text(Self.statusLabel(contact))
                Text("· \(Self.typeLabel(contact))")
                Text("· \(contact.waitTimeDays)-day wait")
            }
            .font(.footnote)
            .foregroundStyle(.secondary)
            if contact.statusValue == .accepted {
                Button("Confirm…") { Task { await beginConfirm(contact) } }
                    .buttonStyle(.borderless)
                    .padding(.top, 2)
            }
            if contact.statusValue == .recoveryInitiated {
                HStack(spacing: 12) {
                    Button("Approve") { Task { await approve(contact) } }
                    Button("Reject", role: .destructive) { Task { await reject(contact) } }
                }
                .buttonStyle(.borderless)
                .padding(.top, 2)
            }
        }
        .swipeActions(edge: .trailing) {
            Button("Remove", systemImage: "trash", role: .destructive) { pendingRemoval = contact }
        }
        .contextMenu {
            if contact.statusValue == .invited {
                Button("Resend Invite", systemImage: "arrow.clockwise") { Task { await reinvite(contact) } }
            }
            Button("Remove", systemImage: "trash", role: .destructive) { pendingRemoval = contact }
        }
    }

    /// A grantor who trusts this account (the grantee side).
    private func grantorRow(_ grantor: EmergencyAccessGrantor) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(grantor.email).lineLimit(1)
            HStack(spacing: 6) {
                Text(Self.grantorStatusLabel(grantor))
                Text("· \(grantor.waitTimeDays)-day wait")
            }
            .font(.footnote)
            .foregroundStyle(.secondary)
            switch grantor.statusValue {
            case .confirmed:
                Button("Request Access") { Task { await requestAccess(grantor) } }
                    .buttonStyle(.borderless)
                    .padding(.top, 2)
            case .recoveryApproved:
                // Takeover grantees reset the grantor's password; View grantees
                // read the vault.
                if grantor.typeValue == .takeover {
                    Button("Take Over…") { takeoverTarget = grantor }
                        .buttonStyle(.borderless)
                        .padding(.top, 2)
                } else {
                    NavigationLink("View Vault") {
                        EmergencyRecoveryView(model: model, session: session, grantor: grantor)
                    }
                    .padding(.top, 2)
                }
            default:
                EmptyView()
            }
        }
    }

    // MARK: Actions

    private func reload() async {
        guard let client = session.client, let token = session.accessToken else { return }
        isLoading = true
        defer { isLoading = false }
        do {
            contacts = try await client.emergencyAccessTrusted(accessToken: token)
            grantors = try await client.emergencyAccessGranted(accessToken: token)
        } catch {
            errorMessage = "Couldn't load your emergency access."
        }
    }

    private func approve(_ contact: EmergencyAccessGrantee) async {
        await updateAccess { client, token in
            try await client.approveEmergencyAccess(id: contact.id, accessToken: token)
        }
    }

    private func reject(_ contact: EmergencyAccessGrantee) async {
        await updateAccess { client, token in
            try await client.rejectEmergencyAccess(id: contact.id, accessToken: token)
        }
    }

    private func requestAccess(_ grantor: EmergencyAccessGrantor) async {
        await updateAccess { client, token in
            try await client.initiateEmergencyAccess(id: grantor.id, accessToken: token)
        }
    }

    /// Fetches the grantee's public key and fingerprints it, then opens the
    /// verification sheet. The key is NOT shared until the grantor confirms.
    private func beginConfirm(_ contact: EmergencyAccessGrantee) async {
        guard let client = session.client, let token = session.accessToken,
              let granteeId = contact.granteeId else { return }
        do {
            let publicKeyBase64 = try await client.userPublicKey(userId: granteeId, accessToken: token)
            try session.authorization.check()
            guard let spki = Data(base64Encoded: publicKeyBase64) else {
                errorMessage = "The contact's public key was malformed."
                return
            }
            let fingerprint = Fingerprint.phrase(userId: granteeId, publicKeySPKI: spki)
            confirmContext = ConfirmContext(grantee: contact, publicKeySPKI: spki, fingerprint: fingerprint)
        } catch is CancellationError {
            return
        } catch {
            errorMessage = "Couldn't fetch the contact's public key."
        }
    }

    private func reinvite(_ contact: EmergencyAccessGrantee) async {
        await updateAccess(reloadAfterSuccess: false) { client, token in
            try await client.reinviteEmergencyAccess(id: contact.id, accessToken: token)
        }
    }

    private func remove(_ contact: EmergencyAccessGrantee) async {
        await updateAccess { client, token in
            try await client.removeEmergencyAccess(id: contact.id, accessToken: token)
        }
    }

    private func updateAccess(reloadAfterSuccess: Bool = true,
        _ operation: @MainActor (WardenClient, String) async throws -> Void) async {
        do {
            try await model.withVaultMutation(session: session) { client, token, _ in
                try await operation(client, token)
            }
            if reloadAfterSuccess { await reload() }
        } catch is CancellationError {
            return
        } catch {
            errorMessage = AppModel.describe(error)
        }
    }

    // MARK: Display

    private static func statusLabel(_ contact: EmergencyAccessGrantee) -> String {
        switch contact.statusValue {
        case .invited: "Invited"
        case .accepted: "Accepted, needs confirmation"
        case .confirmed: "Confirmed"
        case .recoveryInitiated: "Requesting access"
        case .recoveryApproved: "Access granted"
        case nil: "Unknown"
        }
    }

    private static func typeLabel(_ contact: EmergencyAccessGrantee) -> String {
        switch contact.typeValue {
        case .view: "View"
        case .takeover: "Takeover"
        case nil: "-"
        }
    }

    private static func grantorStatusLabel(_ grantor: EmergencyAccessGrantor) -> String {
        switch grantor.statusValue {
        case .invited: "Invited"
        case .accepted: "Accepted"
        case .confirmed: "Confirmed"
        case .recoveryInitiated: "Access requested, waiting"
        case .recoveryApproved: "Access granted"
        case nil: "Unknown"
        }
    }
}

/// Invite form: email, access type, and wait period.
private struct InviteEmergencyContactView: View {
    let model: AppModel
    let session: VaultSession
    let onInvited: () -> Void

    @State private var email = ""
    @State private var type: EmergencyAccessType = .view
    @State private var waitTimeDays = 7
    @State private var isWorking = false
    @State private var errorMessage: String?
    @Environment(\.dismiss) private var dismiss

    private var canInvite: Bool {
        !isWorking && email.contains("@") && !email.hasPrefix("@")
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Contact") {
                    TextField("Email", text: $email)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.emailAddress)
                        #endif
                }
                Section {
                    Picker("Access", selection: $type) {
                        Text("View").tag(EmergencyAccessType.view)
                        Text("Takeover").tag(EmergencyAccessType.takeover)
                    }
                    Stepper("Wait: \(waitTimeDays) day\(waitTimeDays == 1 ? "" : "s")", value: $waitTimeDays, in: 1...90)
                } footer: {
                    Text(type == .view
                         ? "They can read your vault after the waiting period."
                         : "They can reset your master password and take over the account after the waiting period.")
                }
                Section {
                    // UX-39: ⏎ invites — the natural end of typing the email;
                    // disabled until the address looks valid.
                    Button {
                        Task { await invite() }
                    } label: {
                        HStack { Text("Send Invite"); if isWorking { Spacer(); ProgressView() } }
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canInvite)
                } footer: {
                    if let errorMessage { Text(errorMessage).foregroundStyle(.red) }
                }
            }
            .harborScreen()
            .harborSectionSpacing()
            .sheetTitle("Invite Contact")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .keyboardShortcut(.cancelAction)
                }
            }
        }
    }

    private func invite() async {
        let address = email.trimmingCharacters(in: .whitespaces)
        let accessType = type
        let wait = waitTimeDays
        errorMessage = nil
        isWorking = true
        defer { isWorking = false }
        do {
            try await model.withVaultMutation(session: session) { client, token, _ in
                try await client.inviteEmergencyAccess(email: address, type: accessType, waitTimeDays: wait, accessToken: token)
            }
            onInvited()
            dismiss()
        } catch is CancellationError {
            return
        } catch {
            errorMessage = AppModel.describe(error)
        }
    }
}

/// The security-critical confirm step: the grantor verifies the grantee's
/// fingerprint out of band, then the account key is RSA-encrypted to the
/// grantee's public key and uploaded.
private struct ConfirmEmergencyContactView: View {
    let model: AppModel
    let session: VaultSession
    let context: EmergencyAccessView.ConfirmContext
    let onConfirmed: () -> Void

    @State private var verified = false
    @State private var isWorking = false
    @State private var errorMessage: String?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text(context.fingerprint.joined(separator: "-"))
                        .font(.callout.monospaced())
                        .textSelection(.enabled)
                        // Read word-by-word for out-loud comparison.
                        .accessibilityLabel("Fingerprint phrase")
                        .accessibilityValue(context.fingerprint.joined(separator: ", "))
                } header: {
                    Text("Fingerprint Phrase")
                } footer: {
                    Text("Contact \(context.grantee.email) through a trusted channel and confirm this exact phrase matches the one in their account. It proves you're granting access to them, not to an imposter or a compromised server.")
                }
                Section {
                    Toggle("I verified this phrase with \(context.grantee.email)", isOn: $verified)
                    Button {
                        Task { await confirm() }
                    } label: {
                        HStack { Text("Confirm & Grant Access"); if isWorking { Spacer(); ProgressView() } }
                    }
                    .disabled(!verified || isWorking)
                } footer: {
                    if let errorMessage { Text(errorMessage).foregroundStyle(.red) }
                }
            }
            .harborScreen()
            .harborSectionSpacing()
            .sheetTitle("Confirm Contact")
            .toolbar {
                // UX-39: Escape only. Confirm & Grant Access shares the
                // account key — a deliberate, toggle-gated click, not a ⏎.
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .keyboardShortcut(.cancelAction)
                }
            }
        }
    }

    private func confirm() async {
        guard verified else { return }
        errorMessage = nil
        isWorking = true
        defer { isWorking = false }
        do {
            try await model.withVaultMutation(session: session) { client, token, check in
                let wrapped = try session.userKey.withKeyMaterial { material in
                    try RsaPublicKey(spki: context.publicKeySPKI).encrypt(material, using: .sha1)
                }
                try check()
                try await client.confirmEmergencyAccess(
                    id: context.grantee.id, encryptedKey: wrapped.serialized, accessToken: token
                )
            }
            onConfirmed()
            dismiss()
        } catch is CancellationError {
            return
        } catch {
            errorMessage = AppModel.describe(error)
        }
    }
}

/// Takeover: resets the grantor's master password. Fetches the grantor's user
/// key (RSA-wrapped to this account), unwraps it, and re-wraps it under a new
/// master password the grantee chooses. Does not touch the grantee's own
/// account. Reuses the key-rotation wrap primitive.
private struct TakeoverAccountView: View {
    let model: AppModel
    let session: VaultSession
    let grantor: EmergencyAccessGrantor
    let onDone: () -> Void

    @State private var newPassword = ""
    @State private var confirmPassword = ""
    @State private var isWorking = false
    @State private var errorMessage: String?
    @Environment(\.dismiss) private var dismiss

    private var canSubmit: Bool {
        !isWorking && newPassword.count >= 8 && newPassword == confirmPassword
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text("Set a new master password for \(grantor.email). They'll sign in with it, and their existing sessions end. This doesn't change your own account.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                Section {
                    SecureField("New master password", text: $newPassword)
                    SecureField("Confirm password", text: $confirmPassword)
                } header: {
                    Text("New Master Password")
                } footer: {
                    if !newPassword.isEmpty, newPassword.count < 8 {
                        Text("Use at least 8 characters.").foregroundStyle(.red)
                    } else if !confirmPassword.isEmpty, newPassword != confirmPassword {
                        Text("Passwords don't match.").foregroundStyle(.red)
                    } else if let errorMessage {
                        Text(errorMessage).foregroundStyle(.red)
                    }
                }
                Section {
                    Button(role: .destructive) {
                        Task { await takeOver() }
                    } label: {
                        HStack { Text("Reset Master Password"); if isWorking { Spacer(); ProgressView() } }
                    }
                    .disabled(!canSubmit)
                }
            }
            .harborScreen()
            .harborSectionSpacing()
            .sheetTitle("Take Over Account")
            .toolbar {
                // UX-39: Escape only. Reset Master Password is destructive
                // (account takeover) and stays off ⏎.
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .keyboardShortcut(.cancelAction)
                }
            }
        }
    }

    private func takeOver() async {
        errorMessage = nil
        isWorking = true
        defer { isWorking = false }
        do {
            try await model.resetEmergencyAccessPassword(grantor: grantor, newPassword: newPassword, session: session)
            onDone()
            dismiss()
        } catch is CancellationError {
            return
        } catch {
            errorMessage = AppModel.describe(error)
        }
    }
}
