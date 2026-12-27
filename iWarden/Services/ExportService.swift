import Foundation
import AuthenticationServices
import WardenAPI
import WardenPortability
import WardenSecurity
import WardenStore
import WardenVault

/// Serializes the current vault into a Bitwarden-compatible `.json` file.
///
/// Online-only for now: it pulls a fresh sync to get the raw ciphers, which
/// ``CipherDecoder`` turns into the portable IR. Offline export from the
/// encrypted cache is a deliberate follow-up — it needs a `StoredCipher` →
/// `Cipher` path, since `WardenAPI.Cipher` has no public initializer.
@MainActor
struct ExportService {
    let store: VaultStore?

    enum Mode: Equatable, Sendable {
        /// Account-encrypted: every field an EncString under the user key.
        /// Restorable only to this same account. The safe default.
        case encrypted
        /// Password-protected: the whole export encrypted under a key derived
        /// from `password`. Restorable to any account with the password.
        case passwordProtected(String)
        /// Unencrypted JSON: every secret written in plain text.
        case plaintext
        /// Unencrypted Bitwarden CSV (logins and notes only; cards and
        /// identities are dropped).
        case csv
    }

    enum Failure: LocalizedError {
        case offline
        case syncFailed
        case serializeFailed
        case undecryptable
        case foreignAccount
        case selectionChanged
        case accountChanged
        case accountSecurityBusy

        var errorDescription: String? {
            switch self {
            case .offline: "Connect to your account to export the vault."
            case .syncFailed: "Couldn't fetch the vault to export. Check your connection and try again."
            case .serializeFailed: "Couldn't build the export file."
            case .undecryptable: "Some vault data could not be decrypted. No export was created. Sync and unlock the vault, then try again."
            case .foreignAccount: "The server returned a different account's vault. No export was created."
            case .selectionChanged: "The selected items changed or are no longer available for transfer. Sync and select them again."
            case .accountChanged: "The account changed. Unlock the vault again before exporting."
            case .accountSecurityBusy: "An account security change is in progress. Try again when it finishes."
            }
        }
    }

    struct PreparedExport {
        let data: Data
        let filename: String
        /// Non-secret descriptions that must be acknowledged before saving.
        let omissions: [String]
    }

    /// Native exchange is deliberately personal-item only. Revalidate the
    /// selection against fresh ciphertext, rather than trusting cached rows.
    func nativeExport(session: VaultSession, selectedIDs: Set<String>) async throws -> CredentialExchangeAdapter.Exported {
        try await withSnapshot(session: session) { sync in
            try Self.prepareNative(sync: sync, session: session, selectedIDs: selectedIDs)
        }
    }

    static func prepareNative(sync: SyncResponse, session: VaultSession,
                              selectedIDs: Set<String>) throws -> CredentialExchangeAdapter.Exported {
        try session.authorization.check()
        guard SyncService.syncBelongs(sync, toProfileId: session.profileId) else { throw Failure.foreignAccount }
        let selected = sync.ciphers.filter { selectedIDs.contains($0.id) }
        guard !selectedIDs.isEmpty, selected.count == selectedIDs.count,
              Set(selected.map(\.id)) == selectedIDs,
              selected.allSatisfy({ $0.deletedDate == nil && $0.archivedDate == nil && $0.organizationId == nil
                  && ($0.cipherType == .login || $0.cipherType == .secureNote) }) else { throw Failure.selectionChanged }
        let folderIDs = Set(selected.compactMap(\.folderId))
        let selectedFolders = sync.folders.filter { folderIDs.contains($0.id) }
        guard Set(selectedFolders.map(\.id)) == folderIDs, selectedFolders.count == folderIDs.count else { throw Failure.selectionChanged }
        let vault: PortableVault
        do { vault = try CipherDecoder(userKey: session.userKey).decode(ciphers: selected, folders: selectedFolders) }
        catch { throw Failure.undecryptable }
        // Don't include unrelated empty folder names in the handoff.
        let folderNames = Set(vault.items.compactMap(\.folderName))
        let filtered = PortableVault(folders: vault.folders.filter { folderNames.contains($0.name) }, items: vault.items)
        let mapped = try CredentialExchangeAdapter.write(filtered, accountID: session.profileId ?? "", email: session.email)
        try session.authorization.check()
        return CredentialExchangeAdapter.Exported(data: mapped.data,
            omissions: omissions(in: selected, csv: false) + mapped.omissions)
    }

    /// Fetch fresh ciphertext, then validate ownership and session lifetime
    /// before constructing any plaintext export.
    func export(session: VaultSession, mode: Mode) async throws -> PreparedExport {
        try await withSnapshot(session: session) { sync in
            try Self.prepare(sync: sync, session: session, mode: mode)
        }
    }

    private func withSnapshot<T>(session: VaultSession, prepare: (SyncResponse) throws -> T) async throws -> T {
        guard !session.isDemo, let client = session.client, let accessToken = session.accessToken else {
            throw Failure.offline
        }
        guard let store, let account = session.accountContext else { throw Failure.accountChanged }
        try session.validateBoundAccount(in: store)
        let access = try await Self.acquireSharedAccess(in: store)
        defer { access?.release() }
        try session.validateBoundAccount(in: store)
        let sync: SyncResponse
        do { sync = try await client.sync(accessToken: accessToken) }
        catch is CancellationError { throw CancellationError() }
        catch { throw Failure.syncFailed }
        try session.validateBoundAccount(in: store)
        guard try account.matchesSnapshot(sync) else { throw Failure.foreignAccount }
        return try prepare(sync)
    }

    static func acquireSharedAccess(in store: VaultStore) async throws -> ProcessFileLock.Lease? {
        do { return try await store.acquireSharedAccountSecurityAccess(timeout: .zero) }
        catch VaultStoreError.accountSecurityActionInProgress { throw Failure.accountSecurityBusy }
    }

    /// The pure mapping/serialization boundary is also exercised without a
    /// server, using real encrypted fixtures and the production key resolver.
    static func prepare(sync: SyncResponse, session: VaultSession, mode: Mode) throws -> PreparedExport {
        try session.authorization.check()
        guard SyncService.syncBelongs(sync, toProfileId: session.profileId) else { throw Failure.foreignAccount }
        let vault: PortableVault
        do {
            let keys = OrgKeyring(profile: sync.profile, userKey: session.userKey)
            vault = try CipherDecoder(userKey: session.userKey, organizationKeys: keys.keys)
                .decode(ciphers: sync.ciphers, folders: sync.folders)
        } catch PortabilityError.decryptionFailed {
            throw Failure.undecryptable
        }
        let omissions = omissions(in: sync.ciphers, csv: mode == .csv)

        do {
            if case .csv = mode {
                let data = try BitwardenCSVExporter().serialize(vault)
                return PreparedExport(data: data, filename: "iwarden-export.csv", omissions: omissions)
            }

            let exporterMode: BitwardenJSONExporter.Mode
            let suffix: String
            switch mode {
            case .encrypted:
                exporterMode = .accountEncrypted(session.userKey)
                suffix = "encrypted"
            case .passwordProtected(let password):
                exporterMode = .passwordProtected(password: password)
                suffix = "password-protected"
            case .plaintext:
                exporterMode = .unencrypted
                suffix = "plaintext"
            case .csv:
                preconditionFailure("handled above")
            }
            let data = try BitwardenJSONExporter(mode: exporterMode).serialize(vault)
            return PreparedExport(data: data, filename: "iwarden-export-\(suffix).json", omissions: omissions)
        } catch {
            throw Failure.serializeFailed
        }
    }

    private static func omissions(in allCiphers: [Cipher], csv: Bool) -> [String] {
        let ciphers = allCiphers.filter { $0.deletedDate == nil }
        var result: [String] = []
        func add(_ count: Int, _ description: String) {
            if count > 0 { result.append("\(count) \(description)") }
        }
        add(ciphers.reduce(0) { $0 + ($1.attachments?.count ?? 0) }, "attachment(s), including files and metadata")
        add(ciphers.filter { $0.organizationId != nil }.count, "shared item(s)' organization/collection ownership; items are exported as personal items")
        add(ciphers.filter { $0.archivedDate != nil }.count, "item(s)' archive status")
        if csv {
            add(ciphers.filter { $0.cipherType == .sshKey }.count, "SSH key item(s)")
            add(ciphers.reduce(0) { $0 + ($1.login?.fido2Credentials?.count ?? 0) }, "passkey(s)")
            add(ciphers.filter { $0.cipherType == .card || $0.cipherType == .identity }.count, "card or identity item(s)")
            add(ciphers.filter { ($0.login?.uris?.count ?? 0) > 1 }.count, "item(s)' additional login URLs")
            add(ciphers.filter { !($0.passwordHistory ?? []).isEmpty }.count, "item(s)' password history")
            add(ciphers.filter { ($0.fields ?? []).contains { $0.type == 2 || $0.type == 3 } }.count, "item(s)' boolean or linked custom fields")
        }
        return result
    }

}
