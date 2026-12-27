import Foundation
import WardenAPI
import WardenCrypto
import WardenPortability
import WardenSecurity
import WardenStore
import WardenVault

/// Imports a parsed ``PortableVault`` into the signed-in account.
///
/// Prefers the bulk `POST /ciphers/import` endpoint (one request, atomic on
/// Bitwarden). If the server doesn't implement it (404/405/501) or rejects the
/// payload size (413), falls back to creating folders and ciphers one at a
/// time — slower but works everywhere and reports per-item failures.
///
/// Folders are created fresh from the import (matching Bitwarden's own import
/// behavior, which does not merge into existing same-named folders). Online
/// only: the write path has no offline queue.
@MainActor
struct ImportCoordinator {
    let store: VaultStore?

    struct Summary: Sendable {
        var imported: Int
        var foldersCreated: Int
        var failed: [FailedItem]
        /// True when the bulk endpoint was unavailable and the per-item path ran.
        var usedFallback: Bool
        /// Items skipped because they already exist in the vault (dedup on).
        var skippedDuplicates: Int = 0
        var failedFolders: [String] = []
    }

    struct FailedItem: Sendable {
        var name: String
        var reason: String
    }

    struct Interrupted: LocalizedError {
        let summary: Summary
        let mayHaveUnconfirmedChanges: Bool
        var errorDescription: String? {
            let known = "\(summary.imported) items and \(summary.foldersCreated) folders were confirmed by the server."
            return "Import stopped. " + known + (mayHaveUnconfirmedChanges ? " A pending request may also have completed. Sync before importing again." : " Sync before importing again.")
        }
    }

    enum Failure: LocalizedError {
        case offline
        case empty
        case accountUnavailable
        case securityBusy

        var errorDescription: String? {
            switch self {
            case .offline: "Connect to your account to import."
            case .empty: "This file has no items to import."
            case .accountUnavailable: "Unlock the selected account again before importing."
            case .securityBusy: "An account security action is in progress. Try importing again when it finishes."
            }
        }
    }

    /// Status codes that mean "the bulk endpoint won't take this" — fall back.
    private static let fallbackStatusCodes: Set<Int> = [404, 405, 413, 501]

    func run(_ vault: PortableVault, session: VaultSession, deduplicate: Bool,
             authorization: SessionAuthorization = SessionAuthorization()) async throws -> Summary {
        try session.authorization.check()
        try authorization.check()
        guard !session.isDemo, let client = session.client, let accessToken = session.accessToken,
              session.profileId != nil else { throw Failure.offline }
        guard !vault.items.isEmpty else { throw Failure.empty }
        guard let store, let account = session.accountContext, account.profileId == session.profileId,
              account.apiBaseURL == client.environment.apiBaseURL,
              account.identityBaseURL == client.environment.identityBaseURL else { throw Failure.accountUnavailable }
        func check() throws {
            try session.authorization.check()
            try authorization.check()
            do { try account.validate(in: store) }
            catch VaultUnlockError.accountChanged { throw Failure.accountUnavailable }
        }
        try check()
        let security: ProcessFileLock.Lease?
        do { security = try await store.acquireSharedAccountSecurityAccess() }
        catch VaultStoreError.accountSecurityActionInProgress { throw Failure.securityBusy }
        defer { security?.release() }
        try check()
        var progress = Summary(imported: 0, foldersCreated: 0, failed: [], usedFallback: false)
        var pending = false
        do {
            var items = vault.items
            if deduplicate {
                let existing = Set(session.items.map { Self.signature(name: $0.name, username: $0.username, uri: $0.uri) })
                items = items.filter { !existing.contains(Self.signature(name: $0.name, username: $0.login?.username, uri: $0.login?.uris.first?.uri)) }
                progress.skippedDuplicates = vault.items.count - items.count
            }
            try check()
            guard !items.isEmpty else { return progress }
            let effective = PortableVault(folders: vault.folders, items: items)
            let userKey = session.userKey
            let lease = session.authorization
            let encoding = Task.detached(priority: .userInitiated) {
                let encoder = CipherEncoder(userKey: userKey)
                return try effective.items.map { item in
                    try authorization.check()
                    return try lease.withAuthorization {
                        var cipher = try encoder.encode(item)
                        cipher.encryptedFor = account.profileId
                        return cipher
                    }
                }
            }
            let ciphers = try await withTaskCancellationHandler { try await encoding.value } onCancel: { encoding.cancel() }
            try check()
            let folderNames = orderedDistinctFolderNames(effective)
            let folderIndex = Dictionary(uniqueKeysWithValues: folderNames.enumerated().map { ($1, $0) })
            let folders = try folderNames.map { name in
                try check()
                return CipherImportRequest.FolderName(name: try encryptFolderName(name, userKey))
            }
            let relationships = effective.items.enumerated().compactMap { index, item -> CipherImportRequest.FolderRelationship? in
                guard let name = item.folderName, let folder = folderIndex[name] else { return nil }
                return .init(key: index, value: folder)
            }
            do {
                try check()
                pending = true
                try await client.importCiphers(.init(ciphers: ciphers, folders: folders, folderRelationships: relationships), accessToken: accessToken)
                pending = false
                progress.imported = ciphers.count
                progress.foldersCreated = folders.count
                try check()
                return progress
            } catch let WardenAPIError.httpFailure(status, _) where Self.fallbackStatusCodes.contains(status) {
                pending = false
                try check() // a revoked 404 must never start a fallback
            }
            progress.usedFallback = true
            var folderIds: [String: String] = [:]
            for name in folderNames {
                try check()
                do {
                    let encryptedName = try encryptFolderName(name, userKey)
                    try check()
                    pending = true
                    let folder = try await client.createFolder(encryptedName: encryptedName, accessToken: accessToken)
                    pending = false
                    progress.foldersCreated += 1
                    folderIds[name] = folder.id
                    try check()
                } catch let WardenAPIError.httpFailure(status, _) where status != 401 && status != 403 {
                    pending = false
                    try check()
                    progress.failedFolders.append(name)
                }
            }
            for (index, item) in effective.items.enumerated() {
                try check()
                var request = ciphers[index]
                if let name = item.folderName {
                    guard let folderId = folderIds[name] else {
                        progress.failed.append(.init(name: item.name, reason: "its folder could not be created"))
                        continue
                    }
                    request.folderId = folderId
                }
                do {
                    try check()
                    pending = true
                    _ = try await client.createCipher(request, accessToken: accessToken)
                    pending = false
                    progress.imported += 1
                    try check()
                } catch let WardenAPIError.httpFailure(status, _) where status != 401 && status != 403 {
                    pending = false
                    try check()
                    progress.failed.append(.init(name: item.name, reason: "server rejected the item (HTTP \(status))"))
                }
            }
            try check()
            return progress
        } catch {
            if case WardenAPIError.httpFailure = error { pending = false }
            if progress.imported > 0 || progress.foldersCreated > 0 || pending {
                throw Interrupted(summary: progress, mayHaveUnconfirmedChanges: pending)
            }
            throw error
        }
    }

    /// Case-insensitive dedup key: name + username + first URI.
    /// Internal (not private) so the de-dup key logic is unit-testable, and
    /// `nonisolated` because it is pure — callable off the main actor (e.g.
    /// from a synchronous test context).
    nonisolated static func signature(name: String, username: String?, uri: String?) -> String {
        [name, username ?? "", uri ?? ""]
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .joined(separator: "\u{1}")
    }

    // MARK: Helpers

    private func orderedDistinctFolderNames(_ vault: PortableVault) -> [String] {
        var seen = Set<String>()
        var ordered: [String] = []
        for name in vault.items.compactMap(\.folderName) + vault.folders.map(\.name) where seen.insert(name).inserted {
            ordered.append(name)
        }
        return ordered
    }

    private func encryptFolderName(_ name: String, _ userKey: SymmetricCryptoKey) throws -> String {
        try userKey.encrypt(Data(name.utf8)).serialized
    }

    /// A user-facing reason that never contains secret values.
    private static func describe(_ error: Error) -> String {
        switch error {
        case let WardenAPIError.httpFailure(statusCode, _): "server rejected the item (HTTP \(statusCode))"
        default: "could not create the item"
        }
    }
}
