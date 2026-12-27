import Foundation
import WardenAPI
import WardenCrypto
import WardenSecurity
import WardenStore
import WardenVault

/// Pulls the vault from the server and keeps the on-disk cache and the
/// in-memory session in step. Stateless — updated sessions are returned as
/// values for ``AppModel`` to apply.
@MainActor
struct SyncService {
    enum PendingWriteFailure: Error { case unreadable, uncertain }
    static func isAttemptActive(_ id: String) -> Bool { PersonalWriteDelivery.isAttemptActive(id) }
    let store: VaultStore?
    let tokenVault: TokenVault
    var makeClient: @Sendable (ServerEnvironment) -> WardenClient = { WardenClient(environment: $0) }

    /// The pulled sync belongs to a different account than the one being
    /// refreshed. Writing it would poison the target account's cache with
    /// ciphertext its user key cannot decrypt (Round 16 A.3: a mis-homed
    /// legacy refresh token synced account B's vault into account A's cache).
    struct ForeignSyncError: Error {}

    /// The load-bearing ownership invariant: a sync may only be written into
    /// (or decrypted as) the account it belongs to. Pure, for unit testing.
    nonisolated static func syncBelongs(_ sync: SyncResponse, toProfileId profileId: String?) -> Bool {
        guard let profileId else { return false }
        return sync.profile.id == profileId
    }

    // MARK: Offline-write drain (docs/design/OFFLINE_EDITING.md, phase D)

    /// Pushes the account's queued offline writes, in sequence order. Returns
    /// whether anything was pushed (the caller should resync after).
    ///
    /// Failure semantics: a transient (network/auth) error stops the drain —
    /// the remaining entries retry on the next online transition. A server
    /// *rejection* of an update (conflict on Bitwarden's revision check, or
    /// the item was deleted) re-creates the edit as a lossless conflicted
    /// copy named "… (offline edit)". A rejected delete means the item is
    /// already gone: the intent is satisfied. (Bitwarden and Vaultwarden both
    /// answer 400 when `lastKnownRevisionDate` is more than a second older than
    /// the server's copy.)
    func drainPendingWrites(
        session: VaultSession, client: WardenClient, accessToken: String
    ) async throws -> Bool {
        guard session.authorization.isActive, !Task.isCancelled,
              let store, let profileId = session.profileId else { return false }
        let writes = try store.pendingWrites(profileId: profileId)
        guard !writes.isEmpty else { return false }
        try session.validateBoundAccount(in: store)
        // Coalesce first, so a follow-up write on an item that was *created*
        // offline (and still holds a placeholder `local-…` id) never gets
        // pushed against that non-existent server id — which used to 404 and
        // resurrect deletes / duplicate edits.
        let items = writes.map {
            PendingWriteItem(
                writeId: $0.writeId,
                operation: PendingWriteOperation(rawValue: $0.operation),
                cipherId: $0.cipherId,
                payloadJSON: $0.payloadJSON,
                baseRevisionDate: $0.baseRevisionDate
            )
        }
        // A successful response acknowledges its exact immutable write IDs even
        // if the UI locks while awaiting it. Retaining a confirmed create would
        // duplicate it on retry; revocation instead stops the next mutation.
        let actions = Self.coalesce(items)
        // Validate before starting any mutation. Corrupt/unknown intents remain
        // on disk for recovery; consuming them would silently destroy edits.
        guard items.allSatisfy({ Self.isReadable(operation: $0.operation, payloadJSON: $0.payloadJSON) }), actions.allSatisfy({ action in
            switch action {
            case .create(let json, _), .update(_, let json, _, _): return Self.decodeRequest(json) != nil
            case .unreadable: return false
            case .drop, .softDelete: return true
            }
        }) else { throw PendingWriteFailure.unreadable }
        guard try store.pendingWriteAttempt(profileId: profileId) == nil else {
            throw PendingWriteFailure.uncertain
        }
        var changedAny = false
        for action in actions {
            do {
                try session.authorization.check()
                switch action {
                case let .create(payloadJSON, writeIds):
                    let target = try Self.targetCipherId(writeIds, items: items)
                    try await Self.deliver(store: store, session: session, client: client, accessToken: accessToken,
                        operation: .create, cipherId: target, request: Self.decodeRequest(payloadJSON), writeIds: writeIds)
                case let .update(cipherId, payloadJSON, baseRevisionDate, writeIds):
                    guard var request = Self.decodeRequest(payloadJSON) else { throw PendingWriteFailure.unreadable }
                    request.lastKnownRevisionDate = baseRevisionDate
                    request.passwordHistory = try await completeHistory(of: request, cipherId: cipherId,
                        session: session, client: client, accessToken: accessToken)
                    try session.authorization.check()
                    do {
                        try await Self.deliver(store: store, session: session, client: client, accessToken: accessToken,
                            operation: .update, cipherId: cipherId, request: request, writeIds: writeIds)
                    } catch WardenAPIError.httpFailure(let status, _) where status == 400 || status == 404 || status == 409 {
                        try session.authorization.check()
                        let copy = Self.conflictCopy(of: request, userKey: session.userKey)
                        try await Self.deliver(store: store, session: session, client: client, accessToken: accessToken,
                            operation: .create, cipherId: cipherId, request: copy, writeIds: writeIds)
                    }
                case let .softDelete(cipherId, writeIds):
                    try await Self.deliver(store: store, session: session, client: client, accessToken: accessToken,
                        operation: .softDelete, cipherId: cipherId, request: nil, writeIds: writeIds)
                case let .drop(writeIds):
                    let security = try await store.acquireSharedAccountSecurityAccess()
                    defer { security?.release() }
                    try session.validateBoundAccount(in: store)
                    for id in writeIds { try store.removePendingWrite(writeId: id) }
                case .unreadable:
                    throw PendingWriteFailure.unreadable
                }
                changedAny = true
            } catch let error as PendingWriteFailure {
                throw error
            } catch {
                // A definite rejection or failure before transmission can retry.
                // Unknown outcomes are quarantined by deliver, never replayed.
                break
            }
        }
        return changedAny
    }

    /// The queued edit's password history joined with the server's. An update
    /// replaces the whole list, and the edit may have been made from a cache
    /// that held none: rows from before history was stored lack it until the
    /// first full sync, and earlier versions queued edits without it.
    ///
    /// A failure to read the item stops the drain and keeps the edit. A
    /// refusal alone doesn't prove the item is gone (Vaultwarden answers 400
    /// for a missing one), so a full sync decides. An item it lacks is left to
    /// the update, which is then refused and becomes a conflict copy.
    private func completeHistory(of request: CipherWriteRequest, cipherId: String, session: VaultSession,
                                 client: WardenClient, accessToken: String) async throws -> [PasswordHistoryEntry]? {
        // A full list was built from newer changes than anything on the server.
        guard (request.passwordHistory?.count ?? 0) < PasswordHistoryEntry.limit else { return request.passwordHistory }
        let current: Cipher
        do { current = try await client.cipherUpdateSnapshot(id: cipherId, accessToken: accessToken).cipher }
        catch WardenAPIError.httpFailure(let status, _) where [400, 403, 404].contains(status) {
            let snapshot = try await verifiedServerSnapshot(session: session, client: client, accessToken: accessToken)
            guard let listed = snapshot.ciphers.first(where: { $0.id == cipherId }) else { return request.passwordHistory }
            current = listed
        }
        // Entries under another key would be unreadable in this item. That key
        // change also moved the revision, so the server refuses the update.
        guard current.organizationId == request.organizationId, current.key == request.key else { return request.passwordHistory }
        return PasswordHistoryEntry.merged(request.passwordHistory, current.passwordHistory)
    }

    private static func targetCipherId(_ ids: [String], items: [PendingWriteItem]) throws -> String {
        guard let target = items.first(where: { ids.contains($0.writeId) }) else { throw PendingWriteFailure.unreadable }
        return target.cipherId
    }

    /// Shared delivery boundary for both direct personal writes and queued
    /// drains. Save the immutable attempt BEFORE awaiting the native client.
    static func deliver(store: VaultStore, session: VaultSession, client: WardenClient, accessToken: String,
                        operation: PendingWriteOperation, cipherId: String, request: CipherWriteRequest?,
                        writeIds: [String], discardRejectedWrite: Bool = false) async throws {
        guard let profileId = session.profileId, let account = session.accountContext,
              account.environment == client.environment else { throw VaultUnlockError.accountChanged }
        try session.validateBoundAccount(in: store)
        do {
            try await PersonalWriteDelivery.deliver(store: store, profileId: profileId,
                authorization: session.authorization, client: client, accessToken: accessToken,
                operation: operation, cipherId: cipherId, request: request, writeIds: writeIds,
                account: account, discardRejectedWrite: discardRejectedWrite,
                retainSafeOfflineFailures: true, mirrorWhileRevoked: true)
        } catch is PersonalWriteDelivery.Failure { throw PendingWriteFailure.uncertain }
    }

    /// A SwiftData-free snapshot of a queued write, so ``coalesce`` is a pure
    /// function testable without a model context.
    struct PendingWriteItem: Sendable {
        let writeId: String
        let operation: PendingWriteOperation?
        let cipherId: String
        let payloadJSON: String?
        let baseRevisionDate: String?
    }

    /// One unit of work the drain performs after coalescing.
    enum DrainAction: Equatable, Sendable {
        case create(payloadJSON: String, writeIds: [String])
        case update(cipherId: String, payloadJSON: String, baseRevisionDate: String?, writeIds: [String])
        case softDelete(cipherId: String, writeIds: [String])
        /// No server call — just clear these queue entries.
        case drop(writeIds: [String])
        case unreadable(writeIds: [String])
    }

    /// Coalesces queued writes so a follow-up on a not-yet-synced
    /// (offline-created) item never targets its placeholder id:
    /// - **create + … + softDelete** → the item never reaches the server: dropped.
    /// - **create + edits** → a single create carrying the final payload.
    ///
    /// The final payload also takes on the password history of the ones before
    /// it: edits made from a cache that held none carry only the password each
    /// replaced.
    ///
    /// - **consecutive updates of a synced item** → one update carrying the
    ///   final payload and the *first* base revision. Each queued payload is the
    ///   whole item including the edits before it, and all share the revision
    ///   last seen from the server. Sent one by one, the first would advance
    ///   that revision and the server would reject the rest as conflicts.
    ///
    /// Grouped by
    /// `cipherId` — items are independent so cross-item order is irrelevant;
    /// per-item order is preserved. Pure and interruption-safe: it re-derives
    /// from the persisted queue on every drain, so a mid-drain stop just
    /// re-coalesces the remaining entries next time.
    nonisolated static func coalesce(_ items: [PendingWriteItem]) -> [DrainAction] {
        var order: [String] = []
        var groups: [String: [PendingWriteItem]] = [:]
        for item in items {
            if groups[item.cipherId] == nil { order.append(item.cipherId) }
            groups[item.cipherId, default: []].append(item)
        }
        var actions: [DrainAction] = []
        for id in order {
            let group = groups[id] ?? []
            let writeIds = group.map(\.writeId)
            if group.contains(where: { $0.operation == .create }) {
                if group.contains(where: { $0.operation == .softDelete }) {
                    actions.append(.drop(writeIds: writeIds))
                } else if let first = group.compactMap(\.payloadJSON).first {
                    let payload = group.compactMap(\.payloadJSON).dropFirst().reduce(first, carryingHistory)
                    actions.append(.create(payloadJSON: payload, writeIds: writeIds))
                } else {
                    actions.append(.unreadable(writeIds: writeIds))
                }
            } else {
                for item in group {
                    switch item.operation {
                    case .update:
                        // An unreadable payload is never absorbed: the drain
                        // must stop for it, not discard it.
                        if let payload = item.payloadJSON,
                           case let .update(cipherId, previous, base, ids)? = actions.last, cipherId == item.cipherId,
                           !previous.isEmpty {
                            actions[actions.count - 1] = .update(cipherId: cipherId,
                                payloadJSON: carryingHistory(previous, payload),
                                baseRevisionDate: base, writeIds: ids + [item.writeId])
                            continue
                        }
                        actions.append(.update(
                            cipherId: item.cipherId,
                            payloadJSON: item.payloadJSON ?? "",
                            baseRevisionDate: item.baseRevisionDate,
                            writeIds: [item.writeId]
                        ))
                    case .softDelete:
                        actions.append(.softDelete(cipherId: item.cipherId, writeIds: [item.writeId]))
                    case .create, .none:
                        actions.append(.unreadable(writeIds: [item.writeId]))
                    }
                }
            }
        }
        return actions
    }

    /// The later payload, with any password history only the earlier one has.
    private nonisolated static func carryingHistory(_ earlier: String, _ later: String) -> String {
        guard let previous = decodeRequest(earlier), let history = previous.passwordHistory,
              var request = decodeRequest(later),
              previous.key == request.key, previous.organizationId == request.organizationId else { return later }
        request.passwordHistory = PasswordHistoryEntry.merged(request.passwordHistory, history)
        return (try? JSONEncoder().encode(request)).map { String(decoding: $0, as: UTF8.self) } ?? later
    }

    /// A lossless conflicted copy: the same encrypted request, re-posted as a
    /// new item renamed "<name> (offline edit)" (decrypt + re-encrypt under
    /// the user key — offline scope is personal items only). If the name can't
    /// be decrypted the copy keeps the original name; nothing is ever dropped.
    nonisolated static func conflictCopy(
        of request: CipherWriteRequest, userKey: SymmetricCryptoKey
    ) -> CipherWriteRequest {
        var copy = request
        copy.lastKnownRevisionDate = nil
        if let parsed = try? EncString(parsing: request.name),
           let plain = try? userKey.decryptUTF8(parsed),
           let renamed = try? userKey.encrypt(Data("\(plain) (offline edit)".utf8)).serialized {
            copy.name = renamed
        }
        return copy
    }

    private nonisolated static func decodeRequest(_ json: String?) -> CipherWriteRequest? {
        guard let json else { return nil }
        return try? JSONDecoder().decode(CipherWriteRequest.self, from: Data(json.utf8))
    }

    nonisolated static func isReadable(operation: PendingWriteOperation?, payloadJSON: String?) -> Bool {
        switch operation {
        case .create, .update: return decodeRequest(payloadJSON) != nil
        case .softDelete: return true
        case .none: return false
        }
    }

    /// Full pull, cache refresh, and re-decryption into an updated session.
    func resync(session: VaultSession, client: WardenClient, accessToken: String) async throws -> VaultSession {
        // Read before the pull, never after: a change landing between the two
        // would otherwise be recorded as pulled, and later checks would skip
        // it. This way round, the worst case is one unneeded pull.
        let revision = try await client.revisionDateIfAvailable(accessToken: accessToken)
        return try await pull(session: session, client: client, accessToken: accessToken, revision: revision)
    }

    /// Pulls only if the server has changed since this session's items were
    /// pulled; returns nil when they are still current. A check the server
    /// can't answer pulls, so servers without the endpoint keep syncing.
    func resyncIfChanged(session: VaultSession, client: WardenClient, accessToken: String) async throws -> VaultSession? {
        let revision = try await client.revisionDateIfAvailable(accessToken: accessToken)
        try session.authorization.check()
        if let revision, revision == session.serverRevisionMs { return nil }
        return try await pull(session: session, client: client, accessToken: accessToken, revision: revision)
    }

    /// Replaces the cache and session with the server's vault. `revision` must
    /// have been read before this call.
    private func pull(session: VaultSession, client: WardenClient, accessToken: String, revision: Int64?) async throws -> VaultSession {
        try session.authorization.check()
        guard let store, let profileId = session.profileId else { throw ForeignSyncError() }
        try session.validateBoundAccount(in: store)
        let security = try await store.acquireSharedAccountSecurityAccess()
        defer { security?.release() }
        let sync = try await verifiedServerSnapshot(session: session, client: client, accessToken: accessToken)
        try store.replaceVault(profileId: profileId, sync: sync, syncDate: .now, serverRevisionMs: revision)
        return try sessionFromSnapshot(sync, session: session, revision: revision)
    }

    /// Recovery can inspect server state without draining or applying edits.
    /// Keep the same account/key checks as an ordinary authenticated refresh.
    func verifiedServerSnapshot(session: VaultSession, client: WardenClient, accessToken: String) async throws -> SyncResponse {
        guard let store, let account = session.accountContext, client.environment == account.environment else {
            throw ForeignSyncError()
        }
        try session.validateBoundAccount(in: store)
        let sync = try await client.sync(accessToken: accessToken)
        try session.authorization.check()
        try validateServerSnapshot(sync, session: session)
        return sync
    }

    func validateServerSnapshot(_ sync: SyncResponse, session: VaultSession) throws {
        guard let store, let account = session.accountContext else { throw ForeignSyncError() }
        try session.validateBoundAccount(in: store)
        guard try account.matchesSnapshot(sync) else { throw ForeignSyncError() }
    }

    private func sessionFromSnapshot(_ sync: SyncResponse, session: VaultSession, revision: Int64?) throws -> VaultSession {
        // Rebuild the org keyring, items, folders, and collections together
        // from the fresh profile. Decrypting items *without* the keyring (the
        // prior bug) mapped org-shared items under the user key alone, so they
        // rendered "(unable to decrypt)" after any sync — and every write
        // resyncs — until the next full unlock rebuilt the keyring.
        let decrypted = Self.decrypt(sync, userKey: session.userKey)
        var updated = session
        updated.orgKeyring = decrypted.keyring
        if let store, let profileId = session.profileId,
           !(try store.pendingWrites(profileId: profileId)).isEmpty {
            updated.allItems = VaultItem.items(fromStored: try store.ciphers(profileId: profileId),
                userKey: session.userKey, keyring: decrypted.keyring)
            updated.serverRevisionMs = nil // showing unsent edits
        } else {
            updated.allItems = decrypted.items
            updated.serverRevisionMs = revision
        }
        updated.folders = decrypted.folders
        updated.collections = decrypted.collections
        updated.organizations = decrypted.organizations
        return updated
    }

    /// Decrypts a full sync into its keyring + item/folder/collection views.
    /// Shared by ``resync`` and ``attemptOnlineUpgrade`` so the two paths
    /// can't drift (they did: only one rebuilt the org keyring).
    private static func decrypt(
        _ sync: SyncResponse, userKey: SymmetricCryptoKey
    ) -> (keyring: OrgKeyring, items: [VaultItem], folders: [VaultFolder],
          collections: [VaultCollection], organizations: [VaultOrganization]) {
        let keyring = OrgKeyring(profile: sync.profile, userKey: userKey)
        return (
            keyring,
            VaultItem.items(from: sync, userKey: userKey, keyring: keyring),
            VaultFolder.folders(from: sync, userKey: userKey),
            VaultCollection.collections(from: sync, keyring: keyring, userKey: userKey),
            VaultOrganization.list(from: sync.profile)
        )
    }

    /// Tries to upgrade an offline (cache-unlocked) session to an online one
    /// using the stored refresh token. Returns nil when the session should
    /// stay as it is (offline, transient failure, or superseded).
    ///
    /// `isStillCurrent` is re-checked after every await so a session the
    /// user has locked or replaced mid-flight is never overwritten.
    ///
    /// `needsFullPull` is set when a store migration added columns the cached
    /// rows don't have yet. The session then goes online only once they are
    /// filled: an online edit replaces the whole item, so one built from an
    /// incomplete row would erase what is missing. Until then edits queue, and
    /// the drain completes them.
    func attemptOnlineUpgrade(
        account: LockedAccount,
        session: VaultSession,
        needsFullPull: Bool = false,
        isStillCurrent: @MainActor () -> Bool
    ) async -> VaultSession? {
        guard isStillCurrent(), session.authorization.isActive,
              let environment = account.environment, let store,
              let context = session.accountContext, context == account.accountContext else { return nil }
        let client = makeClient(environment)
        do {
            try session.validateBoundAccount(in: store)
            let (token, profile) = try await AccountSessionRefresher(store: store, tokens: tokenVault, makeClient: makeClient)
                .refreshWithProfile(account: context, authorization: session.authorization)
            try session.validateBoundAccount(in: store)
            guard isStillCurrent() else { return nil }
            var online = session
            online.client = client
            online.accessToken = token.accessToken
            // Drain before any full pull can replace the optimistic cache.
            if needsFullPull {
                // Edits that need review stay queued, and the pull keeps
                // showing them.
                do { _ = try await drainPendingWrites(session: online, client: client, accessToken: token.accessToken) }
                catch is PendingWriteFailure {}
                guard isStillCurrent() else { return nil }
                return try await resync(session: online, client: client, accessToken: token.accessToken)
            }
            if !(try store.pendingWrites(profileId: account.profileId)).isEmpty {
                return online
            }
            let revision = try await client.revisionDateIfAvailable(accessToken: token.accessToken)
            try session.validateBoundAccount(in: store)
            guard isStillCurrent() else { return nil }
            if let revision, revision == account.serverRevisionMs {
                // The cache keeps no membership status, so the organizations an
                // item can move to come from the profile. Without that list,
                // leave the revision unset and let the next check pull it.
                let hasOrganizations = try !store.organizations(profileId: account.profileId).isEmpty
                if profile.organizations != nil || !hasOrganizations {
                    online.organizations = VaultOrganization.list(from: profile)
                    online.serverRevisionMs = revision
                }
                return online
            }
            return try await pull(session: online, client: client, accessToken: token.accessToken, revision: revision)
        } catch {
            return nil // shared refresh performs conditional credential cleanup
        }
    }
}

extension WardenClient {
    /// The account's revision date, or nil if the server answers without a
    /// usable one. A failed connection throws instead of returning nil: the
    /// pull that follows would only wait out the same timeout again.
    func revisionDateIfAvailable(accessToken: String) async throws -> Int64? {
        do { return try await accountRevisionDate(accessToken: accessToken) }
        catch let error as URLError { throw error }
        catch let error as CancellationError { throw error }
        catch { return nil }
    }
}
