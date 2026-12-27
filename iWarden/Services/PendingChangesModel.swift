import Foundation
import Observation
import WardenAPI
import WardenSecurity
import WardenStore
import WardenVault

/// Account/session-bound review. Reading the server never drains the queue;
/// destructive or duplicate-risk decisions require explicit UI confirmation.
@MainActor @Observable
final class PendingChangesModel: Identifiable {
    let id = UUID()
    struct Change: Identifiable {
        let id: String
        let cipherId: String
        let operation: Int
        let payloadJSON: String?
        let title: String
        let date: Date
        let uncertain: Bool
        let unreadable: Bool
    }
    struct ServerItem: Identifiable {
        let id: String
        let name: String
        let username: String?
    }
    enum Decision { case retry, discard }
    enum Failure: Error { case stillSaving, unavailable }
    let email: String
    private let session: VaultSession
    private let store: VaultStore
    private let sync: SyncService
    private let isCurrent: () -> Bool
    private let didResolve: () -> Void
    private let request = SessionAuthorization()
    private var pendingTask: Task<Void, Never>?
    private(set) var changes: [Change] = []
    private(set) var serverItems: [ServerItem] = []
    private(set) var checkedAt: Date?
    private(set) var busy = false
    var error: String?

    init(session: VaultSession, store: VaultStore, sync: SyncService,
         isCurrent: @escaping () -> Bool, didResolve: @escaping () -> Void) {
        self.session = session; self.email = session.email; self.store = store
        self.sync = sync; self.isCurrent = isCurrent; self.didResolve = didResolve
    }

    func cancel() {
        request.revoke(); pendingTask?.cancel(); pendingTask = nil
        changes = []; serverItems = []
    }
    func requestServerCheck() {
        guard !busy else { return }
        pendingTask = Task { await self.checkServer() }
    }
    func requestResolution(_ change: Change, decision: Decision) {
        guard !busy else { return }
        pendingTask = Task { await self.resolve(change, decision: decision) }
    }
    private func check() throws {
        try request.check(); try session.authorization.check()
        guard isCurrent() else { throw CancellationError() }
    }

    func reload() {
        do {
            try check()
            guard let profile = session.profileId else { throw Failure.unavailable }
            let writes = try store.pendingWrites(profileId: profile)
            let attempt = try store.pendingWriteAttempt(profileId: profile)
            let captured = Set(try attempt?.writeIds() ?? [])
            var result: [Change] = []
            func title(_ cipherId: String) -> String {
                session.item(id: cipherId)?.name ?? "Saved local edit"
            }
            if let attempt {
                result.append(Change(id: attempt.attemptId, cipherId: attempt.cipherId,
                    operation: attempt.operation, payloadJSON: attempt.payloadJSON,
                    title: title(attempt.cipherId), date: attempt.startedAt, uncertain: true,
                    unreadable: !SyncService.isReadable(operation: PendingWriteOperation(rawValue: attempt.operation),
                        payloadJSON: attempt.payloadJSON)))
            }
            result += writes.filter { !captured.contains($0.writeId) }.map {
                Change(id: $0.writeId, cipherId: $0.cipherId, operation: $0.operation,
                    payloadJSON: $0.payloadJSON, title: title($0.cipherId), date: $0.queuedAt,
                    uncertain: false, unreadable: !SyncService.isReadable(operation: PendingWriteOperation(rawValue: $0.operation),
                        payloadJSON: $0.payloadJSON))
            }
            changes = result
        } catch { show(error) }
    }

    private func snapshot() async throws -> SyncResponse {
        try check()
        guard let client = session.client, let token = session.accessToken else { throw Failure.unavailable }
        let result = try await sync.verifiedServerSnapshot(session: session, client: client, accessToken: token)
        try check()
        return result
    }

    private func publish(_ snapshot: SyncResponse) {
        serverItems = VaultItem.items(from: snapshot, userKey: session.userKey).filter { !$0.isOrgItem }.map {
            ServerItem(id: $0.id, name: $0.name, username: $0.username)
        }.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        checkedAt = .now
    }

    func checkServer() async {
        guard !busy else { return }
        busy = true; error = nil
        defer { busy = false }
        do { publish(try await snapshot()) } catch { show(error) }
    }

    func resolve(_ change: Change, decision: Decision) async {
        guard !busy else { return }
        busy = true; error = nil
        defer { busy = false }
        do {
            try check()
            guard !SyncService.isAttemptActive(change.id) else { throw Failure.stillSaving }
            let security: ProcessFileLock.Lease?
            if let url = store.accountSecurityLockURL {
                security = try await ProcessFileLock.acquire(at: url, mode: .shared, timeout: .milliseconds(100))
            } else { security = nil }
            defer { security?.release() }
            try check()
            let lease: ProcessFileLock.Lease?
            if let url = store.pendingDeliveryLockURL {
                lease = try await ProcessFileLock.acquire(at: url, timeout: .milliseconds(100))
            } else { lease = nil }
            defer { lease?.release() }
            // Fetch again after confirmation. No stale preview can authorize a
            // decision for a different account, unlock session or delivery.
            let fresh = try await snapshot()
            guard let profile = session.profileId else { throw Failure.unavailable }
            if change.uncertain {
                try store.resolvePendingWriteAttempt(profileId: profile, attemptId: change.id,
                    retry: decision == .retry, serverSnapshot: fresh)
            } else {
                guard decision == .discard else { throw Failure.unavailable }
                try store.discardPendingWrite(profileId: profile, writeId: change.id,
                    cipherId: change.cipherId, operation: change.operation,
                    payloadJSON: change.payloadJSON, serverSnapshot: fresh)
            }
            publish(fresh); didResolve(); reload()
        } catch { show(error) }
    }

    /// Ciphertext-only recovery, deliberately excluding decrypted titles,
    /// usernames, vault keys and authentication tokens. Not a full vault backup.
    func encryptedRecoveryCopy() throws -> Data {
        try check()
        guard let profile = session.profileId else { throw Failure.unavailable }
        let writes = try store.pendingWrites(profileId: profile).map { write -> [String: Any] in
            ["writeId": write.writeId, "cipherId": write.cipherId, "operation": write.operation,
             "payloadJSON": write.payloadJSON as Any? ?? NSNull(),
             "baseRevisionDate": write.baseRevisionDate as Any? ?? NSNull(), "sequence": write.sequence]
        }
        var result: [String: Any] = ["format": "iwarden-encrypted-pending-recovery", "version": 1,
                                     "accountProfileId": profile, "writes": writes]
        if let attempt = try store.pendingWriteAttempt(profileId: profile) {
            result["attempt"] = ["attemptId": attempt.attemptId, "cipherId": attempt.cipherId,
                "operation": attempt.operation, "payloadJSON": attempt.payloadJSON as Any? ?? NSNull(),
                "writeIdsJSON": attempt.writeIdsJSON]
        }
        return try JSONSerialization.data(withJSONObject: result, options: [.prettyPrinted, .sortedKeys])
    }

    private func show(_ failure: Error) {
        guard request.isActive, session.authorization.isActive, isCurrent(), !(failure is CancellationError) else { return }
        switch failure {
        case Failure.stillSaving, ProcessFileLock.Failure.timeout:
            error = "A save is still in progress. Wait for it to finish, then reopen this review."
        case Failure.unavailable:
            error = "Reconnect and sync this account before checking or resolving its saved edits."
        case VaultStoreError.pendingWriteAttemptChanged:
            error = "These pending changes have changed. Reopen this review before deciding."
        default: error = AppModel.describe(failure)
        }
    }
}
