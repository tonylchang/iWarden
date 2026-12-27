import Foundation
import WardenAPI
import WardenSecurity
import WardenStore

/// Native delivery shared by the app and extension login saver. Unknown server
/// outcomes retain an encrypted intent; they never authorize an automatic retry.
@MainActor
public enum PersonalWriteDelivery {
    public enum Failure: Error, LocalizedError, Sendable {
        case unconfirmed, pendingChanges
        public nonisolated var errorDescription: String? {
            switch self {
            case .unconfirmed:
                return "The login save couldn't be confirmed. Open iWarden to review pending changes before saving again."
            case .pendingChanges:
                return "Open iWarden to sync or review its pending changes before saving another login."
            }
        }
    }
    private static var activeAttemptIds: Set<String> = []
    public static func isAttemptActive(_ id: String) -> Bool { activeAttemptIds.contains(id) }

    /// Existing batches pass immutable write IDs. An online-only extension
    /// create omits IDs to atomically persist its new intent and boundary.
    /// Confirmation can be acknowledged after revocation; callers must check
    /// authorization again before completing any UI or using plaintext.
    @discardableResult
    public static func deliver(store: VaultStore, profileId: String, authorization: SessionAuthorization,
                               client: WardenClient, accessToken: String,
                               operation: PendingWriteOperation, cipherId: String, request: CipherWriteRequest?,
                               writeIds: [String]? = nil, account: VaultAccountContext? = nil,
                               discardRejectedWrite: Bool, retainSafeOfflineFailures: Bool,
                               mirrorWhileRevoked: Bool) async throws -> Cipher? {
        try authorization.check()
        // Shared security access permits another local edit to queue during a
        // normal delivery. Account security changes require exclusive access.
        let securityLease: ProcessFileLock.Lease?
        if let url = store.accountSecurityLockURL { securityLease = try await ProcessFileLock.acquire(at: url, mode: .shared) }
        else { securityLease = nil }
        defer { securityLease?.release() }
        try store.requireNoKeyRotation(profileId: profileId)
        try authorization.check()
        try account?.validate(in: store)
        let lease: ProcessFileLock.Lease?
        if let url = store.pendingDeliveryLockURL { lease = try await ProcessFileLock.acquire(at: url) }
        else { lease = nil }
        defer { lease?.release() }
        try authorization.check()
        try account?.validate(in: store)
        let payload = try request.map { String(decoding: try JSONEncoder().encode($0), as: UTF8.self) }
        let attemptId: String
        do {
            attemptId = try store.beginPendingWriteAttempt(profileId: profileId, operation: operation,
                cipherId: cipherId, payloadJSON: payload, writeIds: writeIds)
        } catch VaultStoreError.pendingWriteAttemptExists { throw Failure.pendingChanges }
        activeAttemptIds.insert(attemptId)
        defer { activeAttemptIds.remove(attemptId) }
        let created: Cipher?
        var updatedRevision: String?
        do {
            switch operation {
            case .create:
                guard let request else { throw Failure.unconfirmed }
                created = try await client.createCipher(request, accessToken: accessToken)
            case .update:
                guard let request else { throw Failure.unconfirmed }
                updatedRevision = try await client.updateCipher(id: cipherId, request, accessToken: accessToken).revisionDate
                created = nil
            case .softDelete:
                do { try await client.softDeleteCipher(id: cipherId, accessToken: accessToken) }
                catch WardenAPIError.httpFailure(let status, _) where status == 400 || status == 404 {}
                created = nil
            }
        } catch {
            if definitelyRejectedOrNotSent(error) {
                do {
                    if discardRejectedWrite && (!retainSafeOfflineFailures || !isSafelyRetryable(error)) {
                        try store.acknowledgePendingWriteAttempt(profileId: profileId, attemptId: attemptId)
                    } else {
                        try store.clearPendingWriteAttempt(profileId: profileId, attemptId: attemptId)
                    }
                } catch { throw Failure.unconfirmed }
                throw error
            }
            throw Failure.unconfirmed
        }
        // A confirmed remote result acknowledges the exact batch even after
        // revocation. Changed account metadata must never receive its old cache.
        var ownerStillMatches = true
        do { try account?.validate(in: store) } catch { ownerStillMatches = false }
        do {
            try store.acknowledgePendingWriteAttempt(profileId: profileId, attemptId: attemptId,
                createdCipher: created, mirrorCreatedCipher: ownerStillMatches && (authorization.isActive || mirrorWhileRevoked),
                // Only a queued edit was already visible in the cache, so only
                // then is a later edit known to be built on top of this one.
                updatedRevision: discardRejectedWrite ? nil : updatedRevision,
                replacing: request?.lastKnownRevisionDate)
        } catch { throw Failure.unconfirmed }
        guard ownerStillMatches else { throw VaultUnlockError.accountChanged }
        return created
    }

    /// Whether the server definitively did not apply the write (it rejected
    /// the request) or the request was never sent. 401 and 429 belong here:
    /// an expired token or a rate limit proves the mutation was not applied.
    /// For queued drains (`discardRejectedWrite == false`) this clears the
    /// attempt, keeps the queued intent, and rethrows the HTTP error, so the
    /// caller can refresh the access token (or back off) and retry. Treating
    /// them as unconfirmed would strand the edit as "confirmation lost" and
    /// hide the 401 from `AppModel.performResync`'s refresh-and-retry path.
    /// 5xx and mid-flight network errors stay excluded: the server may have
    /// applied the write.
    private static func definitelyRejectedOrNotSent(_ error: Error) -> Bool {
        if case WardenAPIError.httpFailure(let status, _) = error {
            return [400, 401, 403, 404, 409, 422, 429].contains(status)
        }
        guard let error = error as? URLError else { return false }
        switch error.code {
        case .notConnectedToInternet, .cannotFindHost, .cannotConnectToHost, .dnsLookupFailed,
             .badURL, .unsupportedURL, .serverCertificateUntrusted, .serverCertificateHasBadDate,
             .serverCertificateNotYetValid, .clientCertificateRejected, .clientCertificateRequired:
            return true
        default: return false
        }
    }

    /// The write was not applied and nothing is wrong with it: the server was
    /// unreachable, or the access token had expired.
    private static func isSafelyRetryable(_ error: Error) -> Bool {
        if case WardenAPIError.httpFailure(401, _) = error { return true }
        guard let error = error as? URLError else { return false }
        return [.notConnectedToInternet, .cannotFindHost, .cannotConnectToHost, .dnsLookupFailed].contains(error.code)
    }
}
