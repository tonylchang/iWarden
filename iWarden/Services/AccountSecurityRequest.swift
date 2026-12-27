import Foundation
import WardenSecurity
import WardenStore
import WardenVault

/// A confirmation's original account and unlock epoch. Retains no vault key,
/// password or decrypted session. Dismissal also revokes this request itself.
@MainActor
final class AccountSecurityRequest {
    enum Failure: Error, LocalizedError, Sendable {
        case pendingChanges, busy, unavailable
        nonisolated var errorDescription: String? {
            switch self {
            case .pendingChanges:
                return "This device has pending vault changes. Close this form, then sync or review pending changes before changing account security."
            case .busy:
                return "Another vault operation is still running. Try again when it finishes."
            case .unavailable:
                return "Your saved vault is unavailable. Reopen iWarden before changing account security."
            }
        }
    }

    struct ExclusiveWriteAccess {
        fileprivate let security: ProcessFileLock.Lease
        fileprivate let delivery: ProcessFileLock.Lease
        func release() { delivery.release(); security.release() }
    }
    static let expiredMessage = "This confirmation is no longer active. Close it and open a new one for the account you want to change."
    let account: VaultAccountContext
    let sessionAuthorization: SessionAuthorization
    private let authorization = SessionAuthorization()

    init(account: VaultAccountContext, sessionAuthorization: SessionAuthorization) {
        self.account = account
        self.sessionAuthorization = sessionAuthorization
    }

    var isActive: Bool { authorization.isActive && sessionAuthorization.isActive }
    func cancel() { authorization.revoke() }
    func check() throws {
        try authorization.check()
        try sessionAuthorization.check()
    }

    /// Keep both leases through the caller's check, network action and local
    /// cleanup. Normal personal delivery uses shared security access first;
    /// recovery owns the delivery lease. No accepted intent can arrive between
    /// the empty-queue check and cleanup in a persistent cooperating store.
    func acquireExclusiveWriteAccess(store: VaultStore, validate: () throws -> Void) async throws -> ExclusiveWriteAccess {
        try validate()
        guard let securityURL = store.accountSecurityLockURL, let deliveryURL = store.pendingDeliveryLockURL else {
            throw Failure.unavailable
        }
        let security: ProcessFileLock.Lease
        do { security = try await ProcessFileLock.acquire(at: securityURL) }
        catch ProcessFileLock.Failure.timeout { throw Failure.busy }
        do {
            try validate()
            let delivery = try await ProcessFileLock.acquire(at: deliveryURL)
            do {
                try validate()
                guard try !store.hasPendingPersonalChanges(profileId: account.profileId) else { throw Failure.pendingChanges }
                return ExclusiveWriteAccess(security: security, delivery: delivery)
            } catch { delivery.release(); throw error }
        } catch {
            security.release()
            if case ProcessFileLock.Failure.timeout = error { throw Failure.busy }
            throw error
        }
    }
}
