import AuthenticationServices
import Foundation
import Observation
import OSLog
import WardenPortability
import WardenSecurity
import WardenStore

/// Owns a single OS transfer. The token may wait for account selection/unlock;
/// plaintext is requested only after that choice, then bound to that session.
@MainActor @Observable
final class CredentialImportModel {
    private static let logger = Logger(subsystem: "net.1x0.iWarden", category: "CredentialImport")
    struct ResultSummary {
        let imported: Int
        let skippedDuplicates: Int
        let failedItems: Int
        let failedFolders: Int
    }
    enum Phase: Equatable {
        case idle, choosingAccount, waitingForUnlock, waitingForConnection, receiving, preview, importing, finished, failed
    }
    private(set) var phase: Phase = .idle
    private(set) var selectedProfileID: String?
    private(set) var accountEmail = ""
    private(set) var accountServer = ""
    private(set) var itemNames: [String] = []
    private(set) var omissions: [String] = []
    private(set) var message: String?
    var interruptionNotice: String?
    // CEF may add passkeys to a login with the same name. The existing file
    // import's metadata matcher must be an explicit choice, never the default.
    var deduplicate = false
    private(set) var summary: ResultSummary?
    private var token: UUID?
    private var pendingVault: PortableVault?
    private var session: VaultSession?
    private var authorization = SessionAuthorization()
    private var work: Task<Void, Never>?
    private let receive: @MainActor (UUID) async throws -> ASExportedCredentialData
    private let store: VaultStore?

    init(store: VaultStore? = nil, receive: @escaping @MainActor (UUID) async throws -> ASExportedCredentialData = {
        try await ASCredentialImportManager().importCredentials(token: $0)
    }) { self.store = store; self.receive = receive }

    var isPresented: Bool { phase != .idle && phase != .waitingForUnlock }
    var isBusy: Bool { phase == .receiving || phase == .importing }

    static func supportsActivityType(_ type: String) -> Bool {
        type == ASCredentialExchangeActivity || type == "ASCredentialExchangeActivityType"
    }

    @discardableResult
    func handle(_ activity: NSUserActivity) -> Bool {
        guard Self.supportsActivityType(activity.activityType) else { return false }
        // Never log the authorization token or any incoming credential data.
        Self.logger.notice("Received credential import activity")
        cancel()
        guard let token = activity.userInfo?[ASCredentialImportToken] as? UUID else {
            phase = .failed; message = "This credential transfer is missing its authorization. Start it again in the other app."
            return true
        }
        self.token = token; phase = .choosingAccount
        return true
    }

    /// Call before switching accounts so that only the requested unlock can
    /// resume this token. No received secret survives an account transition.
    func select(profileID: String?) {
        guard phase == .choosingAccount else { return }
        selectedProfileID = profileID; phase = .waitingForUnlock
    }

    func sessionChanged(_ current: VaultSession?, profileID: String?) {
        if phase == .waitingForUnlock || phase == .waitingForConnection {
            guard selectedProfileID == nil || selectedProfileID == profileID else { cancel(); return }
            if phase == .waitingForConnection,
               current?.authorization !== session?.authorization { cancel(); return }
            guard let current else { return }
            guard current.authorization.isActive, current.profileId == profileID else { cancel(); return }
            guard let profileID = current.profileId, !current.isDemo else {
                clearSecrets(); phase = .failed
                message = "Connect to your account, then start the transfer again."
                return
            }
            // A cache unlock is intentionally offline first. Preserve the
            // authorization until that same session's refresh finishes, without
            // asking the system for plaintext during the connection attempt.
            if !current.canSync {
                selectedProfileID = profileID; session = current
                accountEmail = current.email; phase = .waitingForConnection
                return
            }
            startReceiving(current)
        } else if session != nil, current?.authorization !== session?.authorization { cancel() }
    }

    private func startReceiving(_ session: VaultSession) {
        guard let token, let profileID = session.profileId, !session.isDemo, session.canSync else {
            clearSecrets(); phase = .failed; message = "Connect to your account, then start the transfer again."
            return
        }
        selectedProfileID = profileID; self.session = session; accountEmail = session.email
        accountServer = session.client?.environment.apiBaseURL.absoluteString ?? ""
        self.token = nil; phase = .receiving
        let operation = authorization
        work = Task { [weak self, receive] in
            do {
                try operation.check(); try session.authorization.check()
                let data = try await receive(token)
                try operation.check(); try session.authorization.check()
                let mapping = Task.detached { try CredentialExchangeAdapter.read(data) }
                let imported = try await withTaskCancellationHandler { try await mapping.value } onCancel: { mapping.cancel() }
                try operation.check(); try session.authorization.check()
                guard let self, self.authorization === operation else { return }
                self.pendingVault = imported.vault
                self.itemNames = imported.vault.items.map(\.name)
                self.omissions = imported.omissions
                self.phase = .preview
            } catch {
                guard let self, self.authorization === operation, operation.isActive, session.authorization.isActive else { return }
                self.clearSecrets(); self.phase = .failed
                self.message = (error as? CredentialExchangeAdapter.Failure)?.errorDescription
                    ?? "Couldn't receive credentials. Start the transfer again in the other app."
            }
        }
    }

    func confirm(onImported: @escaping @MainActor () async -> Void) {
        guard phase == .preview, let vault = pendingVault, let session else { return }
        phase = .importing
        let operation = authorization, deduplicate = deduplicate
        work = Task { [weak self, store] in
            do {
                let summary = try await ImportCoordinator(store: store).run(vault, session: session,
                    deduplicate: deduplicate, authorization: operation)
                try operation.check(); try session.authorization.check()
                guard let self, self.authorization === operation else { return }
                self.clearSecrets()
                self.summary = ResultSummary(imported: summary.imported, skippedDuplicates: summary.skippedDuplicates,
                    failedItems: summary.failed.count, failedFolders: summary.failedFolders.count)
                self.phase = .finished
                await onImported()
            } catch {
                guard let self, self.authorization === operation, operation.isActive, session.authorization.isActive else { return }
                self.clearSecrets(); self.phase = .failed
                self.message = (error as? ImportCoordinator.Interrupted)?.errorDescription
                    ?? (error as? ImportCoordinator.Failure)?.errorDescription
                    ?? (error as? KeyRotationRecoveryError)?.errorDescription
                    ?? "Import stopped. Some items may already have been saved. Sync your vault before trying again."
            }
        }
    }

    func cancel() {
        if phase == .importing {
            interruptionNotice = "Import stopped. Some items may already have been saved to the selected account. Sync that vault before trying again."
        }
        authorization.revoke(); work?.cancel(); work = nil
        authorization = SessionAuthorization()
        clearSecrets(); summary = nil; selectedProfileID = nil; message = nil; phase = .idle
    }

    private func clearSecrets() {
        token = nil; pendingVault = nil; session = nil
        itemNames = []; omissions = []; accountEmail = ""; accountServer = ""
    }
}
