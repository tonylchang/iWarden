import AuthenticationServices
import Foundation
import LocalAuthentication
import Observation
import WardenPortability
import WardenSecurity
import WardenStore
import WardenVault

@MainActor @Observable
final class CredentialExportModel {
    enum Phase: Equatable { case selection, preparing, preview, requesting, sending, finished, cancelled, failed }
    private(set) var phase: Phase = .selection
    var selectedIDs: Set<String> = []
    private(set) var omissions: [String] = []
    private(set) var itemCount = 0
    private(set) var message: String?
    private var payload: ASExportedCredentialData?
    private var authorization = SessionAuthorization()
    private var sessionAuthorization: SessionAuthorization?
    private var account: VaultAccountContext?
    private var work: Task<Void, Never>?
    private var expiration: Task<Void, Never>?
    private let authenticate: @MainActor () async throws -> Void
    private let prepare: @MainActor (VaultSession, Set<String>) async throws -> CredentialExchangeAdapter.Exported
    private let store: VaultStore?

    init(store: VaultStore?, authenticate: @escaping @MainActor () async throws -> Void = CredentialExportModel.authenticateOwner,
         prepare: (@MainActor (VaultSession, Set<String>) async throws -> CredentialExchangeAdapter.Exported)? = nil) {
        self.store = store
        self.authenticate = authenticate
        self.prepare = prepare ?? { try await ExportService(store: store).nativeExport(session: $0, selectedIDs: $1) }
    }

    var isBusy: Bool { phase == .preparing || phase == .requesting || phase == .sending }
    var hasPendingPayload: Bool { payload != nil }

    func reset() {
        cancel(); message = nil; phase = .selection
    }

    static func eligibleItems(in session: VaultSession) -> [VaultItem] {
        session.items.filter { !$0.isOrgItem && !$0.isArchived && ($0.type == .login || $0.type == .secureNote) }
    }

    func prepareSelection(session: VaultSession) {
        guard phase == .selection, !selectedIDs.isEmpty, session.canSync, !session.isDemo,
              selectedIDs.isSubset(of: Set(Self.eligibleItems(in: session).map(\.id))) else { return }
        guard let store, let account = session.accountContext else {
            phase = .failed
            message = ExportService.Failure.accountChanged.errorDescription
            return
        }
        self.account = account
        phase = .preparing; sessionAuthorization = session.authorization
        let operation = authorization, ids = selectedIDs
        expiration = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(300)) } catch { return }
            guard let self, self.authorization === operation else { return }
            self.cancel(); self.message = "The transfer expired. Review your selection again."
        }
        work = Task { [weak self, authenticate, prepare] in
            do {
                try operation.check(); try session.validateBoundAccount(in: store)
                // Every transfer requires fresh owner authentication, including
                // all items whose server-side re-prompt flag has changed.
                try await authenticate()
                try operation.check(); try session.validateBoundAccount(in: store)
                let prepared = try await prepare(session, ids)
                try operation.check(); try session.validateBoundAccount(in: store)
                guard let self, self.authorization === operation else { return }
                self.payload = prepared.data; self.omissions = prepared.omissions
                self.itemCount = prepared.data.accounts.reduce(0) { $0 + $1.items.count }
                guard self.itemCount > 0 else {
                    self.payload = nil; self.expiration?.cancel(); self.expiration = nil
                    self.sessionAuthorization = nil; self.account = nil; self.phase = .failed
                    self.message = "None of the selected credentials can be transferred. Review the omitted data and keep your original vault."
                    return
                }
                self.phase = .preview
            } catch {
                self?.fail(error, operation: operation)
            }
        }
    }

    /// Closures bind one native manager instance to request and handoff. Tests
    /// inject the same contract without opening the user's credential store.
    func handoff(request: @escaping @MainActor () async throws -> ASExportedCredentialData.FormatVersion,
                 send: @escaping @MainActor (ASExportedCredentialData) async throws -> Void) {
        guard phase == .preview, payload != nil, let sessionAuthorization, let account, let store else { return }
        phase = .requesting
        let operation = authorization
        work = Task { [weak self] in
            do {
                try operation.check(); try sessionAuthorization.check()
                try account.validate(in: store)
                let version = try await request()
                try operation.check(); try sessionAuthorization.check()
                let access = try await ExportService.acquireSharedAccess(in: store)
                defer { access?.release() }
                try operation.check(); try sessionAuthorization.check()
                try account.validate(in: store)
                guard let self, self.authorization === operation, let data = self.payload else { return }
                guard version == data.formatVersion else { throw CredentialExchangeAdapter.Failure.malformed }
                self.phase = .sending
                try await send(data)
                try operation.check(); try sessionAuthorization.check()
                self.clearPayload(); self.phase = .finished
            } catch { self?.fail(error, operation: operation) }
        }
    }

    func sessionChanged(_ current: SessionAuthorization?) {
        guard let sessionAuthorization, current !== sessionAuthorization else { return }
        // A new session starts with its own selection. Keep the interruption
        // warning when exportCredentials may already have started delivering.
        if phase == .sending { cancel() } else { reset() }
    }

    func cancel() {
        let wasSending = phase == .sending
        authorization.revoke(); work?.cancel(); work = nil
        authorization = SessionAuthorization(); clearPayload(); selectedIDs = []
        phase = .cancelled
        message = wasSending ? "The transfer was interrupted after handoff began. Check the destination app before trying again." : "Transfer cancelled."
    }

    private func clearPayload() {
        expiration?.cancel(); expiration = nil
        payload = nil; omissions = []; itemCount = 0; sessionAuthorization = nil; account = nil
    }

    private func fail(_ error: Error, operation: SessionAuthorization) {
        guard authorization === operation, operation.isActive else { return }
        let wasSending = phase == .sending
        clearPayload()
        if error is CancellationError || (error as? ASAuthorizationError)?.code == .canceled
            || (error as? LAError).map({ $0.code == .userCancel || $0.code == .systemCancel }) == true {
            phase = .cancelled
            message = wasSending ? "The transfer was interrupted after handoff began. Check the destination app before trying again." : "Transfer cancelled."
        } else {
            phase = .failed
            message = (error as? ExportService.Failure)?.errorDescription
                ?? (error as? KeyRotationRecoveryError)?.errorDescription
                ?? (error as? CredentialExchangeAdapter.Failure)?.errorDescription
                ?? (error as? AuthenticationFailure)?.errorDescription
                ?? (wasSending ? "The transfer could not be confirmed. Check the destination app before trying again." : "Couldn't transfer credentials. Try again from the vault.")
        }
    }

    static func authenticateOwner() async throws {
        try await authenticateOwner(reason: "Confirm it's you to transfer credentials to another app")
    }

    static func authenticateOwner(reason: String) async throws {
        let context = LAContext()
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else { throw AuthenticationFailure.unavailable }
        PrivacyScreen.shared.isPresentingSystemAuth = true
        defer { PrivacyScreen.shared.isPresentingSystemAuth = false }
        try await withTaskCancellationHandler {
            guard try await context.evaluatePolicy(.deviceOwnerAuthentication,
                localizedReason: reason) else { throw CancellationError() }
        } onCancel: { context.invalidate() }
    }
    private enum AuthenticationFailure: LocalizedError {
        case unavailable
        var errorDescription: String? { "Set up device authentication before transferring credentials." }
    }
}
