import Foundation
import Observation
import WardenPortability
import WardenSecurity
import WardenStore

/// Keeps mutation ownership and a non-secret interruption notice outside the
/// import sheet, which disappears on lock or account change.
@MainActor @Observable
final class FileImportModel {
    var interruptionNotice: String?
    private var request: Request?
    private let store: VaultStore?

    init(store: VaultStore? = nil) { self.store = store }

    private final class Request {
        let authorization: SessionAuthorization
        let session: SessionAuthorization
        let work: Task<ImportCoordinator.Summary, any Error>

        init(authorization: SessionAuthorization, session: SessionAuthorization,
             work: Task<ImportCoordinator.Summary, any Error>) {
            self.authorization = authorization; self.session = session; self.work = work
        }
    }

    func run(_ vault: PortableVault, session: VaultSession, deduplicate: Bool,
             authorization: SessionAuthorization) async throws -> ImportCoordinator.Summary {
        try authorization.check(); try session.authorization.check()
        guard request == nil else { throw CancellationError() }
        let work = Task {
            try await ImportCoordinator(store: store).run(vault, session: session,
                deduplicate: deduplicate, authorization: authorization)
        }
        let current = Request(authorization: authorization, session: session.authorization, work: work)
        request = current
        defer { if request === current { request = nil } }
        do {
            let summary = try await withTaskCancellationHandler {
                try await work.value
            } onCancel: {
                authorization.revoke(); work.cancel()
            }
            try authorization.check(); try session.authorization.check()
            return summary
        } catch {
            if request === current,
               Task.isCancelled || !authorization.isActive || !session.authorization.isActive {
                cancel(authorization: authorization)
            }
            throw error
        }
    }

    /// A disappearing old sheet must not cancel a newer sheet's request.
    func cancel(authorization: SessionAuthorization) {
        guard let request, request.authorization === authorization else { return }
        interruptionNotice = "Import stopped. Some items may already have been saved to the selected account. Sync that vault before trying again."
        request.authorization.revoke(); request.work.cancel()
        self.request = nil
    }

    func sessionChanged(_ authorization: SessionAuthorization?) {
        guard let request, request.session !== authorization else { return }
        cancel(authorization: request.authorization)
    }
}
