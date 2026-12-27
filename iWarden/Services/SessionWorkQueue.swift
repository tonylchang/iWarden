import Foundation
import WardenSecurity

/// Serializes session work while owning every actual task, not just the tail
/// that waits for it. Revocation cancels both running and queued operations.
@MainActor
final class SessionWorkQueue {
    private var tail: Task<Void, Error>?
    private var tailID: UUID?
    private var tasks: [UUID: Task<Void, Error>] = [:]
    var pendingCount: Int { tasks.count }

    func run(
        authorization: SessionAuthorization,
        operation: @escaping @MainActor () async throws -> Void
    ) async throws {
        try authorization.check()
        let previous = tail
        let id = UUID()
        let work = Task {
            _ = try? await previous?.value
            try authorization.check()
            try await operation()
        }
        tail = work
        tailID = id
        tasks[id] = work
        defer {
            tasks[id] = nil
            if tailID == id { tail = nil; tailID = nil }
        }
        try await withTaskCancellationHandler {
            try await work.value
        } onCancel: { work.cancel() }
    }

    func cancelAll() {
        for task in tasks.values { task.cancel() }
        tasks.removeAll()
        tail = nil
        tailID = nil
    }
}
