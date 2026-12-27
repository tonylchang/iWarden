import Foundation
import WardenSecurity
import XCTest
@testable import iWarden

@MainActor
final class SessionWorkQueueTests: XCTestCase {
    @MainActor
    private final class Gate {
        private var pending: CheckedContinuation<Void, Error>?
        private(set) var wasCancelled = false

        func wait() async throws {
            try Task.checkCancellation()
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    pending = continuation
                }
            } onCancel: {
                Task { @MainActor in
                    self.wasCancelled = true
                    self.pending?.resume(throwing: CancellationError())
                    self.pending = nil
                }
            }
        }

        func waitForStart() async throws {
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            while pending == nil {
                if ContinuousClock.now >= deadline { throw NSError(domain: "iWardenTests.BarrierTimeout", code: 1) }
                await Task.yield()
            }
        }

        func release() { pending?.resume(); pending = nil }
    }

    func testRevocationCancelsActualRunningAndQueuedWork() async throws {
        let queue = SessionWorkQueue()
        let authorization = SessionAuthorization()
        let gate = Gate()
        let running = Task { try await queue.run(authorization: authorization) { try await gate.wait() } }
        try await gate.waitForStart()
        var queuedRan = false
        let queued = Task { try await queue.run(authorization: authorization) { queuedRan = true } }
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while queue.pendingCount < 2 && ContinuousClock.now < deadline { await Task.yield() }
        XCTAssertEqual(queue.pendingCount, 2, "queued work must register")
        authorization.revoke()
        queue.cancelAll()
        if case .success = await running.result { XCTFail("running work must cancel") }
        if case .success = await queued.result { XCTFail("queued work must cancel") }
        XCTAssertTrue(gate.wasCancelled)
        XCTAssertFalse(queuedRan)
        XCTAssertEqual(queue.pendingCount, 0)
    }

    func testCancellingCallerCancelsItsActualOperation() async throws {
        let queue = SessionWorkQueue()
        let gate = Gate()
        let caller = Task { try await queue.run(authorization: SessionAuthorization()) { try await gate.wait() } }
        try await gate.waitForStart()
        caller.cancel()
        if case .success = await caller.result { XCTFail("caller cancellation must propagate") }
        XCTAssertTrue(gate.wasCancelled)
    }

    func testOperationsSerializeAndNewSessionSurvivesOldCleanup() async throws {
        let queue = SessionWorkQueue()
        let old = SessionAuthorization()
        let oldGate = Gate()
        let oldTask = Task { try await queue.run(authorization: old) { try await oldGate.wait() } }
        try await oldGate.waitForStart()
        old.revoke()
        queue.cancelAll()

        let fresh = SessionAuthorization()
        let freshGate = Gate()
        let newTask = Task { try await queue.run(authorization: fresh) { try await freshGate.wait() } }
        try await freshGate.waitForStart()
        _ = await oldTask.result
        var finalRan = false
        let final = Task { try await queue.run(authorization: fresh) { finalRan = true } }
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while queue.pendingCount < 2 && ContinuousClock.now < deadline { await Task.yield() }
        XCTAssertEqual(queue.pendingCount, 2, "queued work must register")
        XCTAssertFalse(finalRan, "old cleanup must not remove the new session's serialization tail")
        freshGate.release()
        try await newTask.value
        try await final.value
        XCTAssertTrue(finalRan)
    }
}
