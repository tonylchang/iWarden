import XCTest
import WardenStore
@testable import iWarden

/// Covers ``SyncService/coalesce(_:)`` — the offline-write coalescing that
/// stops a follow-up on an offline-created item from targeting its placeholder
/// `local-…` id (bug-hunt finding #1: resurrected deletes / duplicated edits).
final class SyncCoalesceTests: XCTestCase {
    private func item(
        _ op: PendingWriteOperation, _ cipherId: String, id: String, payload: String? = nil, base: String? = nil
    ) -> SyncService.PendingWriteItem {
        SyncService.PendingWriteItem(
            writeId: id, operation: op, cipherId: cipherId, payloadJSON: payload, baseRevisionDate: base
        )
    }

    func testOfflineCreateThenDeleteIsDroppedEntirely() {
        // Create-then-delete offline: the item never reaches the server, so
        // nothing is pushed (no resurrection) and both entries clear.
        let actions = SyncService.coalesce([
            item(.create, "local-1", id: "w1", payload: "{}"),
            item(.softDelete, "local-1", id: "w2"),
        ])
        XCTAssertEqual(actions, [.drop(writeIds: ["w1", "w2"])])
    }

    func testOfflineCreateThenEditIsOneCreateWithFinalPayload() {
        // Create-then-edit offline: one create carrying the edited payload — no
        // stale original + duplicate "(offline edit)" copy.
        let actions = SyncService.coalesce([
            item(.create, "local-1", id: "w1", payload: "initial"),
            item(.update, "local-1", id: "w2", payload: "edited"),
            item(.update, "local-1", id: "w3", payload: "final"),
        ])
        XCTAssertEqual(actions, [.create(payloadJSON: "final", writeIds: ["w1", "w2", "w3"])])
    }

    func testSingleSyncedItemWritesPassThroughInOrder() {
        let actions = SyncService.coalesce([
            item(.update, "srv-1", id: "w1", payload: "p"),
            item(.softDelete, "srv-2", id: "w2"),
        ])
        XCTAssertEqual(actions, [
            .update(cipherId: "srv-1", payloadJSON: "p", baseRevisionDate: nil, writeIds: ["w1"]),
            .softDelete(cipherId: "srv-2", writeIds: ["w2"]),
        ])
    }

    func testConsecutiveUpdatesOfASyncedItemBecomeOne() {
        // Final payload, first base revision, every write acknowledged.
        let actions = SyncService.coalesce([
            item(.update, "srv-1", id: "w1", payload: "one", base: "r0"),
            item(.update, "srv-2", id: "w2", payload: "other", base: "r9"),
            item(.update, "srv-1", id: "w3", payload: "two", base: "r1"),
            item(.softDelete, "srv-1", id: "w4"),
        ])
        XCTAssertEqual(actions, [
            .update(cipherId: "srv-1", payloadJSON: "two", baseRevisionDate: "r0", writeIds: ["w1", "w3"]),
            .softDelete(cipherId: "srv-1", writeIds: ["w4"]),
            .update(cipherId: "srv-2", payloadJSON: "other", baseRevisionDate: "r9", writeIds: ["w2"]),
        ])
    }

    func testAnUpdateWithoutAPayloadIsNeverAbsorbed() {
        for payloads in [[nil, "two"], ["one", nil]] as [[String?]] {
            let actions = SyncService.coalesce(payloads.enumerated().map { index, payload in
                item(.update, "srv-1", id: "w\(index)", payload: payload)
            })
            XCTAssertEqual(actions.count, 2, "the drain must still see the unreadable write")
        }
    }

    func testPlainOfflineCreatePassesThrough() {
        let actions = SyncService.coalesce([item(.create, "local-9", id: "w1", payload: "body")])
        XCTAssertEqual(actions, [.create(payloadJSON: "body", writeIds: ["w1"])])
    }
}
