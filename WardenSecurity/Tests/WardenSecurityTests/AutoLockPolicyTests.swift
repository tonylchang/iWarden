import Foundation
import XCTest
@testable import WardenSecurity

final class AutoLockPolicyTests: XCTestCase {
    private let reference = Date(timeIntervalSince1970: 1_800_000_000)

    func testNeverBackgroundedDoesNotLock() {
        XCTAssertFalse(AutoLockPolicy.shouldLock(backgroundedAt: nil, timeout: .immediately, now: reference))
    }

    func testImmediatelyLocksOnAnyBackgrounding() {
        XCTAssertTrue(AutoLockPolicy.shouldLock(backgroundedAt: reference, timeout: .immediately, now: reference))
    }

    func testLocksOnlyAfterTimeoutElapses() {
        let backgrounded = reference
        XCTAssertFalse(AutoLockPolicy.shouldLock(
            backgroundedAt: backgrounded,
            timeout: .fiveMinutes,
            now: backgrounded.addingTimeInterval(299)
        ))
        XCTAssertTrue(AutoLockPolicy.shouldLock(
            backgroundedAt: backgrounded,
            timeout: .fiveMinutes,
            now: backgrounded.addingTimeInterval(300)
        ))
    }

    func testClockRolledBackwardLocks() {
        // Wall clock moved back a year while suspended: must lock, not stay open.
        XCTAssertTrue(AutoLockPolicy.shouldLock(
            backgroundedAt: reference,
            timeout: .fiveMinutes,
            now: reference.addingTimeInterval(-31_536_000)
        ))
    }

    func testMonotonicElapsedPolicy() {
        XCTAssertTrue(AutoLockPolicy.shouldLock(timeout: .immediately, elapsedSeconds: 0))
        XCTAssertFalse(AutoLockPolicy.shouldLock(timeout: .fiveMinutes, elapsedSeconds: 299))
        XCTAssertTrue(AutoLockPolicy.shouldLock(timeout: .fiveMinutes, elapsedSeconds: 300))
    }

    func testAllTimeoutsHaveLabels() {
        for timeout in VaultTimeout.allCases {
            XCTAssertFalse(timeout.label.isEmpty)
        }
    }
}
