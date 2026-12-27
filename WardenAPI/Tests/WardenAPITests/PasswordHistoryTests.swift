import WardenAPI
import XCTest

final class PasswordHistoryTests: XCTestCase {
    private func entry(_ date: String, _ password: String) -> PasswordHistoryEntry {
        PasswordHistoryEntry(lastUsedDate: date, password: password)
    }

    /// iWarden writes milliseconds, the 1Password importer whole seconds, and
    /// the server up to seven digits.
    func testHistoryDatesOfDifferentPrecisionSortByTime() {
        let newestFirst = ["2026-01-02T00:00:00Z", "2026-01-01T01:30:00+01:00", "2026-01-01T00:00:00.900Z",
                           "2026-01-01T00:00:00.1234568Z", "2026-01-01T00:00:00.1234567Z", "2026-01-01T00:00:00.100Z",
                           "2026-01-01T00:00:00Z", "", "not a date"]
        for stored in [newestFirst, Array(newestFirst[..<7].reversed()) + newestFirst[7...]] {
            let sorted = PasswordHistoryEntry.newestFirst(stored.map { PasswordHistoryEntry(lastUsedDate: $0, password: "") })
            XCTAssertEqual(sorted.map(\.lastUsedDate), newestFirst)
        }
    }

    func testMergeKeepsTheNewestOfBothWithoutRepeats() {
        let server = (1...5).map { entry("2026-0\($0)-01T00:00:00Z", "p\($0)") }
        // The same entry as p5, with its date written another way.
        let local = [entry("2026-06-01T00:00:00.000Z", "outgoing"), entry("2026-05-01T00:00:00.0000000Z", "p5")]
        for merged in [PasswordHistoryEntry.merged(local, server), PasswordHistoryEntry.merged(server, local)] {
            XCTAssertEqual(merged?.map(\.password), ["outgoing", "p5", "p4", "p3", "p2"])
        }
        XCTAssertEqual(PasswordHistoryEntry.merged(nil, server)?.map(\.password), ["p5", "p4", "p3", "p2", "p1"])
        XCTAssertNil(PasswordHistoryEntry.merged(nil, []))
    }
}
