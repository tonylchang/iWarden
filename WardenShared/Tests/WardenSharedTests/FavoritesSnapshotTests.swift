import Foundation
import XCTest
@testable import WardenShared

final class FavoritesSnapshotTests: XCTestCase {
    func testCodableRoundTrip() throws {
        let snapshot = FavoritesSnapshot(items: [
            .init(id: "a", name: "Bank"), .init(id: "b", name: "Email"),
        ])
        let data = try JSONEncoder().encode(snapshot)
        XCTAssertEqual(try JSONDecoder().decode(FavoritesSnapshot.self, from: data), snapshot)
    }

    func testReadReturnsEmptyForMissingGroup() {
        // A group id with no container resolves to nothing readable.
        let snapshot = FavoritesSnapshot.read(appGroupIdentifier: "group.does.not.exist")
        XCTAssertTrue(snapshot.items.isEmpty)
    }
}
