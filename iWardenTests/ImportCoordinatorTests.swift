import XCTest
@testable import iWarden

/// Unit coverage for the import de-duplication key. The end-to-end behavior is
/// exercised on the VM (docs/TEST_PLAN_MACOS_5.md); this pins the matching
/// rule — name + username + first URI, case-insensitive and trimmed — so a
/// regression in the key is caught without a server.
final class ImportCoordinatorTests: XCTestCase {
    private func sig(_ name: String, _ username: String?, _ uri: String?) -> String {
        ImportCoordinator.signature(name: name, username: username, uri: uri)
    }

    func testIdenticalItemsShareASignature() {
        XCTAssertEqual(
            sig("Alpha Login", "alpha@example.com", "https://alpha.example"),
            sig("Alpha Login", "alpha@example.com", "https://alpha.example")
        )
    }

    func testMatchIsCaseInsensitiveAndTrimmed() {
        XCTAssertEqual(
            sig("Alpha Login", "alpha@example.com", "https://alpha.example"),
            sig("  ALPHA LOGIN ", "Alpha@Example.com", "HTTPS://ALPHA.EXAMPLE")
        )
    }

    func testDifferentUsernameIsADistinctItem() {
        XCTAssertNotEqual(
            sig("Alpha Login", "alpha@example.com", "https://alpha.example"),
            sig("Alpha Login", "alpha-alt@example.com", "https://alpha.example")
        )
    }

    func testDifferentUriIsADistinctItem() {
        XCTAssertNotEqual(
            sig("Alpha Login", "alpha@example.com", "https://alpha.example"),
            sig("Alpha Login", "alpha@example.com", "https://beta.example")
        )
    }

    func testMissingUsernameAndUriDoNotCollideAcrossNames() {
        XCTAssertNotEqual(sig("Alpha", nil, nil), sig("Beta", nil, nil))
        // A nil field and an empty field hash the same (both absent).
        XCTAssertEqual(sig("Alpha", nil, nil), sig("Alpha", "", ""))
    }
}
