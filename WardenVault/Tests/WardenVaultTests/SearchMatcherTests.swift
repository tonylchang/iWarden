import XCTest
@testable import WardenVault

/// The AutoFill picker's search matcher must keep the semantics of the
/// `localizedCaseInsensitiveContains` it replaced.
final class SearchMatcherTests: XCTestCase {
    func testCaseInsensitiveSubstring() {
        let matcher = SearchMatcher("github")
        XCTAssertTrue(matcher.matches("GitHub"))
        XCTAssertTrue(matcher.matches("my GitHub account"))
        XCTAssertFalse(matcher.matches("GitLab"))
    }

    func testDiacriticInsensitive() {
        let matcher = SearchMatcher("cafe")
        XCTAssertTrue(matcher.matches("Café"))
    }

    func testEmptyQueryMatchesEverything() {
        let matcher = SearchMatcher("")
        XCTAssertTrue(matcher.matches("anything"))
    }

    func testMatchesAnyOfSeveralFields() {
        let matcher = SearchMatcher("example")
        XCTAssertTrue(matcher.matches(any: ["name", "user@example.test"]))
        XCTAssertFalse(matcher.matches(any: ["name", "user@other.test"]))
    }
}
