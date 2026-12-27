import XCTest
@testable import iWarden

/// Covers `AppModel.open(_:)`, which routes the Favorites widget's
/// `iwarden://item/<id>` deep links. The command is stashed even from a
/// signed-out model (it forces an unlock first), so these assert on the
/// pending command without needing a session.
@MainActor
final class DeepLinkTests: XCTestCase {
    func testItemURLStashesOpenItemCommand() {
        let model = AppModel()
        model.open(URL(string: "iwarden://item/abc123")!)
        XCTAssertEqual(model.consumePendingCommand(), .openItem("abc123"))
    }

    func testWrongSchemeIgnored() {
        let model = AppModel()
        model.open(URL(string: "https://item/abc123")!)
        XCTAssertNil(model.consumePendingCommand())
    }

    func testWrongHostIgnored() {
        let model = AppModel()
        model.open(URL(string: "iwarden://generator")!)
        XCTAssertNil(model.consumePendingCommand())
    }

    func testEmptyIdIgnored() {
        let model = AppModel()
        model.open(URL(string: "iwarden://item/")!)
        XCTAssertNil(model.consumePendingCommand())
    }
}
