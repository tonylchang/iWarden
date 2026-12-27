import XCTest
@testable import WardenSecurity

final class SessionAuthorizationTests: XCTestCase {
    func testRevocationAppliesToEveryHolderAndCannotBeUndoneByReplacement() throws {
        let original = SessionAuthorization()
        let copy = original
        XCTAssertEqual(try copy.withAuthorization { "allowed" }, "allowed")
        original.revoke()
        var used = false
        XCTAssertThrowsError(try copy.withAuthorization { used = true })
        XCTAssertFalse(used)
        XCTAssertThrowsError(try copy.check())
        let replacement = SessionAuthorization()
        XCTAssertTrue(replacement.isActive)
        XCTAssertFalse(copy.isActive)
        XCTAssertNotEqual(replacement, original)
    }

    func testRevocationIsIdempotent() {
        let authorization = SessionAuthorization()
        authorization.revoke()
        authorization.revoke()
        XCTAssertFalse(authorization.isActive)
    }
}
