import Foundation
import XCTest
@testable import WardenAPI

final class SendCreateRequestTests: XCTestCase {
    /// Vaultwarden 1.38.0 refuses a Send without `authType`.
    func testSaysHowRecipientsProveAccess() throws {
        func authType(password: String?) throws -> Int? {
            let request = SendCreateRequest(
                type: 0, name: "2.iv|ct|mac", key: "2.iv|ct|mac",
                deletionDate: "2026-12-31T00:00:00.000Z", password: password
            )
            let data = try JSONEncoder().encode(request)
            let root = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
            XCTAssertEqual(root["password"] as? String, password)
            return root["authType"] as? Int
        }
        XCTAssertEqual(try authType(password: nil), 2)
        XCTAssertEqual(try authType(password: "generated hash"), 1)
    }
}
