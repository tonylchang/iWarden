import Foundation
import XCTest
@testable import WardenAPI

final class CipherImportRequestTests: XCTestCase {
    func testEncodesExpectedShape() throws {
        let cipher = CipherWriteRequest(type: 1, name: "2.iv|ct|mac", favorite: false)
        let request = CipherImportRequest(
            ciphers: [cipher],
            folders: [.init(name: "2.folder|ct|mac")],
            folderRelationships: [.init(key: 0, value: 0)]
        )
        let data = try JSONEncoder().encode(request)
        let root = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])

        let ciphers = try XCTUnwrap(root["ciphers"] as? [[String: Any]])
        XCTAssertEqual(ciphers.count, 1)
        XCTAssertEqual(ciphers[0]["name"] as? String, "2.iv|ct|mac")
        XCTAssertEqual(ciphers[0]["type"] as? Int, 1)

        let folders = try XCTUnwrap(root["folders"] as? [[String: Any]])
        XCTAssertEqual(folders.count, 1)
        XCTAssertEqual(folders[0]["name"] as? String, "2.folder|ct|mac")

        let relationships = try XCTUnwrap(root["folderRelationships"] as? [[String: Any]])
        XCTAssertEqual(relationships.count, 1)
        XCTAssertEqual(relationships[0]["key"] as? Int, 0)
        XCTAssertEqual(relationships[0]["value"] as? Int, 0)
    }
}
