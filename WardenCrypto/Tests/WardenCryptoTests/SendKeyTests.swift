import Foundation
import XCTest
@testable import WardenCrypto

/// Vectors computed with an independent Python implementation (hashlib/hmac
/// HKDF extract+expand and pbkdf2_hmac), so the Swift derivation is pinned
/// against a second implementation rather than itself.
final class SendKeyTests: XCTestCase {
    private let material = Data((0..<16).map(UInt8.init)) // 000102...0f

    func testDeriveKeyMatchesReferenceVector() throws {
        // HKDF extract+expand (salt "bitwarden-send", info "send"), computed
        // with an independent Python implementation and matching the deployed
        // web-vault client's makeSendKey (WebCrypto HKDF with salt+info).
        let key = try SendKey.deriveKey(fromMaterial: material)
        XCTAssertEqual(
            key.keyMaterial.base64EncodedString(),
            "BjqVWhwBtOGqy3zTWckZssthBBwMBclMDrdvuanhRLP77KB03hQ3oaIzCtKDMTir874lYaOjCuHzPhXhovfKBA=="
        )
    }

    func testDerivedKeyEncryptsAndAuthenticates() throws {
        // 64 bytes → an authenticated (enc+MAC) key; a full round trip works.
        let key = try SendKey.deriveKey(fromMaterial: material)
        XCTAssertNotNil(key.macKey)
        let plaintext = Data("send content".utf8)
        XCTAssertEqual(try key.decrypt(key.encrypt(plaintext)), plaintext)
    }

    func testPasswordHashMatchesReferenceVector() throws {
        XCTAssertEqual(
            try SendKey.passwordHash("send password!", material: material),
            "8ThzrKFxnFH1gc5p80wb/w4qe/oCpeuiXe7aCJK7Gh4="
        )
    }

    func testWrongMaterialLengthIsRejected() {
        XCTAssertThrowsError(try SendKey.deriveKey(fromMaterial: Data(count: 15)))
        XCTAssertThrowsError(try SendKey.deriveKey(fromMaterial: Data(count: 64)))
    }

    func testGeneratedMaterialIsSixteenUniqueBytes() throws {
        let first = try SendKey.generateMaterial()
        XCTAssertEqual(first.count, 16)
        XCTAssertNotEqual(first, try SendKey.generateMaterial())
    }
}
