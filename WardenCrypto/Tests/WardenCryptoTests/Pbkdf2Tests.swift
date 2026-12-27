import Foundation
import XCTest
@testable import WardenCrypto

final class Pbkdf2Tests: XCTestCase {
    // RFC 7914 section 11 test vectors for PBKDF2-HMAC-SHA-256.

    func testRfc7914Vector1() throws {
        let derived = try Pbkdf2.deriveKey(
            password: Data("passwd".utf8),
            salt: Data("salt".utf8),
            iterations: 1,
            outputByteCount: 64
        )
        XCTAssertEqual(derived, TestVectors.rfc7914Vector1)
    }

    func testRfc7914Vector2() throws {
        let derived = try Pbkdf2.deriveKey(
            password: Data("Password".utf8),
            salt: Data("NaCl".utf8),
            iterations: 80_000,
            outputByteCount: 64
        )
        XCTAssertEqual(derived, TestVectors.rfc7914Vector2)
    }

    func testRejectsZeroIterations() {
        assertThrowsCryptoError(
            .invalidKdfParameters(reason: "PBKDF2 iterations must be >= 1"),
            try Pbkdf2.deriveKey(password: Data("x".utf8), salt: Data("y".utf8), iterations: 0, outputByteCount: 32)
        )
    }
}
