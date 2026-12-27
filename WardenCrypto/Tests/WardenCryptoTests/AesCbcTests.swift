import Foundation
import XCTest
@testable import WardenCrypto

final class AesCbcTests: XCTestCase {
    func testNistVectorEncrypt() throws {
        let ciphertext = try AesCbc.encrypt(
            key: TestVectors.nistKey,
            iv: TestVectors.nistIv,
            plaintext: TestVectors.nistPlaintext
        )
        XCTAssertEqual(ciphertext, TestVectors.nistCiphertextPkcs7)
    }

    func testNistVectorDecrypt() throws {
        let plaintext = try AesCbc.decrypt(
            key: TestVectors.nistKey,
            iv: TestVectors.nistIv,
            ciphertext: TestVectors.nistCiphertextPkcs7
        )
        XCTAssertEqual(plaintext, TestVectors.nistPlaintext)
    }

    func testEmptyPlaintextRoundTrip() throws {
        let ciphertext = try AesCbc.encrypt(key: TestVectors.nistKey, iv: TestVectors.nistIv, plaintext: Data())
        XCTAssertEqual(ciphertext.count, 16, "PKCS#7 pads empty input to one full block")
        let plaintext = try AesCbc.decrypt(key: TestVectors.nistKey, iv: TestVectors.nistIv, ciphertext: ciphertext)
        XCTAssertEqual(plaintext, Data())
    }

    func testRejectsWrongKeyLength() {
        assertThrowsCryptoError(
            .invalidKeyLength(actual: 16),
            try AesCbc.encrypt(key: Data(repeating: 0, count: 16), iv: TestVectors.nistIv, plaintext: Data([1]))
        )
    }

    func testRejectsMisalignedCiphertext() {
        XCTAssertThrowsError(
            try AesCbc.decrypt(key: TestVectors.nistKey, iv: TestVectors.nistIv, ciphertext: Data([1, 2, 3]))
        )
    }
}
