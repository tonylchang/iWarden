import Foundation
import WardenCrypto
import XCTest

final class EncStringTests: XCTestCase {
    private let iv16 = Data(repeating: 0x01, count: 16).base64EncodedString()
    private let ct = Data(repeating: 0x02, count: 32).base64EncodedString()
    private let mac32 = Data(repeating: 0x03, count: 32).base64EncodedString()

    // MARK: Round trips

    func testParseType2FixtureRoundTrip() throws {
        let parsed = try EncString(parsing: TestVectors.protectedUserKey)
        guard case let .aesCbc256Hmac(iv, ciphertext, mac) = parsed else {
            return XCTFail("expected aesCbc256Hmac, got \(parsed)")
        }
        XCTAssertEqual(iv.count, 16)
        XCTAssertEqual(mac.count, 32)
        XCTAssertFalse(ciphertext.isEmpty)
        XCTAssertEqual(parsed.serialized, TestVectors.protectedUserKey)
    }

    func testParseType0FixtureRoundTrip() throws {
        let parsed = try EncString(parsing: TestVectors.legacyProtectedUserKey)
        guard case .aesCbc256 = parsed else {
            return XCTFail("expected aesCbc256, got \(parsed)")
        }
        XCTAssertEqual(parsed.serialized, TestVectors.legacyProtectedUserKey)
    }

    func testParseRsaTypesRoundTrip() throws {
        for serialized in ["3.\(ct)", "4.\(ct)", "5.\(ct)|\(mac32)", "6.\(ct)|\(mac32)"] {
            let parsed = try EncString(parsing: serialized)
            XCTAssertEqual(parsed.serialized, serialized)
        }
    }

    func testParseType1RoundTrip() throws {
        let serialized = "1.\(iv16)|\(ct)|\(mac32)"
        let parsed = try EncString(parsing: serialized)
        guard case .aesCbc128Hmac = parsed else {
            return XCTFail("expected aesCbc128Hmac, got \(parsed)")
        }
        XCTAssertEqual(parsed.serialized, serialized)
    }

    // MARK: Headerless legacy forms

    func testHeaderlessTwoSegmentsIsType0() throws {
        let parsed = try EncString(parsing: "\(iv16)|\(ct)")
        guard case .aesCbc256 = parsed else {
            return XCTFail("expected aesCbc256, got \(parsed)")
        }
        XCTAssertEqual(parsed.serialized, "0.\(iv16)|\(ct)")
    }

    func testHeaderlessThreeSegmentsIsType1() throws {
        let parsed = try EncString(parsing: "\(iv16)|\(ct)|\(mac32)")
        guard case .aesCbc128Hmac = parsed else {
            return XCTFail("expected aesCbc128Hmac, got \(parsed)")
        }
        XCTAssertEqual(parsed.serialized, "1.\(iv16)|\(ct)|\(mac32)")
    }

    // MARK: Rejection

    func testRejectsEmptyString() {
        assertThrowsCryptoError(.invalidEncString(reason: "empty string"), try EncString(parsing: ""))
    }

    func testRejectsUnknownType() {
        assertThrowsCryptoError(.invalidEncString(reason: "unknown type 9"), try EncString(parsing: "9.\(ct)"))
    }

    func testRejectsWrongSegmentCount() {
        assertThrowsCryptoError(
            .invalidEncString(reason: "wrong segment count for type 2"),
            try EncString(parsing: "2.\(iv16)|\(ct)")
        )
    }

    func testRejectsInvalidBase64() {
        XCTAssertThrowsError(try EncString(parsing: "2.!!!!|\(ct)|\(mac32)"))
    }

    func testRejectsEmptySegment() {
        XCTAssertThrowsError(try EncString(parsing: "2.\(iv16)||\(mac32)"))
    }

    func testRejectsShortIv() {
        let shortIv = Data(repeating: 0x01, count: 8).base64EncodedString()
        assertThrowsCryptoError(
            .invalidEncString(reason: "IV must be 16 bytes"),
            try EncString(parsing: "2.\(shortIv)|\(ct)|\(mac32)")
        )
    }

    func testRejectsShortMac() {
        let shortMac = Data(repeating: 0x03, count: 16).base64EncodedString()
        assertThrowsCryptoError(
            .invalidEncString(reason: "MAC must be 32 bytes"),
            try EncString(parsing: "2.\(iv16)|\(ct)|\(shortMac)")
        )
    }

    func testRejectsNonNumericHeaderWithoutLegacyShape() {
        XCTAssertThrowsError(try EncString(parsing: "abc.def"))
    }
}
