import Foundation
import XCTest
@testable import WardenCrypto

final class TotpTests: XCTestCase {
    // MARK: RFC 4226 appendix D (HOTP, SHA-1, secret "12345678901234567890")

    func testRfc4226HotpVectors() {
        let generator = TotpGenerator(key: Data("12345678901234567890".utf8))
        let expected = [
            "755224", "287082", "359152", "969429", "338314",
            "254676", "287922", "162583", "399871", "520489",
        ]
        for (counter, code) in expected.enumerated() {
            XCTAssertEqual(generator.hotp(counter: UInt64(counter)), code, "counter \(counter)")
        }
    }

    // MARK: RFC 6238 appendix B (TOTP, 8 digits, period 30)

    private func rfc6238Generator(_ algorithm: TotpGenerator.Algorithm) -> TotpGenerator {
        // Per the RFC's reference implementation, the seed length matches
        // the hash: 20 bytes for SHA-1, 32 for SHA-256, 64 for SHA-512.
        let seed = "1234567890"
        let key: String
        switch algorithm {
        case .sha1: key = String(repeating: seed, count: 2)
        case .sha256: key = String(repeating: seed, count: 3) + "12"
        case .sha512: key = String(repeating: seed, count: 6) + "1234"
        }
        return TotpGenerator(key: Data(key.utf8), digits: 8, algorithm: algorithm)
    }

    func testRfc6238Vectors() {
        let vectors: [(time: TimeInterval, sha1: String, sha256: String, sha512: String)] = [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ]
        for vector in vectors {
            let date = Date(timeIntervalSince1970: vector.time)
            XCTAssertEqual(rfc6238Generator(.sha1).code(at: date), vector.sha1, "SHA1 @ \(vector.time)")
            XCTAssertEqual(rfc6238Generator(.sha256).code(at: date), vector.sha256, "SHA256 @ \(vector.time)")
            XCTAssertEqual(rfc6238Generator(.sha512).code(at: date), vector.sha512, "SHA512 @ \(vector.time)")
        }
    }

    func testSecondsUntilRotation() {
        let generator = TotpGenerator(key: Data("12345678901234567890".utf8))
        XCTAssertEqual(generator.secondsUntilRotation(at: Date(timeIntervalSince1970: 60)), 30)
        XCTAssertEqual(generator.secondsUntilRotation(at: Date(timeIntervalSince1970: 89)), 1)
        XCTAssertEqual(generator.secondsUntilRotation(at: Date(timeIntervalSince1970: 75.5)), 15)
    }

    // MARK: Base32 (RFC 4648 section 10 vectors)

    func testBase32Vectors() {
        let vectors: [(encoded: String, plain: String)] = [
            ("MY======", "f"),
            ("MZXQ====", "fo"),
            ("MZXW6===", "foo"),
            ("MZXW6YQ=", "foob"),
            ("MZXW6YTB", "fooba"),
            ("MZXW6YTBOI======", "foobar"),
        ]
        for vector in vectors {
            XCTAssertEqual(Data(base32Encoded: vector.encoded), Data(vector.plain.utf8), vector.encoded)
        }
    }

    func testBase32ToleratesLowercaseAndMissingPadding() {
        XCTAssertEqual(Data(base32Encoded: "mzxw6ytboi"), Data("foobar".utf8))
    }

    func testBase32RejectsInvalidCharacters() {
        XCTAssertNil(Data(base32Encoded: "MZXW1===")) // '1' is not in the alphabet
        XCTAssertNil(Data(base32Encoded: ""))
    }

    // MARK: Bitwarden field parsing

    func testParsesBareBase32Secret() throws {
        let generator = try XCTUnwrap(TotpGenerator(bitwardenField: "JBSWY3DPEHPK3PXP"))
        XCTAssertEqual(generator.digits, 6)
        XCTAssertEqual(generator.period, 30)
        XCTAssertEqual(generator.algorithm, .sha1)
        XCTAssertEqual(generator.key, Data(base32Encoded: "JBSWY3DPEHPK3PXP"))
    }

    func testParsesOtpauthUriWithOverrides() throws {
        let field = "otpauth://totp/Example:user@example.com?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA256"
        let generator = try XCTUnwrap(TotpGenerator(bitwardenField: field))
        XCTAssertEqual(generator.digits, 8)
        XCTAssertEqual(generator.period, 60)
        XCTAssertEqual(generator.algorithm, .sha256)
    }

    func testRejectsUnsupportedAndMalformedFields() {
        XCTAssertNil(TotpGenerator(bitwardenField: "steam://ABCDEFGH"))
        XCTAssertNil(TotpGenerator(bitwardenField: "otpauth://totp/x?digits=6")) // no secret
        XCTAssertNil(TotpGenerator(bitwardenField: "not base32 !!!"))
        XCTAssertNil(TotpGenerator(bitwardenField: "  "))
    }

    func testKnownCodeForKnownSecret() throws {
        // Cross-checkable with any authenticator: JBSWY3DPEHPK3PXP @ t=0 is 282760.
        let generator = try XCTUnwrap(TotpGenerator(bitwardenField: "JBSWY3DPEHPK3PXP"))
        XCTAssertEqual(generator.code(at: Date(timeIntervalSince1970: 0)), "282760")
    }

    // MARK: Malformed / adversarial inputs (regression guards)

    func testNineDigitsDoesNotOverflow() {
        // 10^10 overflows UInt32; the modulus must be computed in a wider type.
        let generator = TotpGenerator(key: Data("12345678901234567890".utf8), digits: 9)
        let code = generator.code(at: Date(timeIntervalSince1970: 59))
        XCTAssertEqual(code.count, 9)
    }

    func testParserRejectsTenDigits() {
        // A synced item requesting 10 digits must fail closed, not crash.
        let field = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=10"
        XCTAssertNil(TotpGenerator(bitwardenField: field))
    }

    func testMemberwiseInitClampsOutOfRangeDigits() {
        XCTAssertEqual(TotpGenerator(key: Data("x".utf8), digits: 10).digits, 9)
        XCTAssertEqual(TotpGenerator(key: Data("x".utf8), digits: 0).digits, 1)
        XCTAssertEqual(TotpGenerator(key: Data("x".utf8), digits: -3).digits, 1)
    }

    func testMemberwiseInitClampsNonPositivePeriod() {
        XCTAssertEqual(TotpGenerator(key: Data("x".utf8), period: 0).period, 30)
        XCTAssertEqual(TotpGenerator(key: Data("x".utf8), period: -5).period, 30)
    }

    func testPreEpochDateDoesNotCrash() {
        let generator = TotpGenerator(key: Data("12345678901234567890".utf8))
        let code = generator.code(at: Date(timeIntervalSince1970: -1000))
        XCTAssertEqual(code.count, 6)
    }

    /// Each of these periods once trapped in an integer conversion, crashing
    /// the app when the item was shown.
    func testUnusablePeriodsAreRejectedOrClamped() {
        for period in ["inf", "nan", "1e300", "1e-300", "0.5", "86401", "0", "-30"] {
            XCTAssertNil(TotpGenerator(bitwardenField: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=\(period)"), period)
        }
        for period in [Double.infinity, .nan, 1e300, 1e-300] {
            let generator = TotpGenerator(key: Data("x".utf8), period: period)
            XCTAssertEqual(generator.period, 30)
            XCTAssertEqual(generator.code().count, 6)
        }
        XCTAssertEqual(TotpGenerator(bitwardenField: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=86400")?.period, 86_400)
    }
}
