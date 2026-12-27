import XCTest
@testable import WardenCrypto

final class PasswordStrengthTests: XCTestCase {
    func testTriviallyWeak() {
        XCTAssertEqual(PasswordStrength.rating(""), .veryWeak)
        XCTAssertEqual(PasswordStrength.rating("aaaaaaaaaaaa"), .veryWeak) // single char repeated
        XCTAssertEqual(PasswordStrength.rating("password"), .veryWeak)     // common list
        XCTAssertEqual(PasswordStrength.rating("Password1"), .veryWeak)    // common list (case-insensitive)
        XCTAssertEqual(PasswordStrength.rating("123456"), .veryWeak)
    }

    func testShortLowVarietyIsWeak() {
        XCTAssertTrue(PasswordStrength.isWeak("abcd"))     // 4 lower ≈ 18.8 bits
        XCTAssertTrue(PasswordStrength.isWeak("abcdef"))   // 6 lower ≈ 28.2 bits → weak
    }

    func testMixedMediumIsFairOrBetter() {
        // 8 chars across all four classes ≈ 52 bits → fair, not flagged weak.
        XCTAssertFalse(PasswordStrength.isWeak("aB3$xY7!"))
        XCTAssertGreaterThanOrEqual(PasswordStrength.rating("aB3$xY7!"), .fair)
    }

    func testLongPassphraseIsStrong() {
        // Five lowercase words (~29 chars) still clears the strong threshold.
        XCTAssertGreaterThanOrEqual(
            PasswordStrength.rating("correct-horse-battery-staple-extra"), .strong
        )
        XCTAssertFalse(PasswordStrength.isWeak("correct-horse-battery-staple-extra"))
    }

    func testGeneratedHighEntropyIsVeryStrong() {
        XCTAssertEqual(PasswordStrength.rating("gV7#kQ2!mZ9@pL4$wR8&nT1%"), .veryStrong)
    }

    func testRatingIsComparable() {
        XCTAssertLessThan(PasswordStrength.Rating.weak, .strong)
    }
}
