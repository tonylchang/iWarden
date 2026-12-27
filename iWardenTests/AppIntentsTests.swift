import WardenCrypto
import XCTest
@testable import iWarden

/// Covers the pure parameter→options mapping of the generator intents. The
/// intents' perform() is a thin call into PasswordGenerator, which has its own
/// tests in WardenCrypto.
final class AppIntentsTests: XCTestCase {
    func testPasswordOptionsMapLengthAndSymbols() {
        let options = GeneratePasswordIntent.options(length: 24, includeSymbols: false)
        XCTAssertEqual(options.length, 24)
        XCTAssertFalse(options.includeSpecial)
        // App defaults are otherwise preserved.
        XCTAssertTrue(options.includeUppercase)
        XCTAssertTrue(options.includeLowercase)
        XCTAssertTrue(options.includeNumbers)
    }

    func testPasswordLengthClampsToGeneratorRange() {
        XCTAssertEqual(GeneratePasswordIntent.options(length: 1, includeSymbols: true).length, 5)
        XCTAssertEqual(GeneratePasswordIntent.options(length: 4096, includeSymbols: true).length, 128)
    }

    func testClampedPasswordOptionsAlwaysGenerate() throws {
        // The clamp exists so out-of-range Shortcuts input can't make
        // perform() throw; prove the boundary values actually generate.
        for length in [Int.min, 1, 5, 128, Int.max] {
            let options = GeneratePasswordIntent.options(length: length, includeSymbols: true)
            XCTAssertNoThrow(try PasswordGenerator.password(options: options))
        }
    }

    func testPassphraseOptionsMapWordsAndFlags() {
        let options = GeneratePassphraseIntent.options(words: 4, capitalize: true, includeNumber: true)
        XCTAssertEqual(options.wordCount, 4)
        XCTAssertTrue(options.capitalize)
        XCTAssertTrue(options.includeNumber)
        XCTAssertEqual(options.separator, "-")
    }

    func testPassphraseWordCountClampsToGeneratorRange() {
        XCTAssertEqual(
            GeneratePassphraseIntent.options(words: 0, capitalize: false, includeNumber: false).wordCount, 3
        )
        XCTAssertEqual(
            GeneratePassphraseIntent.options(words: 99, capitalize: false, includeNumber: false).wordCount, 20
        )
    }
}
