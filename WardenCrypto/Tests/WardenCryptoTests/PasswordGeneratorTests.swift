import Foundation
import XCTest
@testable import WardenCrypto

final class PasswordGeneratorTests: XCTestCase {
    // MARK: Password mode

    func testRespectsLengthAcrossRange() throws {
        for length in [5, 8, 16, 64, 128] {
            var options = PasswordGenerator.PasswordOptions()
            options.length = length
            XCTAssertEqual(try PasswordGenerator.password(options: options).count, length)
        }
    }

    func testOnlyEnabledCharacterSetsAppear() throws {
        var options = PasswordGenerator.PasswordOptions()
        options.includeUppercase = false
        options.includeSpecial = false
        for _ in 0..<50 {
            let password = try PasswordGenerator.password(options: options)
            XCTAssertNil(password.rangeOfCharacter(from: .uppercaseLetters), "unexpected uppercase in \(password)")
            XCTAssertNil(password.rangeOfCharacter(from: CharacterSet(charactersIn: "!@#$%^&*")))
        }
    }

    func testZeroMinimumsAllowedButNotRequired() throws {
        // minimumNumbers/Special == 0 means "permitted, not guaranteed": the
        // generator must accept it (not coerce to 1) and still only draw from
        // the enabled sets. Over many samples at least one all-letter result
        // proves digits/specials aren't force-inserted.
        var options = PasswordGenerator.PasswordOptions()
        options.length = 8
        options.minimumNumbers = 0
        options.minimumSpecial = 0
        var sawWithoutDigit = false
        for _ in 0..<500 {
            let password = try PasswordGenerator.password(options: options)
            XCTAssertEqual(password.count, 8)
            if password.rangeOfCharacter(from: .decimalDigits) == nil { sawWithoutDigit = true }
        }
        XCTAssertTrue(sawWithoutDigit, "digits were force-inserted despite minimumNumbers == 0")
    }

    func testGuaranteedMinimumsAlwaysPresent() throws {
        var options = PasswordGenerator.PasswordOptions()
        options.length = 5 // tightest case: 1 lower + 1 upper + 1 digit + 1 special + 1 free
        options.minimumNumbers = 1
        options.minimumSpecial = 1
        for _ in 0..<200 {
            let password = try PasswordGenerator.password(options: options)
            XCTAssertNotNil(password.rangeOfCharacter(from: .lowercaseLetters), "no lowercase in \(password)")
            XCTAssertNotNil(password.rangeOfCharacter(from: .uppercaseLetters), "no uppercase in \(password)")
            XCTAssertNotNil(password.rangeOfCharacter(from: .decimalDigits), "no digit in \(password)")
            XCTAssertNotNil(password.rangeOfCharacter(from: CharacterSet(charactersIn: "!@#$%^&*")), "no special in \(password)")
        }
    }

    func testLargerMinimumsHonored() throws {
        var options = PasswordGenerator.PasswordOptions()
        options.length = 12
        options.minimumNumbers = 4
        options.minimumSpecial = 3
        for _ in 0..<50 {
            let password = try PasswordGenerator.password(options: options)
            XCTAssertGreaterThanOrEqual(password.filter(\.isNumber).count, 4)
            XCTAssertGreaterThanOrEqual(password.filter { "!@#$%^&*".contains($0) }.count, 3)
        }
    }

    func testAvoidAmbiguousExcludesLookalikes() throws {
        var options = PasswordGenerator.PasswordOptions()
        options.avoidAmbiguous = true
        options.length = 128
        for _ in 0..<20 {
            let password = try PasswordGenerator.password(options: options)
            XCTAssertNil(password.rangeOfCharacter(from: CharacterSet(charactersIn: "lIO01")), "ambiguous character in \(password)")
        }
    }

    func testConsecutivePasswordsDiffer() throws {
        let options = PasswordGenerator.PasswordOptions()
        XCTAssertNotEqual(try PasswordGenerator.password(options: options), try PasswordGenerator.password(options: options))
    }

    func testRejectsInvalidOptions() {
        var noSets = PasswordGenerator.PasswordOptions()
        noSets.includeUppercase = false
        noSets.includeLowercase = false
        noSets.includeNumbers = false
        noSets.includeSpecial = false
        XCTAssertThrowsError(try PasswordGenerator.password(options: noSets))

        var tooShort = PasswordGenerator.PasswordOptions()
        tooShort.length = 4
        XCTAssertThrowsError(try PasswordGenerator.password(options: tooShort))

        var impossibleMinimums = PasswordGenerator.PasswordOptions()
        impossibleMinimums.length = 5
        impossibleMinimums.minimumNumbers = 3
        impossibleMinimums.minimumSpecial = 3
        XCTAssertThrowsError(try PasswordGenerator.password(options: impossibleMinimums))
    }

    // MARK: Passphrase mode

    func testPassphraseShape() throws {
        var options = PasswordGenerator.PassphraseOptions()
        options.wordCount = 4
        options.separator = "-"
        let words = try PasswordGenerator.passphrase(options: options).split(separator: "-")
        XCTAssertEqual(words.count, 4)
        let wordlist = Set(try Wordlist.effLarge())
        for word in words {
            XCTAssertTrue(wordlist.contains(String(word)), "\(word) is not in the wordlist")
        }
    }

    func testPassphraseCapitalization() throws {
        var options = PasswordGenerator.PassphraseOptions()
        options.capitalize = true
        let words = try PasswordGenerator.passphrase(options: options).split(separator: "-")
        for word in words {
            XCTAssertTrue(word.first?.isUppercase ?? false, "\(word) is not capitalized")
        }
    }

    func testPassphraseIncludesExactlyOneDigit() throws {
        var options = PasswordGenerator.PassphraseOptions()
        options.includeNumber = true
        for _ in 0..<20 {
            let passphrase = try PasswordGenerator.passphrase(options: options)
            XCTAssertEqual(passphrase.filter(\.isNumber).count, 1, "expected one digit in \(passphrase)")
        }
    }

    func testPassphraseCustomSeparator() throws {
        var options = PasswordGenerator.PassphraseOptions()
        options.wordCount = 3
        options.separator = "."
        XCTAssertEqual(try PasswordGenerator.passphrase(options: options).split(separator: ".").count, 3)
    }

    func testPassphraseRejectsInvalidWordCount() {
        var options = PasswordGenerator.PassphraseOptions()
        options.wordCount = 2
        XCTAssertThrowsError(try PasswordGenerator.passphrase(options: options))
    }

    // MARK: Pronounceable

    func testPronounceableUsesOnlyReadableLetters() throws {
        var options = PasswordGenerator.PronounceableOptions()
        options.includeNumber = false
        options.capitalize = false
        let allowed = CharacterSet(charactersIn: "bcdfghjklmnprstvwzaeiou")
        for _ in 0..<50 {
            let password = try PasswordGenerator.pronounceable(options: options)
            XCTAssertFalse(password.isEmpty)
            XCTAssertTrue(
                password.unicodeScalars.allSatisfy(allowed.contains),
                "unexpected character in \(password)"
            )
        }
    }

    func testPronounceableIncludeNumberAppendsTrailingDigits() throws {
        var options = PasswordGenerator.PronounceableOptions()
        options.includeNumber = true
        for _ in 0..<20 {
            let password = try PasswordGenerator.pronounceable(options: options)
            XCTAssertTrue(password.suffix(2).allSatisfy(\.isNumber), "expected trailing digits in \(password)")
            XCTAssertFalse(password.dropLast(2).contains(where: \.isNumber), "digits only at the end")
        }
    }

    func testPronounceableCapitalizesEachSyllable() throws {
        var options = PasswordGenerator.PronounceableOptions()
        options.capitalize = true
        options.includeNumber = false
        options.separator = "-"
        let password = try PasswordGenerator.pronounceable(options: options)
        for syllable in password.split(separator: "-") {
            XCTAssertTrue(syllable.first!.isUppercase, "syllable \(syllable) not capitalized")
        }
    }

    func testPronounceableSeparatorYieldsOneTokenPerSyllable() throws {
        var options = PasswordGenerator.PronounceableOptions()
        options.separator = "-"
        options.includeNumber = false
        options.syllableCount = 5
        XCTAssertEqual(try PasswordGenerator.pronounceable(options: options).split(separator: "-").count, 5)
    }

    func testPronounceableRejectsOutOfRangeSyllableCount() {
        var options = PasswordGenerator.PronounceableOptions()
        options.syllableCount = 1
        XCTAssertThrowsError(try PasswordGenerator.pronounceable(options: options))
        options.syllableCount = 13
        XCTAssertThrowsError(try PasswordGenerator.pronounceable(options: options))
    }

    // MARK: Template

    func testTemplateFillsEachTokenClass() throws {
        var options = PasswordGenerator.TemplateOptions()
        options.pattern = "Aa9#x*"
        for _ in 0..<200 {
            let value = try PasswordGenerator.template(options: options)
            let chars = Array(value)
            XCTAssertEqual(chars.count, 6)
            XCTAssertTrue(chars[0].isUppercase && chars[0].isLetter)
            XCTAssertTrue(chars[1].isLowercase && chars[1].isLetter)
            XCTAssertTrue(chars[2].isNumber)
            XCTAssertTrue("!@#$%^&*".contains(chars[3]))
            XCTAssertTrue(chars[4].isLetter || chars[4].isNumber)
            XCTAssertTrue("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*".contains(chars[5]))
        }
    }

    func testTemplatePreservesLiteralsAndPositions() throws {
        var options = PasswordGenerator.TemplateOptions()
        options.pattern = "aaaa-9999"
        for _ in 0..<100 {
            let value = try PasswordGenerator.template(options: options)
            let chars = Array(value)
            XCTAssertEqual(chars.count, 9)
            XCTAssertEqual(chars[4], "-")
            XCTAssertTrue(chars[0...3].allSatisfy { $0.isLowercase && $0.isLetter })
            XCTAssertTrue(chars[5...8].allSatisfy { $0.isNumber })
        }
    }

    func testTemplateEscapeEmitsLiteralToken() throws {
        var options = PasswordGenerator.TemplateOptions()
        options.pattern = #"\A\9-9"#   // literal "A", literal "9", "-", then a random digit
        for _ in 0..<50 {
            let value = try PasswordGenerator.template(options: options)
            let chars = Array(value)
            XCTAssertEqual(chars.count, 4)
            XCTAssertEqual(chars[0], "A")
            XCTAssertEqual(chars[1], "9")
            XCTAssertEqual(chars[2], "-")
            XCTAssertTrue(chars[3].isNumber)
        }
    }

    func testTemplateRejectsNoPlaceholder() {
        var options = PasswordGenerator.TemplateOptions()
        options.pattern = "no-tokens-here"   // none of A a 9 # x * appear → all literal
        XCTAssertThrowsError(try PasswordGenerator.template(options: options))
    }

    func testTemplateRejectsEmptyOrOversized() {
        var options = PasswordGenerator.TemplateOptions()
        options.pattern = ""
        XCTAssertThrowsError(try PasswordGenerator.template(options: options))
        options.pattern = String(repeating: "a", count: 257)
        XCTAssertThrowsError(try PasswordGenerator.template(options: options))
    }

    func testTemplateConsecutiveValuesDiffer() throws {
        var options = PasswordGenerator.TemplateOptions()
        options.pattern = "Aaaa9999####"
        let values = try (0..<20).map { _ in try PasswordGenerator.template(options: options) }
        XCTAssertGreaterThan(Set(values).count, 1)
    }

    // MARK: Wordlist

    func testWordlistLoads7776UniqueWords() throws {
        let words = try Wordlist.effLarge()
        XCTAssertEqual(words.count, 7776)
        XCTAssertEqual(Set(words).count, 7776)
        XCTAssertEqual(words.first, "abacus")
        XCTAssertEqual(words.last, "zoom")
    }
}
