import Foundation

/// Generates random passwords and passphrases.
///
/// All sampling uses `SystemRandomNumberGenerator`, which is
/// cryptographically secure on Apple platforms, through stdlib APIs whose
/// uniform sampling is bias-free.
public enum PasswordGenerator {
    public struct PasswordOptions: Equatable, Sendable {
        public var length = 16
        public var includeUppercase = true
        public var includeLowercase = true
        public var includeNumbers = true
        public var includeSpecial = true
        /// Drops characters that read alike: l, I, O, 0, 1.
        public var avoidAmbiguous = false
        /// Minimum guaranteed digits when `includeNumbers` is set. 0 means
        /// "digits are allowed but not required", matching Bitwarden's option
        /// semantics; negative values are treated as 0.
        public var minimumNumbers = 1
        /// Minimum guaranteed specials when `includeSpecial` is set; see
        /// `minimumNumbers` for the 0-versus-required distinction.
        public var minimumSpecial = 1

        public init() {}
    }

    public struct PassphraseOptions: Equatable, Sendable {
        public var wordCount = 6
        public var separator = "-"
        public var capitalize = false
        /// Appends a random digit to one random word.
        public var includeNumber = false

        public init() {}
    }

    public struct PronounceableOptions: Equatable, Sendable {
        /// Consonant-vowel syllables; some gain a trailing consonant for
        /// entropy. ~6–11 bits per syllable, so this trades strength for
        /// sayability — default 5 (≈ 40+ bits with the trailing-consonant
        /// and digit variation).
        public var syllableCount = 5
        /// Capitalizes the first letter of each syllable.
        public var capitalize = false
        /// Appends a two-digit group.
        public var includeNumber = true
        /// Optional separator between syllables (e.g. "-"); empty by default.
        public var separator = ""

        public init() {}
    }

    public struct TemplateOptions: Equatable, Sendable {
        /// A pattern where placeholder tokens become random characters and
        /// every other character is emitted verbatim. See
        /// ``PasswordGenerator/template(options:)`` for the token set.
        public var pattern = "Aaaa-9999"

        public init() {}
    }

    // MARK: Password

    public static func password(options: PasswordOptions) throws -> String {
        guard (5...128).contains(options.length) else {
            throw CryptoError.invalidGeneratorOptions(reason: "length must be 5...128")
        }

        var sets: [(characters: [Character], guaranteed: Int)] = []
        if options.includeLowercase {
            sets.append((Array(options.avoidAmbiguous ? "abcdefghijkmnopqrstuvwxyz" : "abcdefghijklmnopqrstuvwxyz"), 1))
        }
        if options.includeUppercase {
            sets.append((Array(options.avoidAmbiguous ? "ABCDEFGHJKLMNPQRSTUVWXYZ" : "ABCDEFGHIJKLMNOPQRSTUVWXYZ"), 1))
        }
        if options.includeNumbers {
            sets.append((Array(options.avoidAmbiguous ? "23456789" : "0123456789"), max(0, options.minimumNumbers)))
        }
        if options.includeSpecial {
            sets.append((Array("!@#$%^&*"), max(0, options.minimumSpecial)))
        }
        guard !sets.isEmpty else {
            throw CryptoError.invalidGeneratorOptions(reason: "at least one character set must be enabled")
        }
        let guaranteedTotal = sets.reduce(0) { $0 + $1.guaranteed }
        guard options.length >= guaranteedTotal else {
            throw CryptoError.invalidGeneratorOptions(reason: "length too short for the required minimum characters")
        }

        var rng = SystemRandomNumberGenerator()
        let allCharacters = sets.flatMap(\.characters)
        var characters: [Character] = []
        characters.reserveCapacity(options.length)
        for set in sets {
            for _ in 0..<set.guaranteed {
                characters.append(set.characters.randomElement(using: &rng)!)
            }
        }
        while characters.count < options.length {
            characters.append(allCharacters.randomElement(using: &rng)!)
        }
        // Shuffle so the guaranteed characters aren't at predictable positions.
        characters.shuffle(using: &rng)
        return String(characters)
    }

    // MARK: Passphrase

    public static func passphrase(options: PassphraseOptions) throws -> String {
        guard (3...20).contains(options.wordCount) else {
            throw CryptoError.invalidGeneratorOptions(reason: "word count must be 3...20")
        }
        let wordlist = try Wordlist.effLarge()
        var rng = SystemRandomNumberGenerator()
        var words = (0..<options.wordCount).map { _ in wordlist.randomElement(using: &rng)! }
        if options.capitalize {
            words = words.map { $0.prefix(1).uppercased() + $0.dropFirst() }
        }
        if options.includeNumber {
            let position = Int.random(in: 0..<words.count, using: &rng)
            words[position] += String(Int.random(in: 0...9, using: &rng))
        }
        return words.joined(separator: options.separator)
    }

    // MARK: Pronounceable

    /// A readable, random string built from consonant-vowel syllables — easier
    /// to say and type than a symbol password, stronger-looking than a
    /// passphrase. Lower entropy than either at equal length; see
    /// ``PronounceableOptions/syllableCount``.
    public static func pronounceable(options: PronounceableOptions) throws -> String {
        guard (2...12).contains(options.syllableCount) else {
            throw CryptoError.invalidGeneratorOptions(reason: "syllable count must be 2...12")
        }
        // No 'q' (needs 'u'); no 'y' (ambiguous vowel/consonant) — keeps every
        // syllable cleanly pronounceable.
        let consonants = Array("bcdfghjklmnprstvwz")
        let vowels = Array("aeiou")
        var rng = SystemRandomNumberGenerator()

        let syllables = (0..<options.syllableCount).map { _ -> String in
            var syllable = String(consonants.randomElement(using: &rng)!)
                + String(vowels.randomElement(using: &rng)!)
            // Roughly a third gain a trailing consonant (CVC) for entropy.
            if Int.random(in: 0..<3, using: &rng) == 0 {
                syllable += String(consonants.randomElement(using: &rng)!)
            }
            return options.capitalize ? syllable.prefix(1).uppercased() + syllable.dropFirst() : syllable
        }

        var result = syllables.joined(separator: options.separator)
        if options.includeNumber {
            result += String(format: "%02d", Int.random(in: 0...99, using: &rng))
        }
        return result
    }

    // MARK: Template

    /// Pattern-based generation (KeePass-style). Each placeholder token in the
    /// pattern becomes a random character of its class; every other character
    /// is emitted verbatim, so a site-specific format ("four letters, a dash,
    /// four digits") generates exactly. Tokens:
    ///
    /// - `A` uppercase letter · `a` lowercase letter · `9` digit
    /// - `#` symbol (`!@#$%^&*`) · `x` letter or digit · `*` any of the above
    /// - `\` escapes the next character to a literal (`\A` yields `A`).
    ///
    /// Randomness comes from the system CSPRNG. Throws if the pattern is empty,
    /// over 256 characters, or contains no placeholder (a fixed literal string
    /// is not a generated password).
    public static func template(options: TemplateOptions) throws -> String {
        let pattern = options.pattern
        guard (1...256).contains(pattern.count) else {
            throw CryptoError.invalidGeneratorOptions(reason: "pattern must be 1...256 characters")
        }
        let upper = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        let lower = Array("abcdefghijklmnopqrstuvwxyz")
        let digits = Array("0123456789")
        let symbols = Array("!@#$%^&*")
        let alphanumeric = upper + lower + digits
        let everything = alphanumeric + symbols

        var rng = SystemRandomNumberGenerator()
        var characters: [Character] = []
        characters.reserveCapacity(pattern.count)
        var placeholders = 0
        var escaped = false
        for character in pattern {
            if escaped {
                characters.append(character)
                escaped = false
                continue
            }
            switch character {
            case "\\": escaped = true
            case "A": characters.append(upper.randomElement(using: &rng)!); placeholders += 1
            case "a": characters.append(lower.randomElement(using: &rng)!); placeholders += 1
            case "9": characters.append(digits.randomElement(using: &rng)!); placeholders += 1
            case "#": characters.append(symbols.randomElement(using: &rng)!); placeholders += 1
            case "x": characters.append(alphanumeric.randomElement(using: &rng)!); placeholders += 1
            case "*": characters.append(everything.randomElement(using: &rng)!); placeholders += 1
            default: characters.append(character)   // literal
            }
        }
        guard placeholders > 0 else {
            throw CryptoError.invalidGeneratorOptions(reason: "pattern needs at least one placeholder (A a 9 # x *)")
        }
        return String(characters)
    }
}

/// The EFF Large Wordlist for Passphrases (7776 words, ~12.9 bits of
/// entropy per word), by the Electronic Frontier Foundation, distributed
/// under CC BY 3.0: https://www.eff.org/dice
enum Wordlist {
    private static let cached: [String]? = load()

    static func effLarge() throws -> [String] {
        guard let cached else {
            throw CryptoError.invalidGeneratorOptions(reason: "wordlist resource missing")
        }
        return cached
    }

    private static func load() -> [String]? {
        guard let url = Bundle.module.url(forResource: "eff_large_wordlist", withExtension: "txt"),
              let contents = try? String(contentsOf: url, encoding: .utf8) else {
            return nil
        }
        // Each line is "<dice roll>\t<word>".
        let words = contents.split(separator: "\n").compactMap { line -> String? in
            guard let tab = line.firstIndex(of: "\t") else { return nil }
            return String(line[line.index(after: tab)...])
        }
        return words.count == 7776 ? words : nil
    }
}
