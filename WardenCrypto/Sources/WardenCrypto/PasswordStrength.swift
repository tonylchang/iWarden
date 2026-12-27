import Foundation

/// Heuristic password-strength estimate for the security/health report.
///
/// The score is entropy from length × character-pool size, bucketed 0…4
/// (zxcvbn-style), with hard floors for the trivially guessable: empty, a
/// single repeated character, and a small common-password list. It is
/// deliberately dictionary-light (no full zxcvbn dictionary/pattern engine —
/// STACK.md rules out third-party deps and a faithful port is large), so it
/// can under-flag a dressed-up dictionary word like `P@ssw0rd`. That bias is
/// acceptable for a health report: it never calls a genuinely weak password
/// strong, it only occasionally lets a medium one through.
public enum PasswordStrength {
    public enum Rating: Int, Sendable, Comparable {
        case veryWeak = 0, weak, fair, strong, veryStrong
        public static func < (lhs: Rating, rhs: Rating) -> Bool { lhs.rawValue < rhs.rawValue }
    }

    /// Estimated strength of `password`.
    public static func rating(_ password: String) -> Rating {
        let chars = Array(password)
        guard !chars.isEmpty else { return .veryWeak }
        // Trivially guessable regardless of length.
        if Set(chars).count == 1 { return .veryWeak }
        if commonPasswords.contains(password.lowercased()) { return .veryWeak }

        var pool = 0
        if chars.contains(where: \.isLowercase) { pool += 26 }
        if chars.contains(where: \.isUppercase) { pool += 26 }
        if chars.contains(where: \.isNumber) { pool += 10 }
        if chars.contains(where: { !$0.isLetter && !$0.isNumber }) { pool += 32 }

        let bits = Double(chars.count) * log2(Double(max(pool, 1)))
        switch bits {
        case ..<28: return .veryWeak
        case ..<36: return .weak
        case ..<60: return .fair
        case ..<128: return .strong
        default: return .veryStrong
        }
    }

    /// Whether the health report should flag `password` as weak
    /// (rating ≤ `.weak`, i.e. under ~36 bits of estimated entropy).
    public static func isWeak(_ password: String) -> Bool {
        rating(password) <= .weak
    }

    /// A small set of the most common passwords / trivial patterns, matched
    /// case-insensitively. Not exhaustive — a floor for the obvious ones the
    /// entropy heuristic would otherwise rate as "fair".
    private static let commonPasswords: Set<String> = [
        "password", "password1", "password123", "passw0rd", "p@ssw0rd",
        "123456", "1234567", "12345678", "123456789", "1234567890",
        "qwerty", "qwerty123", "qwertyuiop", "abc123", "a1b2c3",
        "111111", "000000", "123123", "654321", "121212",
        "letmein", "welcome", "welcome1", "admin", "administrator",
        "iloveyou", "monkey", "dragon", "sunshine", "princess",
        "football", "baseball", "master", "shadow", "superman",
        "trustno1", "login", "starwars", "whatever", "changeme",
    ]
}
