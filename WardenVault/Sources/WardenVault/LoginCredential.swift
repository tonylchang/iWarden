import Foundation
import WardenCrypto

/// Bitwarden per-URI match detection.
public enum URIMatchType: Int, Sendable, Equatable {
    case domain = 0
    case host = 1
    case startsWith = 2
    case exact = 3
    case regex = 4
    case never = 5
}

/// A login URI with its match rule, as it governs AutoFill.
public struct LoginURI: Sendable, Equatable {
    public let uri: String
    public let match: URIMatchType?

    public init(uri: String, match: URIMatchType? = nil) {
        self.uri = uri
        self.match = match
    }
}

/// A login as the AutoFill extension lists and matches it. Only the fields
/// needed to rank and display (name, username, URIs) are plaintext; the
/// password stays EncString ciphertext until the user actually picks this
/// credential, so an unlock never materializes every vault password in
/// memory at once.
public struct LoginCredential: Identifiable, Sendable, Equatable {
    public let id: String
    public let name: String
    public let username: String
    /// EncString ciphertext; decrypt with ``password(using:)`` at fill time.
    public let encryptedPassword: String?
    public let uris: [LoginURI]
    /// Bitwarden master-password re-prompt: when true, the user must
    /// re-confirm their identity before this credential is filled, even
    /// though the vault is already unlocked.
    public let reprompt: Bool
    /// Owning organization for a shared login (nil for personal items). The
    /// password decrypts under the org key, so fill-time decryption must
    /// resolve the content key from this via the session's org keyring.
    public let organizationId: String?
    /// The item's own wrapped content key (Bitwarden per-cipher key
    /// encryption), or nil for items encrypted directly under the org/user
    /// key. Fill-time password decryption unwraps this — via the org keyring
    /// — into the key the password field was actually encrypted with.
    public let encryptedKey: String?

    public init(
        id: String,
        name: String,
        username: String,
        encryptedPassword: String? = nil,
        uris: [LoginURI],
        reprompt: Bool = false,
        organizationId: String? = nil,
        encryptedKey: String? = nil
    ) {
        self.id = id
        self.name = name
        self.username = username
        self.encryptedPassword = encryptedPassword
        self.uris = uris
        self.reprompt = reprompt
        self.organizationId = organizationId
        self.encryptedKey = encryptedKey
    }

    /// Convenience for callers (and tests) that only have plain URI strings;
    /// each gets the account-default (base-domain) match.
    public init(
        id: String,
        name: String,
        username: String,
        encryptedPassword: String? = nil,
        uris: [String],
        reprompt: Bool = false
    ) {
        self.init(
            id: id, name: name, username: username, encryptedPassword: encryptedPassword,
            uris: uris.map { LoginURI(uri: $0, match: nil) }, reprompt: reprompt
        )
    }

    /// The plain URI strings, e.g. for publishing QuickType suggestions.
    public var uriStrings: [String] { uris.map(\.uri) }

    /// Decrypts the password for the one credential being filled. Returns
    /// nil when there is no password or it fails to decrypt/parse.
    public func password(using userKey: SymmetricCryptoKey) -> String? {
        guard let encryptedPassword, let parsed = try? EncString(parsing: encryptedPassword) else { return nil }
        return try? userKey.decryptUTF8(parsed)
    }
}

/// Matches stored logins against the host the OS asks AutoFill to fill.
///
/// The default (and Bitwarden's default) is base-domain matching computed from
/// a public-suffix list, so `accounts.example.com` matches a stored
/// `example.com` while `evil.co.uk` does **not** match `amazon.co.uk`.
/// Per-URI match overrides (including `never`) are honored, and any URI whose
/// host cannot be resolved fails closed (no match) rather than open.
public enum CredentialMatcher {
    public static func matches(_ credential: LoginCredential, serviceIdentifier: String) -> Bool {
        credential.uris.contains { matches(uri: $0, serviceIdentifier: serviceIdentifier) }
    }

    static func matches(uri: LoginURI, serviceIdentifier: String) -> Bool {
        switch uri.match ?? .domain {
        case .never:
            return false
        case .domain:
            guard !isSchemeDowngrade(stored: uri.uri, target: serviceIdentifier) else { return false }
            let target = baseDomain(fromServiceIdentifier: serviceIdentifier)
            let candidate = baseDomain(fromServiceIdentifier: uri.uri)
            guard !target.isEmpty, !candidate.isEmpty else { return false }
            return target == candidate
        case .host:
            guard !isSchemeDowngrade(stored: uri.uri, target: serviceIdentifier) else { return false }
            guard let target = hostAndPort(uri.uri), let candidate = hostAndPort(serviceIdentifier) else {
                return false
            }
            return target == candidate
        case .exact:
            return normalized(uri.uri) == normalized(serviceIdentifier)
        case .startsWith:
            // "Starts with" scopes a credential to a *path*; it must never
            // widen past the authority. A raw prefix test does exactly that,
            // and `normalized` strips the trailing slash that would otherwise
            // have enforced the label boundary — so a saved `https://good.com/`
            // becomes a prefix of `https://good.com.evil.com`. Require the same
            // host[:port] first, then a prefix that ends on a URL delimiter.
            let prefix = normalized(uri.uri)
            guard !prefix.isEmpty else { return false }
            let subject = normalized(serviceIdentifier)
            guard subject.hasPrefix(prefix) else { return false }
            guard !isSchemeDowngrade(stored: uri.uri, target: serviceIdentifier),
                  let storedHost = hostAndPort(uri.uri),
                  let targetHost = hostAndPort(serviceIdentifier),
                  storedHost == targetHost else { return false }
            let rest = subject.dropFirst(prefix.count)
            return rest.isEmpty || rest.first == "/" || rest.first == "?" || rest.first == "#"
        case .regex:
            return regexMatches(pattern: uri.uri, subject: serviceIdentifier)
        }
    }

    /// Pattern and subject size caps plus a wall-clock budget: matching runs
    /// inside the AutoFill extension, where a catastrophically backtracking
    /// pattern (from a shared vault item, or a seed the user was tricked into
    /// importing) would otherwise hang the process until jetsam kills it.
    private static let maxRegexPatternLength = 1024
    private static let maxRegexSubjectLength = 2048
    private static let regexMatchBudgetSeconds: CFAbsoluteTime = 0.1

    /// Regex URI matching with a bounded cost. An invalid pattern, oversized
    /// input, or an exhausted time budget all fail closed (no match).
    private static func regexMatches(pattern: String, subject: String) -> Bool {
        guard pattern.count <= maxRegexPatternLength, subject.count <= maxRegexSubjectLength else {
            return false
        }
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else {
            return false
        }
        let range = NSRange(subject.startIndex..<subject.endIndex, in: subject)
        let deadline = CFAbsoluteTimeGetCurrent() + regexMatchBudgetSeconds
        // The subject is entirely attacker-chosen, so an unanchored pattern is
        // satisfiable from anywhere in it: `https://example\.com` would match
        // `https://evil.com/?ref=https://example.com`. Most hand-written match
        // patterns lack a `^`, so anchor here instead of trusting the author —
        // a match must start at 0 and cover at least scheme+authority, which
        // still lets a pattern narrow to a path but never to a substring of one.
        let authorityLength = authorityEnd(of: subject)
        var found = false
        // `.reportProgress` makes ICU call back periodically inside a single
        // long match attempt, which is the only supported way to abort a
        // backtracking blowup mid-flight.
        regex.enumerateMatches(in: subject, options: [.reportProgress], range: range) { result, _, stop in
            if let match = result {
                if match.range.location == 0 && match.range.length >= authorityLength {
                    found = true
                }
                // Only the leftmost match can start at 0, so once ICU reports a
                // match there is nothing further to consider.
                stop.pointee = true
            } else if CFAbsoluteTimeGetCurrent() > deadline {
                stop.pointee = true
            }
        }
        return found
    }

    /// UTF-16 length of `subject` up to the end of its authority — the first
    /// `/`, `?`, or `#` after the scheme separator, or the whole string. Used
    /// to require that a regex match spans at least the origin.
    private static func authorityEnd(of subject: String) -> Int {
        let afterScheme = subject.range(of: "://").map(\.upperBound) ?? subject.startIndex
        let delimiter = subject[afterScheme...].firstIndex { $0 == "/" || $0 == "?" || $0 == "#" }
        let end = delimiter ?? subject.endIndex
        return subject.utf16.distance(from: subject.utf16.startIndex, to: end.samePosition(in: subject.utf16) ?? subject.utf16.endIndex)
    }

    /// True when the stored URI is `https` but the target is not. `URLComponents`
    /// drops the scheme before host comparison, so without this an `https://bank.com`
    /// entry fills into `http://bank.com` — handing the password to whoever
    /// answered the cleartext navigation. A schemeless stored URI expresses no
    /// preference and is left alone.
    private static func isSchemeDowngrade(stored: String, target: String) -> Bool {
        guard scheme(stored) == "https", let targetScheme = scheme(target) else { return false }
        return targetScheme != "https"
    }

    private static func scheme(_ identifier: String) -> String? {
        let value = identifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard value.contains("://") else { return nil }
        return URLComponents(string: value)?.scheme
    }

    /// WHATWG treats `\` as an authority terminator for special schemes; RFC 3986
    /// (which `URLComponents` implements) treats it as an ordinary userinfo
    /// character. So `https://evil.com\@github.com/` parses as host `github.com`
    /// here but navigates to `evil.com` in a browser. Rather than pick a side,
    /// refuse to resolve such a URL at all.
    private static func hasAmbiguousAuthority(_ value: String) -> Bool {
        let afterScheme = value.range(of: "://").map(\.upperBound) ?? value.startIndex
        return value[afterScheme...].prefix { $0 != "/" && $0 != "?" && $0 != "#" }.contains("\\")
    }

    public static func rank(_ credentials: [LoginCredential], serviceIdentifier: String) -> [LoginCredential] {
        let (matched, rest) = credentials.reduce(into: ([LoginCredential](), [LoginCredential]())) { result, credential in
            if matches(credential, serviceIdentifier: serviceIdentifier) {
                result.0.append(credential)
            } else {
                result.1.append(credential)
            }
        }
        func byName(_ lhs: LoginCredential, _ rhs: LoginCredential) -> Bool {
            lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
        }
        return matched.sorted(by: byName) + rest.sorted(by: byName)
    }

    /// The registrable base domain (public suffix plus one label) of a URL,
    /// host, or `otpauth`-style identifier, or "" when none can be resolved
    /// — so callers fail closed instead of matching on a bare public suffix.
    static func baseDomain(fromServiceIdentifier identifier: String) -> String {
        guard let host = host(fromServiceIdentifier: identifier) else { return "" }
        return PublicSuffixList.registrableDomain(forHost: host) ?? ""
    }

    // MARK: Host extraction

    private static func host(fromServiceIdentifier identifier: String) -> String? {
        var value = identifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if value.isEmpty { return nil }
        if !value.contains("://") { value = "https://" + value }
        if hasAmbiguousAuthority(value) { return nil }
        guard let host = URLComponents(string: value)?.host, !host.isEmpty else { return nil }
        return host
    }

    private static func hostAndPort(_ identifier: String) -> String? {
        var value = identifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if value.isEmpty { return nil }
        if !value.contains("://") { value = "https://" + value }
        if hasAmbiguousAuthority(value) { return nil }
        guard let components = URLComponents(string: value), let host = components.host, !host.isEmpty else {
            return nil
        }
        if let port = components.port { return "\(host):\(port)" }
        return host
    }

    private static func normalized(_ value: String) -> String {
        var value = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while value.hasSuffix("/") { value.removeLast() }
        return value
    }
}
