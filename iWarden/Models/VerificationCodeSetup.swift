import Foundation
import WardenCrypto

/// An external authenticator setup link normalized for Bitwarden's `totp` field.
struct VerificationCodeSetup {
    let issuer: String?
    let accountName: String
    let bitwardenField: String

    var suggestedName: String { issuer ?? accountName }

    struct Request: Identifiable {
        let id = UUID()
        let setup: VerificationCodeSetup
        let profileID: String?
    }

    enum Failure: LocalizedError {
        case destinationChanged, pendingEdit, saveUnconfirmed

        var errorDescription: String? {
            switch self {
            case .destinationChanged: return "This login changed or is unavailable. Sync your vault and select it again."
            case .pendingEdit: return "This login has an edit waiting to sync. Sync it before adding a verification code."
            case .saveUnconfirmed: return "The save could not be confirmed. Check the login before trying again."
            }
        }
    }

    static func canUpdate(_ item: VaultItem, in session: VaultSession) -> Bool {
        (item.type == .login || item.type == nil) && !item.isArchived && !item.isTrashed && session.canEdit(item)
    }

    static func handles(_ url: URL) -> Bool {
        let scheme = url.scheme?.lowercased()
        return scheme == "otpauth" || scheme == "apple-otpauth"
    }

    init?(url: URL) {
        guard Self.handles(url), url.absoluteString.utf8.count <= 4096,
              var components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.host?.lowercased() == "totp",
              components.user == nil, components.password == nil, components.port == nil,
              components.fragment == nil, components.path.first == "/" else { return nil }

        let label = components.path.dropFirst().split(separator: ":", maxSplits: 1,
                                                       omittingEmptySubsequences: false)
        guard let account = label.last.flatMap({ Self.displayValue(String($0)) }) else { return nil }

        // Lookup is case-insensitive. Reject duplicate parameters and invalid
        // overrides so an ambiguous link cannot silently enroll a wrong code.
        let supported = Set(["secret", "algorithm", "digits", "period", "issuer"])
        var values: [String: String] = [:]
        for item in components.queryItems ?? [] {
            let name = item.name.lowercased()
            guard supported.contains(name) else { continue }
            guard values[name] == nil, let value = item.value, !value.isEmpty else { return nil }
            values[name] = value
        }
        guard let secret = values["secret"], let key = Data(base32Encoded: secret), !key.isEmpty else { return nil }
        let algorithm = (values["algorithm"] ?? "SHA1").uppercased()
        guard TotpGenerator.Algorithm(rawValue: algorithm) != nil,
              let digits = Int(values["digits"] ?? "6"), TotpGenerator.digitRange.contains(digits),
              let period = Int32(values["period"] ?? "30"),
              TotpGenerator.periodRange.contains(TimeInterval(period)) else { return nil }

        issuer = values["issuer"].flatMap(Self.displayValue)
            ?? (label.count == 2 ? Self.displayValue(String(label[0])) : nil)
        accountName = account

        components.scheme = "otpauth"
        components.host = "totp"
        components.queryItems = [URLQueryItem(name: "secret", value: secret)]
            + (issuer.map { [URLQueryItem(name: "issuer", value: $0)] } ?? [])
            + [URLQueryItem(name: "algorithm", value: algorithm),
               URLQueryItem(name: "digits", value: String(digits)),
               URLQueryItem(name: "period", value: String(period))]
        guard let field = components.string else { return nil }
        bitwardenField = field
    }

    private static func displayValue(_ value: String) -> String? {
        let cleaned = value.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }
        let text = String(String.UnicodeScalarView(cleaned)).trimmingCharacters(in: .whitespacesAndNewlines)
        return text.isEmpty ? nil : String(text.prefix(200))
    }
}
