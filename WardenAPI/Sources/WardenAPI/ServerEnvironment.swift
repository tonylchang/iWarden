import Foundation

/// Why a user-entered self-hosted server URL was rejected.
public enum ServerURLError: Error, Equatable, Sendable {
    /// The string is not a URL with a host.
    case malformed
    /// `http://` to a non-loopback host would transmit credentials in cleartext.
    case insecureScheme
    /// A scheme other than http/https.
    case unsupportedScheme(String)
}

/// The Bitwarden-compatible server endpoints a vault account lives on.
public struct ServerEnvironment: Equatable, Sendable {
    public let apiBaseURL: URL
    public let identityBaseURL: URL

    public init(apiBaseURL: URL, identityBaseURL: URL) {
        self.apiBaseURL = apiBaseURL
        self.identityBaseURL = identityBaseURL
    }

    /// Where website icons are served for this account. Derived, not stored,
    /// so a reconstructed environment (from the cache) still resolves it.
    ///
    /// Bitwarden cloud serves icons from a dedicated host; a self-hosted
    /// Vaultwarden/Bitwarden serves them from `/icons` at the same web root
    /// as `/api`. Fetching icons from the server that already holds the vault
    /// avoids leaking the vault's domains to a third party or to the sites
    /// themselves — the privacy-preserving alternative to fetching each
    /// site's favicon directly. A single icon is at
    /// `iconsBaseURL/<domain>/icon.png`.
    public var iconsBaseURL: URL {
        if let host = apiBaseURL.host, host == "api.bitwarden.com" || host == "api.bitwarden.eu" {
            return URL(string: "https://icons.bitwarden.net")!
        }
        return apiBaseURL.deletingLastPathComponent().appendingPathComponent("icons")
    }

    /// Where the account's web vault lives — the base a Send share link is
    /// rooted at (`{webVault}/#/send/{accessId}/{key}`). Derived like
    /// ``iconsBaseURL``: Bitwarden cloud uses a dedicated host; a self-hosted
    /// server serves the web vault from the same root as `/api`.
    public var webVaultBaseURL: URL {
        switch apiBaseURL.host {
        case "api.bitwarden.com": URL(string: "https://vault.bitwarden.com")!
        case "api.bitwarden.eu": URL(string: "https://vault.bitwarden.eu")!
        default: apiBaseURL.deletingLastPathComponent()
        }
    }

    /// The push-notifications hub (SignalR over WebSocket). Derived like
    /// ``iconsBaseURL`` / ``webVaultBaseURL``: Bitwarden cloud uses a
    /// dedicated host; a self-hosted server serves it from `/notifications`
    /// at the same root as `/api`. The connectable hub is
    /// `notificationsBaseURL/hub` (reached over `ws(s)://`).
    public var notificationsBaseURL: URL {
        switch apiBaseURL.host {
        case "api.bitwarden.com": return URL(string: "https://notifications.bitwarden.com")!
        case "api.bitwarden.eu": return URL(string: "https://notifications.bitwarden.eu")!
        default: return apiBaseURL.deletingLastPathComponent().appendingPathComponent("notifications")
        }
    }

    /// Whether this is one of Bitwarden's own cloud regions.
    var isBitwardenCloud: Bool {
        apiBaseURL.host == "api.bitwarden.com" || apiBaseURL.host == "api.bitwarden.eu"
    }

    /// A self-hosted Vaultwarden or Bitwarden server that serves both the
    /// API and identity endpoints from one base URL.
    ///
    /// This low-level builder does not validate the scheme; user-entered URLs
    /// should go through ``selfHosted(validating:)`` so cleartext `http://`
    /// endpoints are rejected.
    public static func selfHosted(_ baseURL: URL) -> ServerEnvironment {
        ServerEnvironment(
            apiBaseURL: baseURL.appendingPathComponent("api"),
            identityBaseURL: baseURL.appendingPathComponent("identity")
        )
    }

    /// Builds a self-hosted environment from a user-entered URL string,
    /// rejecting anything that would send the master-password authorization
    /// hash and session tokens in cleartext. `https://` is always allowed;
    /// `http://` is allowed only to loopback hosts (local development). Any
    /// other scheme, or `http://` to a routable host, is refused.
    ///
    /// A bare host (`vault.example.com`, `vault.example.com:8443`) is accepted
    /// as `https://` + host: people type server addresses without a scheme,
    /// especially on a phone keyboard, and the only scheme that would ever be
    /// implied is the secure one. Refusing such input as "malformed" cost an
    /// App Review round (Guideline 2.1, Aug 25, 2026).
    public static func selfHosted(validating urlString: String) throws -> ServerEnvironment {
        var trimmed = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty, !trimmed.contains("://") {
            trimmed = "https://" + trimmed
        }
        guard let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              let host = components.host, !host.isEmpty,
              let url = components.url else {
            throw ServerURLError.malformed
        }
        switch scheme {
        case "https":
            break
        case "http":
            guard Self.isLoopbackHost(host) else { throw ServerURLError.insecureScheme }
        default:
            throw ServerURLError.unsupportedScheme(scheme)
        }
        return .selfHosted(url)
    }

    static func isLoopbackHost(_ host: String) -> Bool {
        let host = host.lowercased()
        return host == "localhost"
            || host.hasSuffix(".localhost")
            || host == "127.0.0.1"
            || host == "::1"
            || host == "[::1]"
    }

    public static let bitwardenUS = ServerEnvironment(
        apiBaseURL: URL(string: "https://api.bitwarden.com")!,
        identityBaseURL: URL(string: "https://identity.bitwarden.com")!
    )

    public static let bitwardenEU = ServerEnvironment(
        apiBaseURL: URL(string: "https://api.bitwarden.eu")!,
        identityBaseURL: URL(string: "https://identity.bitwarden.eu")!
    )
}
