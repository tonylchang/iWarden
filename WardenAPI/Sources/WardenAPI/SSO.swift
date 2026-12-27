import CryptoKit
import Foundation
import WardenCrypto

// MARK: - PKCE

/// A PKCE (RFC 7636) verifier/challenge pair for the authorization-code flow.
///
/// The client generates a high-entropy `verifier`, sends only the `challenge`
/// (its SHA-256) in the authorize request, and proves possession by presenting
/// the `verifier` at the token exchange. This binds the redirect to the client
/// that started the flow, so an intercepted authorization code is useless
/// without the verifier — essential when the redirect rides a custom URL scheme
/// another app on the device could otherwise claim.
public struct PKCE: Sendable, Equatable {
    /// The high-entropy secret, kept in memory across the browser ceremony and
    /// presented at the token exchange. base64url, no padding.
    public let verifier: String
    /// `BASE64URL(SHA256(verifier))` — the only PKCE value that leaves the
    /// device before the token exchange.
    public let challenge: String
    /// Always `"S256"`. `plain` is never emitted (a downgrade the IdP could be
    /// tricked into accepting).
    public let method = "S256"

    private enum CodingKeys: String, CodingKey { case verifier, challenge }

    /// Generates a fresh pair from 32 cryptographically-random bytes (a
    /// 43-character base64url verifier — the RFC's minimum length, maximum
    /// entropy density).
    public static func generate() -> PKCE {
        var bytes = [UInt8](repeating: 0, count: 32)
        // SecRandomCopyBytes is the same CSPRNG WardenCrypto keys draw from.
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            // A failing system CSPRNG is unrecoverable; fall back to CryptoKit's
            // SymmetricKey, which draws from the same source, rather than ship a
            // weak verifier.
            let key = SymmetricKey(size: .bits256)
            let material = key.withUnsafeBytes { Data($0) }
            return PKCE(verifier: base64URL(material))
        }
        return PKCE(verifier: base64URL(Data(bytes)))
    }

    /// Exposed for tests and for reconstructing a pair from a persisted
    /// verifier. Recomputes the challenge so the two can never drift apart.
    public init(verifier: String) {
        self.verifier = verifier
        let digest = SHA256.hash(data: Data(verifier.utf8))
        self.challenge = Self.base64URL(Data(digest))
    }

    fileprivate static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

// MARK: - Login context (held across the browser ceremony)

/// Everything the client must generate before opening the SSO browser session
/// and hold until the redirect returns: the PKCE pair, the anti-CSRF `state`,
/// and the redirect URI the token exchange must echo. Create one per attempt.
public struct SSOLoginContext: Sendable, Equatable {
    public let pkce: PKCE
    /// Opaque anti-CSRF value; the redirect callback must return it unchanged.
    public let state: String
    /// The client redirect the IdP-brokering server sends the code back to
    /// (e.g. `iwarden://sso-callback`). Owned by the app, not this layer.
    public let redirectURI: String

    /// Generates a fresh PKCE pair and a 32-byte random `state`.
    public init(redirectURI: String) {
        self.pkce = PKCE.generate()
        var bytes = [UInt8](repeating: 0, count: 32)
        if SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) != errSecSuccess {
            bytes = SymmetricKey(size: .bits256).withUnsafeBytes { Array($0) }
        }
        self.state = PKCE.base64URL(Data(bytes))
        self.redirectURI = redirectURI
    }

    /// Test/reconstruction seam.
    public init(pkce: PKCE, state: String, redirectURI: String) {
        self.pkce = pkce
        self.state = state
        self.redirectURI = redirectURI
    }
}

// MARK: - Redirect callback parsing

/// The parsed result of the SSO redirect the browser session hands back.
public enum SSOCallback {
    /// Extracts the authorization code from a redirect URL, first validating
    /// the `state` matches ``SSOLoginContext/state``.
    ///
    /// Order matters: `state` is checked **before** the code is read, so a
    /// callback that fails the CSRF binding never yields a code to exchange.
    /// An OIDC `error` parameter is surfaced as
    /// ``WardenAPIError/ssoAuthorizationFailed(error:description:)`` (covers
    /// user-cancel and IdP-deny), also only after the `state` check.
    public static func authorizationCode(
        from url: URL,
        expectedState: String
    ) throws -> String {
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        func value(_ name: String) -> String? {
            items.first { $0.name == name }?.value
        }
        guard value("state") == expectedState else {
            throw WardenAPIError.ssoStateMismatch
        }
        if let error = value("error") {
            throw WardenAPIError.ssoAuthorizationFailed(
                error: error,
                description: value("error_description")
            )
        }
        guard let code = value("code"), !code.isEmpty else {
            throw WardenAPIError.invalidServerResponse("SSO redirect carried no authorization code")
        }
        return code
    }
}

// MARK: - Client endpoints

extension WardenClient {
    /// The `client_id` the token/authorize endpoints expect for a native
    /// client. Matches the value the password/refresh grants already send.
    static let ssoClientID = "mobile"

    /// Builds the authorize URL to open in the browser session. It targets the
    /// **Vaultwarden identity server** (not the IdP directly): Vaultwarden acts
    /// as an OIDC proxy, rewriting this into the real IdP request and brokering
    /// the token leg server-side. The client only ever manages its own PKCE and
    /// `state` here.
    ///
    /// `ssoIdentifier` is the organization SSO identifier for a multi-tenant
    /// server; it maps to `domain_hint` and may be empty for a single-tenant
    /// Vaultwarden (which the empirical rig confirms accepts an empty hint).
    public func ssoAuthorizeURL(context: SSOLoginContext, ssoIdentifier: String = "") throws -> URL {
        guard var components = URLComponents(
            url: environment.identityBaseURL.appendingPathComponent("connect/authorize"),
            resolvingAgainstBaseURL: false
        ) else {
            throw WardenAPIError.invalidServerResponse("identity base URL is malformed")
        }
        components.queryItems = [
            URLQueryItem(name: "client_id", value: Self.ssoClientID),
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "scope", value: "api offline_access"),
            URLQueryItem(name: "state", value: context.state),
            URLQueryItem(name: "code_challenge", value: context.pkce.challenge),
            URLQueryItem(name: "code_challenge_method", value: context.pkce.method),
            URLQueryItem(name: "redirect_uri", value: context.redirectURI),
            URLQueryItem(name: "domain_hint", value: ssoIdentifier),
            URLQueryItem(name: "ssoToken", value: ""),
        ]
        guard let url = components.url else {
            throw WardenAPIError.invalidServerResponse("could not construct SSO authorize URL")
        }
        return url
    }

    /// Exchanges an SSO authorization code for tokens and the protected user
    /// key. Mirrors ``login(email:masterPasswordHash:deviceIdentifier:...)`` but
    /// with the `authorization_code` grant and the PKCE `code_verifier` instead
    /// of a master-password hash — authentication was already proven by the
    /// browser ceremony.
    public func exchangeAuthorizationCode(
        code: String,
        codeVerifier: String,
        redirectURI: String,
        deviceIdentifier: String,
        deviceName: String = "iWarden"
    ) async throws -> IdentityTokenResponse {
        var request = URLRequest(url: environment.identityBaseURL.appendingPathComponent("connect/token"))
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded; charset=utf-8", forHTTPHeaderField: "Content-Type")
        applyClientHeaders(to: &request)
        let fields: [(String, String)] = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("code_verifier", codeVerifier),
            ("redirect_uri", redirectURI),
            ("client_id", Self.ssoClientID),
            ("scope", "api offline_access"),
            ("deviceType", "1"), // iOS
            ("deviceIdentifier", deviceIdentifier),
            ("deviceName", deviceName),
        ]
        request.httpBody = Data(formEncoded(fields).utf8)

        let (data, http) = try await loadData(for: request)
        if (200..<300).contains(http.statusCode) {
            do {
                return try JSONDecoder().decode(IdentityTokenResponse.self, from: data)
            } catch let error as WardenAPIError {
                throw error
            } catch {
                throw WardenAPIError.decodingFailure(String(describing: error))
            }
        }
        throw Self.loginError(statusCode: http.statusCode, data: data)
    }
}

// MARK: - High-level SSO flow

extension WardenClient {
    /// The full SSO login: exchange the authorization code for tokens, then —
    /// because Vaultwarden's default SSO keeps a master password (Key Connector
    /// / trusted-device encryption are out of scope) — run the *same* prelogin
    /// KDF discovery + master-key derivation + user-key unwrap the password path
    /// uses. SSO replaced authentication; the master password still decrypts.
    ///
    /// The result is the same ``MasterPasswordLoginResult`` a password login
    /// produces, so the session/persistence layer is identical downstream.
    ///
    /// `pinnedKdf` carries the same anti-downgrade guarantee as the password
    /// path: a freshly reported KDF weaker than the account's cached one is
    /// refused before the master key is derived.
    public func loginWithSSO(
        authorizationCode: String,
        codeVerifier: String,
        redirectURI: String,
        email: String,
        masterPassword: String,
        deviceIdentifier: String,
        deviceName: String = "iWarden",
        pinnedKdf: KdfConfiguration? = nil,
        pinnedUnlockKdf: KdfConfiguration? = nil
    ) async throws -> MasterPasswordLoginResult {
        let token = try await exchangeAuthorizationCode(
            code: authorizationCode,
            codeVerifier: codeVerifier,
            redirectURI: redirectURI,
            deviceIdentifier: deviceIdentifier,
            deviceName: deviceName
        )
        let prelogin = try await prelogin(email: email)
        let kdf = try prelogin.kdfConfiguration()
        if let pinnedKdf, kdf.isWeaker(than: pinnedKdf) {
            throw WardenAPIError.insecureKdfParameters(
                reason: "server reported weaker KDF parameters than this account previously used"
            )
        }
        return try passwordLoginResult(token: token, prelogin: prelogin, email: email,
            masterPassword: masterPassword, pinnedUnlockKdf: pinnedUnlockKdf)
    }
}
