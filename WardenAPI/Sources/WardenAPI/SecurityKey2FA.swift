import Foundation

/// A FIDO2/WebAuthn assertion challenge for two-step login (provider 7),
/// parsed from the `TwoFactorProviders2["7"]` blob of a Bitwarden/Vaultwarden
/// 2FA challenge. The client runs a WebAuthn assertion with a hardware
/// security key over this challenge and submits the result as the token.
///
/// Parsing is deliberately tolerant: servers differ on whether the WebAuthn
/// options sit at the top level or nested under `publicKey`, and credential /
/// challenge bytes may be base64url (standard) or padded base64.
public struct SecurityKeyChallenge: Sendable, Equatable {
    /// The assertion challenge bytes.
    public let challenge: Data
    /// The relying-party identifier — the server's WebAuthn domain. Apple ties
    /// this to the app's Associated Domains, so a self-hosted rpId the app is
    /// not entitled for cannot be asserted natively.
    public let relyingPartyIdentifier: String
    /// Allowed credential ids (raw bytes). May be empty (any resident key).
    public let allowedCredentialIDs: [Data]
    /// `required` | `preferred` | `discouraged`. Defaults to `discouraged`,
    /// matching Bitwarden's server default for 2FA.
    public let userVerification: String

    public init(
        challenge: Data, relyingPartyIdentifier: String,
        allowedCredentialIDs: [Data], userVerification: String = "discouraged"
    ) {
        self.challenge = challenge
        self.relyingPartyIdentifier = relyingPartyIdentifier
        self.allowedCredentialIDs = allowedCredentialIDs
        self.userVerification = userVerification
    }

    /// Parses the provider-7 options object. Returns nil when the blob lacks a
    /// usable challenge or relying-party id.
    public init?(providerBlob blob: Any) {
        guard let root = blob as? [String: Any] else { return nil }
        // Options may be flattened or nested under `publicKey`.
        let options = (root["publicKey"] as? [String: Any]) ?? root

        guard let challengeString = options["challenge"] as? String,
              let challenge = Self.decode(challengeString) else { return nil }
        guard let rpId = (options["rpId"] as? String)
            ?? ((options["rp"] as? [String: Any])?["id"] as? String) else { return nil }

        let allowed = (options["allowCredentials"] as? [[String: Any]] ?? []).compactMap { entry -> Data? in
            guard let id = entry["id"] as? String else { return nil }
            return Self.decode(id)
        }
        let uv = (options["userVerification"] as? String) ?? "discouraged"

        self.init(
            challenge: challenge, relyingPartyIdentifier: rpId,
            allowedCredentialIDs: allowed, userVerification: uv
        )
    }

    /// Decodes base64url (preferred) or padded/standard base64.
    private static func decode(_ string: String) -> Data? {
        var s = string.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = s.count % 4
        if remainder > 0 { s += String(repeating: "=", count: 4 - remainder) }
        return Data(base64Encoded: s)
    }
}

/// The raw output of a WebAuthn assertion from a hardware security key,
/// independent of how it was obtained (AuthenticationServices on Apple
/// platforms). Formats the exact `twoFactorToken` JSON Bitwarden/Vaultwarden
/// expect for provider 7.
public struct SecurityKeyAssertion: Sendable, Equatable {
    public let credentialID: Data
    public let authenticatorData: Data
    public let clientDataJSON: Data
    public let signature: Data
    /// The user handle, when the authenticator returned one.
    public let userHandle: Data?

    public init(
        credentialID: Data, authenticatorData: Data, clientDataJSON: Data,
        signature: Data, userHandle: Data? = nil
    ) {
        self.credentialID = credentialID
        self.authenticatorData = authenticatorData
        self.clientDataJSON = clientDataJSON
        self.signature = signature
        self.userHandle = userHandle
    }

    /// The `twoFactorToken` value: a WebAuthn `PublicKeyCredential` JSON with
    /// base64url-encoded byte fields. `clientDataJSON` uses the standard casing
    /// (Vaultwarden also accepts `clientDataJson`). Keys are sorted for a
    /// deterministic, testable string.
    public func twoFactorToken() -> String {
        var response: [String: Any] = [
            "authenticatorData": authenticatorData.base64URLString,
            "clientDataJSON": clientDataJSON.base64URLString,
            "signature": signature.base64URLString,
        ]
        if let userHandle { response["userHandle"] = userHandle.base64URLString }

        let credential: [String: Any] = [
            "id": credentialID.base64URLString,
            "rawId": credentialID.base64URLString,
            "type": "public-key",
            "extensions": [String: Any](),
            "response": response,
        ]
        guard let data = try? JSONSerialization.data(
            withJSONObject: credential, options: [.sortedKeys]
        ) else { return "" }
        return String(decoding: data, as: UTF8.self)
    }
}

private extension Data {
    /// Base64url without padding.
    var base64URLString: String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
