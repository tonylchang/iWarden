/// Errors from the Bitwarden-compatible API layer. Messages carry no
/// credentials or key material.
public enum WardenAPIError: Error, Sendable {
    case invalidServerResponse(String)
    case httpFailure(statusCode: Int, message: String?)
    case decodingFailure(String)
    /// The password was accepted but the account requires a second factor.
    /// Provider ids: 0 = authenticator TOTP, 1 = email, 3 = Yubico OTP,
    /// 5 = remember token, 7 = FIDO2 WebAuthn security key. `securityKey`
    /// carries the WebAuthn assertion challenge when provider 7 is offered and
    /// its options parsed.
    case twoFactorRequired(providers: [Int], securityKey: SecurityKeyChallenge?)
    /// Logging in from an unrecognized device: the server emailed a one-time
    /// code that must be resubmitted as `newDeviceOtp`.
    case newDeviceVerificationRequired(message: String?)
    /// The refresh token was rejected (`invalid_grant`): it is revoked or
    /// expired, so the stored session must be discarded and the user must log
    /// in again. Distinct from a transient network/server failure, which the
    /// caller should retry rather than treat as a logout.
    case refreshTokenExpired
    /// The server demanded a CAPTCHA, which iWarden cannot present.
    case captchaRequired
    case registrationVerificationRequired
    /// Signing/security-state account encryption needs a different verified
    /// protocol. Refuse it even if legacy key fields are also present.
    case unsupportedAccountEncryption
    case unsupportedAccountUnlock
    /// The server reported KDF parameters outside the safe range. Too-weak
    /// parameters are refused because a malicious or man-in-the-middled server
    /// could otherwise downgrade key derivation to a brute-forceable cost;
    /// absurdly high parameters are refused because they would exhaust memory.
    case insecureKdfParameters(reason: String)
    /// The SSO redirect callback carried a `state` that did not match the one
    /// this client generated for the authorization request. The callback is
    /// rejected: a mismatched `state` means the response cannot be bound to
    /// our request (a possible CSRF / injected-code attempt), so no code is
    /// exchanged.
    case ssoStateMismatch
    /// The SSO redirect callback reported an OIDC `error` (e.g. the user
    /// cancelled or the IdP denied access) instead of an authorization code.
    case ssoAuthorizationFailed(error: String, description: String?)
}
