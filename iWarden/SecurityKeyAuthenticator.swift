import AuthenticationServices
import WardenAPI

/// Drives a FIDO2/WebAuthn assertion with a hardware security key for two-step
/// login (provider 7), using AuthenticationServices. The relying-party id in
/// the challenge must be covered by the app's Associated Domains entitlement —
/// Apple enforces this, so this path works for Bitwarden cloud but not for an
/// arbitrary self-hosted domain the app is not entitled for.
@MainActor
final class SecurityKeyAuthenticator: NSObject {
    enum Failure: Error {
        /// The user dismissed the system security-key sheet.
        case canceled
        /// The authorization returned an unexpected credential type.
        case noAssertion
        /// The system reported an error performing the assertion.
        case system(String)
    }

    private var continuation: CheckedContinuation<SecurityKeyAssertion, Error>?

    /// Presents the system security-key prompt and returns the assertion the
    /// key produced. Throws ``Failure/canceled`` if the user backs out.
    func assert(challenge: SecurityKeyChallenge) async throws -> SecurityKeyAssertion {
        try await withCheckedThrowingContinuation { continuation in
            self.continuation = continuation
            let provider = ASAuthorizationSecurityKeyPublicKeyCredentialProvider(
                relyingPartyIdentifier: challenge.relyingPartyIdentifier
            )
            let request = provider.createCredentialAssertionRequest(challenge: challenge.challenge)
            request.allowedCredentials = challenge.allowedCredentialIDs.map {
                ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor(
                    credentialID: $0,
                    transports: ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor.Transport.allSupported
                )
            }
            request.userVerificationPreference =
                ASAuthorizationPublicKeyCredentialUserVerificationPreference(rawValue: challenge.userVerification)

            let controller = ASAuthorizationController(authorizationRequests: [request])
            controller.delegate = self
            controller.presentationContextProvider = self
            controller.performRequests()
        }
    }

    private func finish(_ result: Result<SecurityKeyAssertion, Error>) {
        guard let continuation else { return }
        self.continuation = nil
        continuation.resume(with: result)
    }
}

extension SecurityKeyAuthenticator: ASAuthorizationControllerDelegate {
    func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithAuthorization authorization: ASAuthorization
    ) {
        guard let assertion = authorization.credential
            as? ASAuthorizationSecurityKeyPublicKeyCredentialAssertion else {
            finish(.failure(Failure.noAssertion))
            return
        }
        let userHandle = assertion.userID.isEmpty ? nil : assertion.userID
        finish(.success(SecurityKeyAssertion(
            credentialID: assertion.credentialID,
            authenticatorData: assertion.rawAuthenticatorData,
            clientDataJSON: assertion.rawClientDataJSON,
            signature: assertion.signature,
            userHandle: userHandle
        )))
    }

    func authorizationController(
        controller: ASAuthorizationController, didCompleteWithError error: Error
    ) {
        if let authError = error as? ASAuthorizationError, authError.code == .canceled {
            finish(.failure(Failure.canceled))
        } else {
            finish(.failure(Failure.system(error.localizedDescription)))
        }
    }
}

extension SecurityKeyAuthenticator: ASAuthorizationControllerPresentationContextProviding {
    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        #if os(macOS)
        return NSApplication.shared.keyWindow
            ?? NSApplication.shared.windows.first
            ?? ASPresentationAnchor()
        #else
        let scene = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .first { $0.activationState == .foregroundActive }
        return scene?.keyWindow
            ?? scene?.windows.first
            ?? scene.map { ASPresentationAnchor(windowScene: $0) }
            ?? ASPresentationAnchor()
        #endif
    }
}
