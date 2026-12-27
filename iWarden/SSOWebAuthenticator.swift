import AuthenticationServices
import os

/// The client redirect the SSO flow comes back on. `scheme` is what
/// `ASWebAuthenticationSession` intercepts; `uri` is the full redirect sent as
/// the OAuth `redirect_uri`.
///
/// It is **`bitwarden://sso-callback`**, not an iWarden-specific scheme:
/// Vaultwarden's SSO **hardcodes** the client callback to `bitwarden://sso-callback`
/// (the official Bitwarden clients' scheme) and ignores whatever `redirect_uri`
/// the client sends — verified against the rig, where sending `iwarden://` still
/// produced a `bitwarden://sso-callback` redirect that the session couldn't
/// intercept ("address is invalid"). `ASWebAuthenticationSession` claims the
/// scheme only for the ceremony's duration (session-scoped, no Info.plist
/// registration needed), so it doesn't collide with a real Bitwarden install.
enum SSORedirect {
    static let scheme = "bitwarden"
    static let uri = "bitwarden://sso-callback"
}

/// Drives the OIDC authorization-code ceremony in the system browser via
/// `ASWebAuthenticationSession`. iWarden never embeds a web view: the IdP page
/// runs in the isolated system session, so the user's IdP credentials and
/// cookies never touch iWarden's process — the confidentiality-first choice.
///
/// The session opens the Vaultwarden authorize URL (which 307-redirects to the
/// real IdP), lets the user authenticate, and returns the final
/// `iwarden://sso-callback?code=…&state=…` the server redirects back to. The
/// caller validates `state` and exchanges the code.
@MainActor
final class SSOWebAuthenticator: NSObject {
    enum Failure: Error {
        /// The user dismissed the browser sheet.
        case canceled
        /// The session ended without a callback URL.
        case noCallback
        /// The system reported an error presenting the session.
        case system(String)
        /// The ceremony ran past its deadline without completing. A safety net:
        /// the callback only ever arrives on the `iwarden://` scheme or a user
        /// cancel, so if the IdP or Vaultwarden renders an *error page* instead
        /// of redirecting (e.g. an SSO session-binding failure), nothing would
        /// otherwise resume the flow — this bounds it so the app never hangs.
        case timedOut
    }

    private var session: ASWebAuthenticationSession?
    /// Set by the timeout task, read by the completion handler.
    /// ASWebAuthenticationSession invokes the completion **off the main actor**
    /// (on an XPC reply queue), so this must be a Sendable, thread-safe flag —
    /// reading main-actor-isolated state from that closure traps the isolation
    /// check (a real crash observed in Round 19).
    private let timedOut = OSAllocatedUnfairLock(initialState: false)

    /// Presents the browser session and returns the redirect URL the server
    /// sent the authorization code back on. Throws ``Failure/canceled`` if the
    /// user backs out, or ``Failure/timedOut`` if `timeout` elapses first
    /// (generous by default — SSO can involve a slow MFA step — but finite, so a
    /// stuck error page can't leave the app spinning forever).
    func authenticate(authorizeURL: URL, timeout: Duration = .seconds(300)) async throws -> URL {
        try Task.checkCancellation()
        let timedOut = self.timedOut
        // Unstructured Task in a @MainActor context runs on the main actor, so
        // the `session` touch below is safe; the lock write is thread-safe.
        let timeoutTask = Task { [weak self] in
            try? await Task.sleep(for: timeout)
            guard !Task.isCancelled else { return }
            timedOut.withLock { $0 = true }
            self?.session?.cancel() // fires the completion with .canceledLogin
        }
        defer { timeoutTask.cancel() }

        // The completion runs OFF the main actor (an XPC reply queue). It must
        // touch nothing main-actor-isolated — not `self`, not the isolated
        // `Failure` enum, not a `Task { @MainActor in }` set up from an
        // assumed-main context — or the runtime's executor check traps
        // (swift_task_checkIsolated), which crashed every SSO attempt through
        // Round 19. So the @Sendable (non-isolated) completion resumes with a
        // plain Sendable result, and `Failure` is built below, back on the main
        // actor when `authenticate` (a @MainActor method) resumes.
        let result: SSOCallbackResult = await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<SSOCallbackResult, Never>) in
                let onComplete: @Sendable (URL?, (any Error)?) -> Void = { callbackURL, error in
                    let wasTimeout = timedOut.withLock { $0 }
                    let canceled = (error as? ASWebAuthenticationSessionError)?.code == .canceledLogin
                    let result: SSOCallbackResult
                    if canceled {
                        result = wasTimeout ? .timedOut : .canceled
                    } else if let error {
                        result = .system(error.localizedDescription)
                    } else if let callbackURL {
                        result = .url(callbackURL)
                    } else {
                        result = .noCallback
                    }
                    continuation.resume(returning: result)
                }
                let session = ASWebAuthenticationSession(
                    url: authorizeURL,
                    callbackURLScheme: SSORedirect.scheme,
                    completionHandler: onComplete
                )
                session.presentationContextProvider = self
                // Don't reuse a prior IdP web session's cookies: each login starts a
                // fresh authentication, so a shared machine can't silently sign in
                // as the previous user, and no IdP session cookie lingers after.
                session.prefersEphemeralWebBrowserSession = true
                self.session = session
                if Task.isCancelled {
                    continuation.resume(returning: .canceled)
                } else if !session.start() {
                    continuation.resume(returning: .system("couldn't start the sign-in session"))
                }
            }
        } onCancel: {
            Task { @MainActor [weak self] in self?.session?.cancel() }
        }
        session = nil
        try Task.checkCancellation()

        // Back on the main actor: map the Sendable result to a throw/return.
        switch result {
        case .url(let url): return url
        case .canceled: throw Failure.canceled
        case .timedOut: throw Failure.timedOut
        case .system(let message): throw Failure.system(message)
        case .noCallback: throw Failure.noCallback
        }
    }
}

/// The Sendable, non-isolated summary of an `ASWebAuthenticationSession`
/// callback. Declared at file scope (not nested in the `@MainActor` class, which
/// would make it main-actor-isolated) so the off-main completion can build it
/// without any executor check. Mapped to ``SSOWebAuthenticator/Failure`` on the
/// main actor.
private enum SSOCallbackResult: Sendable {
    case url(URL)
    case canceled
    case timedOut
    case system(String)
    case noCallback
}

extension SSOWebAuthenticator: ASWebAuthenticationPresentationContextProviding {
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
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
