import CryptoKit
import Foundation
import WardenAPI
import XCTest

/// Unit coverage for the SSO protocol core: PKCE, the anti-CSRF `state`, the
/// authorize-URL construction, and redirect-callback parsing. The browser
/// ceremony and the live token exchange are exercised on the VM rig; everything
/// here is pure and deterministic.
final class SSOTests: XCTestCase {
    // MARK: PKCE

    func testPKCEChallengeIsBase64URLSHA256OfVerifier() {
        let pkce = PKCE(verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
        // RFC 7636 Appendix B's worked example.
        let expected = Data(SHA256.hash(data: Data(pkce.verifier.utf8)))
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        XCTAssertEqual(pkce.challenge, expected)
        XCTAssertEqual(pkce.method, "S256")
    }

    func testPKCEChallengeHasNoURLUnsafeOrPaddingCharacters() {
        for _ in 0..<50 {
            let pkce = PKCE.generate()
            XCTAssertFalse(pkce.challenge.contains("+"))
            XCTAssertFalse(pkce.challenge.contains("/"))
            XCTAssertFalse(pkce.challenge.contains("="))
            XCTAssertFalse(pkce.verifier.contains("="))
            // base64url of 32 bytes → 43 chars, no padding.
            XCTAssertEqual(pkce.verifier.count, 43)
        }
    }

    func testGeneratedPKCEIsUnique() {
        let a = PKCE.generate()
        let b = PKCE.generate()
        XCTAssertNotEqual(a.verifier, b.verifier)
        XCTAssertNotEqual(a.challenge, b.challenge)
    }

    func testLoginContextGeneratesDistinctStateAndPKCE() {
        let a = SSOLoginContext(redirectURI: "iwarden://sso-callback")
        let b = SSOLoginContext(redirectURI: "iwarden://sso-callback")
        XCTAssertNotEqual(a.state, b.state)
        XCTAssertNotEqual(a.pkce.verifier, b.pkce.verifier)
        XCTAssertFalse(a.state.contains("="))
        XCTAssertEqual(a.redirectURI, "iwarden://sso-callback")
    }

    // MARK: Authorize URL

    func testAuthorizeURLCarriesTheProtocolParameters() throws {
        let client = try WardenClient(environment: .selfHosted(validating: "https://vault.example.com"))
        let ctx = SSOLoginContext(
            pkce: PKCE(verifier: "verifier-fixture"),
            state: "state-fixture",
            redirectURI: "iwarden://sso-callback"
        )
        let url = try client.ssoAuthorizeURL(context: ctx, ssoIdentifier: "acme")
        let items = try XCTUnwrap(URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems)
        func value(_ name: String) -> String? { items.first { $0.name == name }?.value }

        XCTAssertEqual(url.absoluteString.hasPrefix("https://vault.example.com/identity/connect/authorize"), true)
        XCTAssertEqual(value("client_id"), "mobile")
        XCTAssertEqual(value("response_type"), "code")
        XCTAssertEqual(value("scope"), "api offline_access")
        XCTAssertEqual(value("state"), "state-fixture")
        XCTAssertEqual(value("code_challenge"), ctx.pkce.challenge)
        XCTAssertEqual(value("code_challenge_method"), "S256")
        XCTAssertEqual(value("redirect_uri"), "iwarden://sso-callback")
        XCTAssertEqual(value("domain_hint"), "acme")
    }

    func testAuthorizeURLDefaultsToEmptyIdentifier() throws {
        let client = try WardenClient(environment: .selfHosted(validating: "http://localhost:8888"))
        let ctx = SSOLoginContext(redirectURI: "iwarden://sso-callback")
        let url = try client.ssoAuthorizeURL(context: ctx)
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        XCTAssertEqual(items.first { $0.name == "domain_hint" }?.value, "")
    }

    // MARK: Redirect callback parsing

    func testCallbackExtractsCodeWhenStateMatches() throws {
        let url = URL(string: "iwarden://sso-callback?code=abc123&state=expected")!
        let code = try SSOCallback.authorizationCode(from: url, expectedState: "expected")
        XCTAssertEqual(code, "abc123")
    }

    func testCallbackRejectsStateMismatchBeforeReadingCode() {
        let url = URL(string: "iwarden://sso-callback?code=abc123&state=attacker")!
        XCTAssertThrowsError(try SSOCallback.authorizationCode(from: url, expectedState: "expected")) { error in
            guard case WardenAPIError.ssoStateMismatch = error else {
                return XCTFail("expected ssoStateMismatch, got \(error)")
            }
        }
    }

    func testCallbackSurfacesOIDCError() {
        let url = URL(string: "iwarden://sso-callback?error=access_denied&error_description=User%20cancelled&state=expected")!
        XCTAssertThrowsError(try SSOCallback.authorizationCode(from: url, expectedState: "expected")) { error in
            guard case let WardenAPIError.ssoAuthorizationFailed(err, description) = error else {
                return XCTFail("expected ssoAuthorizationFailed, got \(error)")
            }
            XCTAssertEqual(err, "access_denied")
            XCTAssertEqual(description, "User cancelled")
        }
    }

    func testCallbackErrorStillRequiresMatchingState() {
        // A mismatched state must win even over an error param — the callback
        // isn't ours to interpret at all until the CSRF binding holds.
        let url = URL(string: "iwarden://sso-callback?error=access_denied&state=attacker")!
        XCTAssertThrowsError(try SSOCallback.authorizationCode(from: url, expectedState: "expected")) { error in
            guard case WardenAPIError.ssoStateMismatch = error else {
                return XCTFail("expected ssoStateMismatch, got \(error)")
            }
        }
    }

    func testCallbackRejectsMissingCode() {
        let url = URL(string: "iwarden://sso-callback?state=expected")!
        XCTAssertThrowsError(try SSOCallback.authorizationCode(from: url, expectedState: "expected")) { error in
            guard case WardenAPIError.invalidServerResponse = error else {
                return XCTFail("expected invalidServerResponse, got \(error)")
            }
        }
    }
}
