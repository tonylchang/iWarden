import Foundation
import WardenAPI
import XCTest

/// The FIDO2/WebAuthn 2FA challenge parser (provider 7) and the assertion
/// token formatter Bitwarden/Vaultwarden expect back.
final class SecurityKey2FATests: XCTestCase {
    /// Parses the flattened options shape Bitwarden's clients consume.
    func testParsesFlattenedChallenge() throws {
        // "hello" and a one-byte credential id, base64url-encoded.
        let blob: [String: Any] = [
            "challenge": "aGVsbG8",
            "rpId": "vault.example.com",
            "userVerification": "required",
            "allowCredentials": [["type": "public-key", "id": "AQ"]],
            "status": "ok",
        ]
        let challenge = try XCTUnwrap(SecurityKeyChallenge(providerBlob: blob))
        XCTAssertEqual(challenge.challenge, Data("hello".utf8))
        XCTAssertEqual(challenge.relyingPartyIdentifier, "vault.example.com")
        XCTAssertEqual(challenge.userVerification, "required")
        XCTAssertEqual(challenge.allowedCredentialIDs, [Data([0x01])])
    }

    /// Tolerates options nested under `publicKey`, `rp.id`, and a missing UV
    /// (defaults to discouraged), and no allowCredentials.
    func testParsesNestedChallengeWithDefaults() throws {
        let blob: [String: Any] = [
            "publicKey": [
                "challenge": "aGVsbG8",
                "rp": ["id": "bitwarden.com", "name": "Bitwarden"],
            ],
        ]
        let challenge = try XCTUnwrap(SecurityKeyChallenge(providerBlob: blob))
        XCTAssertEqual(challenge.relyingPartyIdentifier, "bitwarden.com")
        XCTAssertEqual(challenge.userVerification, "discouraged")
        XCTAssertTrue(challenge.allowedCredentialIDs.isEmpty)
    }

    /// A blob without a challenge or rp id is not a usable security-key
    /// challenge.
    func testRejectsUnusableBlob() {
        XCTAssertNil(SecurityKeyChallenge(providerBlob: ["status": "ok"]))
        XCTAssertNil(SecurityKeyChallenge(providerBlob: NSNull()))
        XCTAssertNil(SecurityKeyChallenge(providerBlob: ["challenge": "aGVsbG8"])) // no rpId
    }

    /// The submitted token is a WebAuthn PublicKeyCredential with base64url
    /// (unpadded) byte fields and the standard `clientDataJSON` casing.
    func testFormatsAssertionToken() throws {
        let assertion = SecurityKeyAssertion(
            credentialID: Data([0x01, 0x02]),
            authenticatorData: Data([0xAA]),
            clientDataJSON: Data("{}".utf8),
            signature: Data([0xBB, 0xCC]),
            userHandle: Data([0xDD])
        )
        let json = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(assertion.twoFactorToken().utf8)) as? [String: Any]
        )
        XCTAssertEqual(json["type"] as? String, "public-key")
        XCTAssertEqual(json["id"] as? String, "AQI")   // base64url of 0x01 0x02, unpadded
        XCTAssertEqual(json["rawId"] as? String, "AQI")
        XCTAssertNotNil(json["extensions"])
        let response = try XCTUnwrap(json["response"] as? [String: Any])
        XCTAssertEqual(response["authenticatorData"] as? String, "qg")   // 0xAA
        XCTAssertEqual(response["clientDataJSON"] as? String, "e30")     // "{}"
        XCTAssertEqual(response["signature"] as? String, "u8w")         // 0xBB 0xCC
        XCTAssertEqual(response["userHandle"] as? String, "3Q")         // 0xDD
    }

    /// A null user handle is omitted rather than sent as an empty string.
    func testOmitsAbsentUserHandle() throws {
        let assertion = SecurityKeyAssertion(
            credentialID: Data([0x01]), authenticatorData: Data([0x01]),
            clientDataJSON: Data([0x01]), signature: Data([0x01]), userHandle: nil
        )
        let json = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(assertion.twoFactorToken().utf8)) as? [String: Any]
        )
        let response = try XCTUnwrap(json["response"] as? [String: Any])
        XCTAssertNil(response["userHandle"])
    }
}
