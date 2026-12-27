import Foundation
import XCTest
@testable import WardenAPI

/// Independently assembled wire shapes from the official client's response
/// contracts. Public fixtures.
final class AccountKeyResponseTests: XCTestCase {
    private let modern: [String: Any] = ["publicKeyEncryptionKeyPair": [
        "publicKey": "Z2VuZXJhdGVkLXB1YmxpYy1rZXk=", "wrappedPrivateKey": "2.modern|fixture|key",
    ]]

    private func token(_ envelope: Any, field: String = "AccountKeys") throws -> IdentityTokenResponse {
        let body: [String: Any] = ["access_token": "generated-token", "token_type": "Bearer",
            "Key": "2.user|fixture|key", "PrivateKey": "2.stale|fixture|key", field: envelope]
        return try JSONDecoder().decode(IdentityTokenResponse.self, from: JSONSerialization.data(withJSONObject: body))
    }

    private func profile(_ envelope: Any, field: String = "accountKeys") throws -> Profile {
        let body: [String: Any] = ["id": "generated", "email": "generated@example.test",
            "privateKey": "2.stale|fixture|key", field: envelope]
        return try JSONDecoder().decode(Profile.self, from: JSONSerialization.data(withJSONObject: body))
    }

    func testStructuredPrivateKeyIsAuthoritativeForLoginAndProfile() throws {
        for field in ["AccountKeys", "accountKeys"] {
            XCTAssertEqual(try token(modern, field: field).privateKey, "2.modern|fixture|key")
            XCTAssertEqual(try profile(modern, field: field).privateKey, "2.modern|fixture|key")
        }
    }

    func testStructuredPrivateKeyDoesNotRequireDeprecatedPrivateKeyField() throws {
        let tokenData = try JSONSerialization.data(withJSONObject: ["access_token": "fixture", "token_type": "Bearer",
            "AccountKeys": modern])
        let profileData = try JSONSerialization.data(withJSONObject: ["id": "fixture", "email": "fixture@example.test",
            "accountKeys": modern])
        XCTAssertEqual(try JSONDecoder().decode(IdentityTokenResponse.self, from: tokenData).privateKey, "2.modern|fixture|key")
        XCTAssertEqual(try JSONDecoder().decode(Profile.self, from: profileData).privateKey, "2.modern|fixture|key")
    }

    func testMalformedModernKeysNeverFallBackToLegacyPrivateKey() throws {
        for malformed: Any in ["invalid", [:], ["publicKeyEncryptionKeyPair": [:]],
            ["publicKeyEncryptionKeyPair": ["publicKey": "fixture", "wrappedPrivateKey": ""]]] {
            XCTAssertThrowsError(try token(malformed))
            XCTAssertThrowsError(try profile(malformed))
        }
    }

    func testUnsupportedSigningAndSecurityStateCannotUseLegacyFallback() throws {
        for field in ["signatureKeyPair", "securityState"] {
            var envelope = modern
            envelope[field] = ["generated": "fixture"]
            XCTAssertThrowsError(try token(envelope)) { error in
                guard case WardenAPIError.unsupportedAccountEncryption = error else { return XCTFail("Wrong rejection") }
            }
            XCTAssertThrowsError(try profile(envelope)) { error in
                guard case WardenAPIError.unsupportedAccountEncryption = error else { return XCTFail("Wrong rejection") }
            }
        }
    }

    func testAbsentOrNullModernEnvelopeRetainsLegacyCompatibility() throws {
        XCTAssertEqual(try token(NSNull()).privateKey, "2.stale|fixture|key")
        XCTAssertEqual(try profile(NSNull()).privateKey, "2.stale|fixture|key")
        var envelope = modern
        envelope["signatureKeyPair"] = NSNull(); envelope["securityState"] = NSNull()
        XCTAssertEqual(try token(envelope).privateKey, "2.modern|fixture|key")
    }

    func testAmbiguousEnvelopeAliasesAreRejected() throws {
        let data = try JSONSerialization.data(withJSONObject: ["id": "generated", "email": "generated@example.test",
            "accountKeys": modern, "AccountKeys": modern])
        XCTAssertThrowsError(try JSONDecoder().decode(Profile.self, from: data))
    }
}
