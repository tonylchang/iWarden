import CryptoKit
import Foundation
import WardenCrypto
import WardenPasskey
import XCTest
@testable import WardenVault

final class PasskeyCredentialTests: XCTestCase {
    /// A stored passkey's assertion must produce a WebAuthn signature that
    /// verifies against the credential's public key over
    /// `authenticatorData ‖ clientDataHash` — the end-to-end proof that the
    /// extension's assertion path is correct.
    func testAssertionSignsAndVerifies() throws {
        // Register a passkey, then store its private key encrypted under a user
        // key (as the vault does with the `keyValue` EncString).
        let registration = try PasskeyAuthenticator().makeCredential(
            rpId: "example.com", userHandle: Data([1, 2, 3, 4])
        )
        let userKey = try SymmetricCryptoKey.generate()
        let encryptedKeyValue = try userKey
            .encrypt(Data(registration.privateKeyPKCS8Base64URL.utf8)).serialized

        let credential = PasskeyCredential(
            id: "c1", name: "Example", rpId: "example.com", userName: "alice",
            credentialId: registration.credentialId, userHandle: Data([1, 2, 3, 4]),
            encryptedKeyValue: encryptedKeyValue
        )

        let clientDataHash = Data(SHA256.hash(data: Data("a challenge".utf8)))
        let assertion = try credential.assertion(clientDataHash: clientDataHash, userKey: userKey)

        XCTAssertEqual(assertion.credentialId, registration.credentialId)
        XCTAssertEqual(assertion.userHandle, Data([1, 2, 3, 4]))
        XCTAssertEqual(assertion.relyingParty, "example.com")

        // Verify with the credential's real public key.
        let publicKey = try P256Credential.importPKCS8(registration.privateKeyPKCS8).publicKey
        let signature = try P256.Signing.ECDSASignature(derRepresentation: assertion.signature)
        let signedData = assertion.authenticatorData + clientDataHash
        XCTAssertTrue(publicKey.isValidSignature(signature, for: signedData))

        // authenticatorData begins with SHA-256(rpId).
        let rpIdHash = Data(SHA256.hash(data: Data("example.com".utf8)))
        XCTAssertEqual(assertion.authenticatorData.prefix(32), rpIdHash)
    }

    func testAssertionFailsWithWrongUserKey() throws {
        let registration = try PasskeyAuthenticator().makeCredential(
            rpId: "example.com", userHandle: Data([9])
        )
        let userKey = try SymmetricCryptoKey.generate()
        let encryptedKeyValue = try userKey
            .encrypt(Data(registration.privateKeyPKCS8Base64URL.utf8)).serialized
        let credential = PasskeyCredential(
            id: "c1", name: "Example", rpId: "example.com", userName: "a",
            credentialId: registration.credentialId, userHandle: Data([9]),
            encryptedKeyValue: encryptedKeyValue
        )

        let wrongKey = try SymmetricCryptoKey.generate()
        XCTAssertThrowsError(
            try credential.assertion(clientDataHash: Data(repeating: 0, count: 32), userKey: wrongKey)
        )
    }
}
