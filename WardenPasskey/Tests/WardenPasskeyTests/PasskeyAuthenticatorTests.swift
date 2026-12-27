import CryptoKit
import Foundation
import XCTest
@testable import WardenPasskey

final class PasskeyAuthenticatorTests: XCTestCase {
    private let rpId = "webauthn.io"

    func testBitwardenAAGUIDConstant() {
        XCTAssertEqual(
            PasskeyAuthenticator.bitwardenAAGUID.map { String(format: "%02x", $0) }.joined(),
            "d548826e79b4db40a3d811116f7e8349"
        )
    }

    func testMakeCredentialProducesRegistrationArtifacts() throws {
        let authn = try PasskeyAuthenticator()
        let userHandle = Data("user-123".utf8)

        let reg = try authn.makeCredential(rpId: rpId, userHandle: userHandle)

        // Random credential id defaults to 32 bytes.
        XCTAssertEqual(reg.credentialId.count, 32)

        // The stored key is importable and its public key matches the COSE key.
        let key = try P256Credential.importPKCS8(reg.privateKeyPKCS8)
        XCTAssertEqual(try COSEKey.es256(publicKey: key.publicKey), reg.publicKeyCOSE)

        // Registration authenticatorData has the AT flag plus UP/UV/BE/BS.
        let flags = [UInt8](reg.authenticatorData)[32]
        XCTAssertEqual(flags, 0x40 | 0x10 | 0x08 | 0x04 | 0x01)

        // base64url accessors round-trip.
        XCTAssertEqual(try Data(base64URLEncoded: reg.credentialIdBase64URL), reg.credentialId)
        XCTAssertEqual(try Data(base64URLEncoded: reg.privateKeyPKCS8Base64URL), reg.privateKeyPKCS8)
    }

    func testMakeCredentialHonoursExplicitCredentialId() throws {
        let authn = try PasskeyAuthenticator()
        let id = Data((0..<16).map { UInt8($0) })
        let reg = try authn.makeCredential(rpId: rpId, userHandle: Data(), credentialId: id)
        XCTAssertEqual(reg.credentialId, id)
    }

    func testAttestationObjectIsValidNoneFormat() throws {
        let authn = try PasskeyAuthenticator()
        let reg = try authn.makeCredential(rpId: rpId, userHandle: Data("u".utf8))

        let decoded = try CBORDecoder.decode(reg.attestationObject)
        XCTAssertEqual(decoded[textKey: "fmt"], .textString("none"))
        XCTAssertEqual(decoded[textKey: "attStmt"], .map([]))
        guard case .byteString(let authData)? = decoded[textKey: "authData"] else {
            return XCTFail("authData missing or wrong type")
        }
        XCTAssertEqual(authData, reg.authenticatorData)

        // The attested credential data inside authData carries the AAGUID,
        // credentialId, and a parseable COSE key.
        let bytes = [UInt8](authData)
        let attestedStart = 37
        XCTAssertEqual(Array(bytes[attestedStart..<attestedStart + 16]),
                       [UInt8](PasskeyAuthenticator.bitwardenAAGUID))
        let idLen = Int(bytes[attestedStart + 16]) << 8 | Int(bytes[attestedStart + 17])
        XCTAssertEqual(idLen, reg.credentialId.count)
        let coseStart = attestedStart + 18 + idLen
        let cose = try CBORDecoder.decode(authData.suffix(from: authData.startIndex + coseStart))
        XCTAssertEqual(cose[intKey: 1], .int(2))     // kty EC2
        XCTAssertEqual(cose[intKey: 3], .int(-7))    // alg ES256
    }

    func testAssertionSignatureVerifies() throws {
        // End-to-end: register, then assert, then verify the DER signature with
        // the registered public key — proves interop-correct signing.
        let authn = try PasskeyAuthenticator()
        let reg = try authn.makeCredential(rpId: rpId, userHandle: Data("u".utf8))
        let publicKey = try P256Credential.importPKCS8(reg.privateKeyPKCS8).publicKey

        let clientDataHash = Data(SHA256.hash(data: Data("clientDataJSON".utf8)))
        let result = try authn.assert(
            privateKeyPKCS8: reg.privateKeyPKCS8,
            rpId: rpId,
            clientDataHash: clientDataHash
        )

        // Assertion authenticatorData has no AT flag and is 37 bytes.
        XCTAssertEqual(result.authenticatorData.count, 37)
        XCTAssertEqual([UInt8](result.authenticatorData)[32] & 0x40, 0)

        // Signature is over authenticatorData ‖ clientDataHash, DER-encoded.
        let signed = result.authenticatorData + clientDataHash
        let sig = try P256.Signing.ECDSASignature(derRepresentation: result.signature)
        XCTAssertTrue(publicKey.isValidSignature(sig, for: signed))

        // A different message must not verify.
        XCTAssertFalse(publicKey.isValidSignature(sig, for: signed + Data([0x00])))
    }

    func testAssertRejectsBadClientDataHashLength() throws {
        let authn = try PasskeyAuthenticator()
        let reg = try authn.makeCredential(rpId: rpId, userHandle: Data())
        XCTAssertThrowsError(try authn.assert(
            privateKeyPKCS8: reg.privateKeyPKCS8,
            rpId: rpId,
            clientDataHash: Data(repeating: 0, count: 16)
        )) { error in
            XCTAssertEqual(error as? PasskeyError, .invalidInput(reason: "clientDataHash must be 32 bytes"))
        }
    }

    func testAssertRejectsMalformedPrivateKey() throws {
        let authn = try PasskeyAuthenticator()
        XCTAssertThrowsError(try authn.assert(
            privateKeyPKCS8: Data([0x00, 0x01, 0x02]),
            rpId: rpId,
            clientDataHash: Data(repeating: 0, count: 32)
        )) { error in
            guard case PasskeyError.invalidPrivateKey = error else {
                return XCTFail("expected invalidPrivateKey, got \(error)")
            }
        }
    }

    func testInitRejectsBadAAGUIDLength() {
        XCTAssertThrowsError(try PasskeyAuthenticator(aaguid: Data(repeating: 0, count: 8))) { error in
            XCTAssertEqual(error as? PasskeyError, .invalidAAGUIDLength(actual: 8))
        }
    }

    // MARK: - Ed25519

    func testEdDSARegistrationRoundTrip() throws {
        let authn = try PasskeyAuthenticator()
        let reg = try authn.makeCredential(
            algorithm: .edDSA,
            rpId: rpId,
            userHandle: Data()
        )

        // Ed25519 PKCS#8 is 48 bytes (16-byte prefix + 32-byte seed).
        XCTAssertEqual(reg.privateKeyPKCS8.count, 48)
        XCTAssertTrue(Ed25519Credential.isEd25519PKCS8(reg.privateKeyPKCS8))

        // The COSE key must be an OKP/EdDSA key.
        let decoded = try CBORDecoder.decode(reg.publicKeyCOSE)
        XCTAssertEqual(decoded[intKey: 1], .int(1))    // kty OKP
        XCTAssertEqual(decoded[intKey: 3], .int(-8))   // alg EdDSA
        XCTAssertEqual(decoded[intKey: -1], .int(6))   // crv Ed25519
    }

    func testEdDSAAssertionRoundTrip() throws {
        let authn = try PasskeyAuthenticator()
        let reg = try authn.makeCredential(
            algorithm: .edDSA,
            rpId: rpId,
            userHandle: Data()
        )
        let clientDataHash = Data(SHA256.hash(data: Data("{}".utf8)))

        let assertion = try authn.assert(
            privateKeyPKCS8: reg.privateKeyPKCS8,
            rpId: rpId,
            clientDataHash: clientDataHash
        )

        // Ed25519 signatures are 64 bytes raw (not DER-encoded).
        XCTAssertEqual(assertion.signature.count, 64)

        // Verify the signature against the registered public key.
        let privateKey = try Ed25519Credential.importPKCS8(reg.privateKeyPKCS8)
        let signed = assertion.authenticatorData + clientDataHash
        XCTAssertTrue(privateKey.publicKey.isValidSignature(assertion.signature, for: signed))
    }

    func testEs256RegistrationStillWorks() throws {
        // Regression: the default algorithm must remain ES256.
        let authn = try PasskeyAuthenticator()
        let reg = try authn.makeCredential(rpId: rpId, userHandle: Data())

        XCTAssertFalse(Ed25519Credential.isEd25519PKCS8(reg.privateKeyPKCS8))
        let decoded = try CBORDecoder.decode(reg.publicKeyCOSE)
        XCTAssertEqual(decoded[intKey: 1], .int(2))    // kty EC2
        XCTAssertEqual(decoded[intKey: 3], .int(-7))   // alg ES256
    }

    func testAssertAutoDetectsAlgorithm() throws {
        let authn = try PasskeyAuthenticator()
        let clientDataHash = Data(SHA256.hash(data: Data("{}".utf8)))

        // Ed25519 key → EdDSA assertion (64-byte signature).
        let edReg = try authn.makeCredential(algorithm: .edDSA, rpId: rpId, userHandle: Data())
        let edAssertion = try authn.assert(
            privateKeyPKCS8: edReg.privateKeyPKCS8, rpId: rpId, clientDataHash: clientDataHash
        )
        XCTAssertEqual(edAssertion.signature.count, 64)

        // P-256 key → ES256 assertion (DER-encoded, ~70-72 bytes).
        let p256Reg = try authn.makeCredential(algorithm: .es256, rpId: rpId, userHandle: Data())
        let p256Assertion = try authn.assert(
            privateKeyPKCS8: p256Reg.privateKeyPKCS8, rpId: rpId, clientDataHash: clientDataHash
        )
        XCTAssertNotEqual(p256Assertion.signature.count, 64)
        // DER-encoded ECDSA signatures start with 0x30 (SEQUENCE).
        XCTAssertEqual(p256Assertion.signature.first, 0x30)
    }
}
