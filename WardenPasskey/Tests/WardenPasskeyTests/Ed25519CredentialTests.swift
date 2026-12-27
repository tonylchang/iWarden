import CryptoKit
import Foundation
import XCTest
@testable import WardenPasskey

final class Ed25519CredentialTests: XCTestCase {
    func testGenerateExportImportRoundTrip() throws {
        let key = Ed25519Credential.generate()
        let der = Ed25519Credential.exportPKCS8(key)

        // 16-byte RFC 8410 prefix + 32-byte seed = 48 bytes.
        XCTAssertEqual(der.count, 48)

        let imported = try Ed25519Credential.importPKCS8(der)
        XCTAssertEqual(imported.rawRepresentation, key.rawRepresentation)
    }

    func testPKCS8PrefixMatchesRFC8410() {
        let key = Ed25519Credential.generate()
        let der = Ed25519Credential.exportPKCS8(key)
        let bytes = [UInt8](der)

        // SEQUENCE(46), INTEGER 0, SEQUENCE(5), OID 1.3.101.112,
        // OCTET STRING(34), OCTET STRING(32).
        XCTAssertEqual(bytes[0], 0x30)
        XCTAssertEqual(bytes[1], 0x2e)
        XCTAssertEqual(bytes[2], 0x02)
        XCTAssertEqual(bytes[3], 0x01)
        XCTAssertEqual(bytes[4], 0x00)
        XCTAssertEqual(bytes[5], 0x30)
        XCTAssertEqual(bytes[6], 0x05)
        XCTAssertEqual(bytes[7], 0x06)
        XCTAssertEqual(bytes[8], 0x03)
        // OID 1.3.101.112 → 2b 65 70
        XCTAssertEqual(bytes[9], 0x2b)
        XCTAssertEqual(bytes[10], 0x65)
        XCTAssertEqual(bytes[11], 0x70)
        XCTAssertEqual(bytes[12], 0x04)
        XCTAssertEqual(bytes[13], 0x22)
        XCTAssertEqual(bytes[14], 0x04)
        XCTAssertEqual(bytes[15], 0x20)
    }

    func testImportRejectsWrongLength() {
        XCTAssertThrowsError(try Ed25519Credential.importPKCS8(Data(repeating: 0, count: 32)))
        XCTAssertThrowsError(try Ed25519Credential.importPKCS8(Data(repeating: 0, count: 64)))
    }

    func testImportRejectsP256Key() throws {
        // A P-256 PKCS#8 key must not be importable as Ed25519 — different
        // algorithm OID and structure.
        let p256 = P256.Signing.PrivateKey()
        let p256DER = p256.derRepresentation
        XCTAssertThrowsError(try Ed25519Credential.importPKCS8(p256DER))
    }

    func testImportRejectsCorruptedPrefix() throws {
        let key = Ed25519Credential.generate()
        var der = Ed25519Credential.exportPKCS8(key)
        der[9] = 0xff // corrupt the OID
        XCTAssertThrowsError(try Ed25519Credential.importPKCS8(der))
    }

    func testSignProduces64ByteSignature() throws {
        let key = Ed25519Credential.generate()
        let message = Data("webauthn assertion".utf8)
        let signature = try Ed25519Credential.sign(message, with: key)

        XCTAssertEqual(signature.count, 64)
        XCTAssertTrue(key.publicKey.isValidSignature(signature, for: message))
    }

    func testIsEd25519PKCS8Detection() throws {
        let edKey = Ed25519Credential.generate()
        let edDER = Ed25519Credential.exportPKCS8(edKey)
        XCTAssertTrue(Ed25519Credential.isEd25519PKCS8(edDER))

        let p256Key = P256.Signing.PrivateKey()
        XCTAssertFalse(Ed25519Credential.isEd25519PKCS8(p256Key.derRepresentation))

        XCTAssertFalse(Ed25519Credential.isEd25519PKCS8(Data()))
        XCTAssertFalse(Ed25519Credential.isEd25519PKCS8(Data(repeating: 0, count: 48)))
    }

    func testBase64URLRoundTrip() throws {
        let key = Ed25519Credential.generate()
        let der = Ed25519Credential.exportPKCS8(key)
        let base64url = der.base64URLEncodedString
        let imported = try Ed25519Credential.importPKCS8(base64URL: base64url)
        XCTAssertEqual(imported.rawRepresentation, key.rawRepresentation)
    }

    func testAlgorithmDetection() throws {
        let edKey = Ed25519Credential.generate()
        let edDER = Ed25519Credential.exportPKCS8(edKey)
        XCTAssertEqual(PasskeyAlgorithm.detect(fromPKCS8: edDER), .edDSA)

        let p256Key = P256.Signing.PrivateKey()
        XCTAssertEqual(PasskeyAlgorithm.detect(fromPKCS8: p256Key.derRepresentation), .es256)
    }

    func testNegotiationHonorsPreferenceWhenOffered() {
        XCTAssertEqual(PasskeyAlgorithm.negotiate(preferred: .edDSA, offered: [-8, -7]), .edDSA)
        XCTAssertEqual(PasskeyAlgorithm.negotiate(preferred: .es256, offered: [-8, -7]), .es256)
    }

    func testNegotiationFallsBackToTheOtherSupportedAlgorithm() {
        // The platform may strip EdDSA: an Ed25519 preference then mints ES256.
        XCTAssertEqual(PasskeyAlgorithm.negotiate(preferred: .edDSA, offered: [-7]), .es256)
        XCTAssertEqual(PasskeyAlgorithm.negotiate(preferred: .es256, offered: [-8]), .edDSA)
        XCTAssertEqual(PasskeyAlgorithm.negotiate(preferred: .edDSA, offered: [-257, -7]), .es256)
    }

    func testNegotiationRefusesWhenNothingMintableIsOffered() {
        // Empty means "nothing we can mint", never "no constraint" (Round 2 C.4).
        XCTAssertNil(PasskeyAlgorithm.negotiate(preferred: .es256, offered: []))
        XCTAssertNil(PasskeyAlgorithm.negotiate(preferred: .edDSA, offered: [-257]))
    }

    func testCOSEIdentifiers() {
        XCTAssertEqual(PasskeyAlgorithm.es256.coseIdentifier, -7)
        XCTAssertEqual(PasskeyAlgorithm.edDSA.coseIdentifier, -8)
    }

    func testBitwardenMetadataValues() {
        XCTAssertEqual(PasskeyAlgorithm.es256.bitwardenKeyAlgorithm, "ECDSA")
        XCTAssertEqual(PasskeyAlgorithm.es256.bitwardenKeyCurve, "P-256")
        XCTAssertEqual(PasskeyAlgorithm.edDSA.bitwardenKeyAlgorithm, "EdDSA")
        XCTAssertEqual(PasskeyAlgorithm.edDSA.bitwardenKeyCurve, "Ed25519")
    }
}
