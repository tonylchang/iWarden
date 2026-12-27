import CryptoKit
import Foundation
import XCTest
@testable import WardenPasskey

final class P256CredentialTests: XCTestCase {
    func testPKCS8RoundTripPreservesKeyAndSignature() throws {
        let original = P256Credential.generate()
        let pkcs8 = P256Credential.exportPKCS8(original)

        let imported = try P256Credential.importPKCS8(pkcs8)

        // Same private scalar and same public key.
        XCTAssertEqual(imported.rawRepresentation, original.rawRepresentation)
        XCTAssertEqual(imported.publicKey.rawRepresentation, original.publicKey.rawRepresentation)

        // A signature from the imported key verifies under the original public
        // key (and vice versa).
        let message = Data("round-trip".utf8)
        let sig = try P256Credential.sign(message, with: imported)
        let ecdsaSig = try P256.Signing.ECDSASignature(derRepresentation: sig)
        XCTAssertTrue(original.publicKey.isValidSignature(ecdsaSig, for: message))
    }

    func testExportedBlobIsPKCS8() throws {
        // The PKCS#8 PrivateKeyInfo carries the id-ecPublicKey algorithm OID
        // (1.2.840.10045.2.1); bare SEC1 ECPrivateKey does not. Its presence
        // confirms derRepresentation is PKCS#8.
        let pkcs8 = P256Credential.exportPKCS8(P256Credential.generate())
        let ecPublicKeyOID: [UInt8] = [0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]
        let bytes = [UInt8](pkcs8)
        let found = (0...(bytes.count - ecPublicKeyOID.count)).contains { i in
            Array(bytes[i..<i + ecPublicKeyOID.count]) == ecPublicKeyOID
        }
        XCTAssertTrue(found, "derRepresentation should be PKCS#8 (id-ecPublicKey OID present)")
        // First byte is a SEQUENCE tag.
        XCTAssertEqual(bytes.first, 0x30)
    }

    func testImportBase64URL() throws {
        let key = P256Credential.generate()
        let b64url = P256Credential.exportPKCS8(key).base64URLEncodedString
        let imported = try P256Credential.importPKCS8(base64URL: b64url)
        XCTAssertEqual(imported.rawRepresentation, key.rawRepresentation)
    }

    func testRejectsMalformedPKCS8() {
        XCTAssertThrowsError(try P256Credential.importPKCS8(Data([0x30, 0x03, 0x01, 0x02, 0x03]))) { error in
            guard case PasskeyError.invalidPrivateKey = error else {
                return XCTFail("expected invalidPrivateKey, got \(error)")
            }
        }
    }

    func testRejectsEmptyInput() {
        XCTAssertThrowsError(try P256Credential.importPKCS8(Data())) { error in
            guard case PasskeyError.invalidPrivateKey = error else {
                return XCTFail("expected invalidPrivateKey, got \(error)")
            }
        }
    }

    func testRejectsBadBase64URL() {
        XCTAssertThrowsError(try P256Credential.importPKCS8(base64URL: "not valid base64!!")) { error in
            XCTAssertEqual(error as? PasskeyError, .invalidInput(reason: "not valid base64url"))
        }
    }
}
