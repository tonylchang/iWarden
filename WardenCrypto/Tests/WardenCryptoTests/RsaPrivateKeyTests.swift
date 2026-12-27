import Foundation
import Security
import XCTest
@testable import WardenCrypto

final class RsaPrivateKeyTests: XCTestCase {
    /// A fresh RSA-2048 keypair: the PKCS#1 export plus a PKCS#8 wrapping
    /// built the way Bitwarden servers deliver it.
    private struct Fixture {
        let secKey: SecKey
        let pkcs1: Data
        let pkcs8: Data
    }

    private func makeFixture() throws -> Fixture {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
            kSecAttrIsPermanent as String: false,
        ]
        var error: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error),
              let pkcs1 = SecKeyCopyExternalRepresentation(secKey, &error) as Data? else {
            throw XCTSkip("could not generate an RSA key: \(String(describing: error))")
        }
        return Fixture(secKey: secKey, pkcs1: pkcs1, pkcs8: Self.pkcs8(wrapping: pkcs1))
    }

    /// Builds the PKCS#8 PrivateKeyInfo envelope around a PKCS#1 body —
    /// independent of the production parser, so the two check each other.
    private static func pkcs8(wrapping pkcs1: Data) -> Data {
        func lengthBytes(_ length: Int) -> Data {
            if length < 0x80 { return Data([UInt8(length)]) }
            var bytes = [UInt8]()
            var value = length
            while value > 0 {
                bytes.insert(UInt8(value & 0xFF), at: 0)
                value >>= 8
            }
            return Data([0x80 | UInt8(bytes.count)] + bytes)
        }
        func element(tag: UInt8, _ body: Data) -> Data {
            Data([tag]) + lengthBytes(body.count) + body
        }
        let algorithm = element(
            tag: 0x30,
            Data([0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00])
        )
        let body = element(tag: 0x02, Data([0x00])) + algorithm + element(tag: 0x04, pkcs1)
        return element(tag: 0x30, body)
    }

    private func rsaEncString(_ plaintext: Data, publicKey: SecKey, sha256: Bool) throws -> EncString {
        var error: Unmanaged<CFError>?
        let algorithm: SecKeyAlgorithm = sha256 ? .rsaEncryptionOAEPSHA256 : .rsaEncryptionOAEPSHA1
        guard let ciphertext = SecKeyCreateEncryptedData(publicKey, algorithm, plaintext as CFData, &error) as Data? else {
            throw CryptoError.encryptionFailed
        }
        return try EncString(parsing: "\(sha256 ? 3 : 4).\(ciphertext.base64EncodedString())")
    }

    // MARK: Round trips

    func testDecryptsOaepSha1AndSha256EncStrings() throws {
        let fixture = try makeFixture()
        let key = try RsaPrivateKey(der: fixture.pkcs8)
        let publicKey = try key.publicKey()
        let secret = Data("shared organization key material".utf8)

        for sha256 in [false, true] {
            let encString = try rsaEncString(secret, publicKey: publicKey, sha256: sha256)
            XCTAssertEqual(try key.decrypt(encString), secret)
        }
    }

    func testAcceptsBarePkcs1() throws {
        let fixture = try makeFixture()
        let key = try RsaPrivateKey(der: fixture.pkcs1)
        let encString = try rsaEncString(Data([1, 2, 3]), publicKey: try key.publicKey(), sha256: false)
        XCTAssertEqual(try key.decrypt(encString), Data([1, 2, 3]))
    }

    func testUnwrapsProtectedPrivateKeyAndSharedKey() throws {
        // The full Bitwarden chain: user key unwraps the PKCS#8 blob, and
        // the RSA key then unwraps a shared 64-byte symmetric key.
        let fixture = try makeFixture()
        let userKey = try SymmetricCryptoKey.generate()
        let protected = try userKey.encrypt(fixture.pkcs8)

        let key = try RsaPrivateKey(protectedPrivateKey: protected, userKey: userKey)
        let sharedKey = try SymmetricCryptoKey.generate()
        let encString = try rsaEncString(sharedKey.keyMaterial, publicKey: try key.publicKey(), sha256: false)
        XCTAssertEqual(try key.decryptSharedKey(encString), sharedKey)
    }

    func testWrongUserKeyFailsClosed() throws {
        let fixture = try makeFixture()
        let protected = try SymmetricCryptoKey.generate().encrypt(fixture.pkcs8)
        assertThrowsCryptoError(
            .macValidationFailed,
            try RsaPrivateKey(protectedPrivateKey: protected, userKey: SymmetricCryptoKey.generate())
        )
    }

    // MARK: Rejections

    func testRejectsMalformedDer() {
        XCTAssertThrowsError(try RsaPrivateKey(der: Data([0x30, 0x03, 0x01, 0x02, 0x03]))) { error in
            guard case CryptoError.invalidRsaKey = error else {
                return XCTFail("expected invalidRsaKey, got \(error)")
            }
        }
    }

    func testRejectsNonRsaPkcs8() throws {
        // An EC (id-ecPublicKey) algorithm identifier must not parse as RSA.
        let ecOID = Data([0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01])
        var body = Data([0x02, 0x01, 0x00])
        body += Data([0x30, UInt8(ecOID.count)]) + ecOID
        body += Data([0x04, 0x03, 0x01, 0x02, 0x03])
        let der = Data([0x30, UInt8(body.count)]) + body
        XCTAssertThrowsError(try RsaPrivateKey(der: der))
    }

    func testRejectsDeprecatedHmacTypesAndSymmetricPayloads() throws {
        let fixture = try makeFixture()
        let key = try RsaPrivateKey(der: fixture.pkcs8)

        let hmacVariant = try EncString(parsing: "5.\(Data([1]).base64EncodedString())|\(Data(repeating: 0, count: 32).base64EncodedString())")
        assertThrowsCryptoError(
            .unsupportedOperation("HMAC RSA EncStrings (types 5/6) are not supported"),
            try key.decrypt(hmacVariant)
        )

        let symmetric = try SymmetricCryptoKey.generate().encrypt(Data([1, 2, 3]))
        assertThrowsCryptoError(.keyTypeMismatch, try key.decrypt(symmetric))
    }

    func testDecryptionFailureIsNotAnOracle() throws {
        // Garbage ciphertext of the right length fails with a generic error.
        let fixture = try makeFixture()
        let key = try RsaPrivateKey(der: fixture.pkcs8)
        let garbage = try EncString(parsing: "4.\(Data(repeating: 0xAB, count: 256).base64EncodedString())")
        assertThrowsCryptoError(.decryptionFailed, try key.decrypt(garbage))
    }

    // MARK: Account-creation keypair generation

    func testGeneratedKeypairRoundTripsThroughPKCS8() throws {
        let generated = try RsaPrivateKey.generate()
        // Export the private key as PKCS#8, re-import it, and confirm the
        // public key (SPKI) is stable across the round trip.
        let pkcs8 = try generated.privateKeyPKCS8()
        let reimported = try RsaPrivateKey(der: pkcs8)
        XCTAssertEqual(try generated.publicKeySPKI(), try reimported.publicKeySPKI())
    }

    func testGeneratedKeypairEncryptDecryptRoundTrip() throws {
        let priv = try RsaPrivateKey.generate()
        // A peer encrypts a 64-byte payload (a symmetric key) to our public
        // key; we decrypt with the freshly generated private key.
        let pub = try RsaPublicKey(spki: try priv.publicKeySPKI())
        let secret = Data((0..<64).map { UInt8($0) })
        let enc = try pub.encrypt(secret, using: .sha1)
        XCTAssertEqual(try priv.decrypt(enc), secret)
    }

    func testPKCS8WrapIsInverseOfUnwrap() throws {
        let priv = try RsaPrivateKey.generate()
        let pkcs8 = try priv.privateKeyPKCS8()
        // pkcs1(fromPkcs8:) must recover exactly what pkcs8(fromPkcs1:) wrapped.
        let pkcs1 = try RsaPrivateKey.pkcs1(fromPkcs8: pkcs8)
        XCTAssertEqual(RsaPrivateKey.pkcs8(fromPkcs1: pkcs1), pkcs8)
    }

}
