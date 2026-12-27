import Security
import XCTest
@testable import WardenCrypto

final class RsaPublicKeyTests: XCTestCase {
    /// A matched private/public pair: `RsaPrivateKey` from the PKCS#1 export
    /// (its `init(der:)` accepts bare PKCS#1) and `RsaPublicKey` from the
    /// derived SPKI — so encrypt-to-public round-trips through decrypt.
    private func makePair() throws -> (private: RsaPrivateKey, public: RsaPublicKey) {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
        ]
        var error: Unmanaged<CFError>?
        guard let sec = SecKeyCreateRandomKey(attributes as CFDictionary, &error),
              let pkcs1 = SecKeyCopyExternalRepresentation(sec, &error) as Data? else {
            throw XCTSkip("could not generate an RSA key on this host")
        }
        let priv = try RsaPrivateKey(der: pkcs1)
        let pub = try RsaPublicKey(spki: try priv.publicKeySPKI())
        return (priv, pub)
    }

    func testRoundTripSHA1() throws {
        let pair = try makePair()
        let payload = Data("emergency-access user key payload".utf8)
        let encrypted = try pair.public.encrypt(payload, using: .sha1)
        XCTAssertTrue(encrypted.serialized.hasPrefix("4."), "SHA-1 OAEP is Bitwarden EncString type 4")
        XCTAssertEqual(try pair.private.decrypt(encrypted), payload)
    }

    func testRoundTripSHA256() throws {
        let pair = try makePair()
        let payload = Data("another shared secret".utf8)
        let encrypted = try pair.public.encrypt(payload, using: .sha256)
        XCTAssertTrue(encrypted.serialized.hasPrefix("3."), "SHA-256 OAEP is Bitwarden EncString type 3")
        XCTAssertEqual(try pair.private.decrypt(encrypted), payload)
    }

    func testSharedSymmetricKeyRoundTrip() throws {
        // The emergency-access / org-invite use case: wrap a 64-byte user key.
        let pair = try makePair()
        let userKey = try SymmetricCryptoKey.generate()
        let wrapped = try pair.public.encrypt(userKey.keyMaterial, using: .sha1)
        let unwrapped = try pair.private.decryptSharedKey(wrapped)
        XCTAssertEqual(unwrapped.keyMaterial, userKey.keyMaterial)
    }

    func testEncryptionIsNondeterministic() throws {
        // OAEP randomizes padding — two encryptions differ, both decrypt.
        let pair = try makePair()
        let payload = Data("repeat".utf8)
        let a = try pair.public.encrypt(payload)
        let b = try pair.public.encrypt(payload)
        XCTAssertNotEqual(a.serialized, b.serialized)
        XCTAssertEqual(try pair.private.decrypt(a), payload)
        XCTAssertEqual(try pair.private.decrypt(b), payload)
    }

    func testRejectsMalformedSPKI() {
        XCTAssertThrowsError(try RsaPublicKey(spki: Data([0x30, 0x00])))
        XCTAssertThrowsError(try RsaPublicKey(spki: Data("not der".utf8)))
    }

    func testPkcs1FromSPKIStripsEnvelope() throws {
        // The extracted inner key is a PKCS#1 RSAPublicKey (a DER SEQUENCE),
        // proving the SPKI envelope + BIT STRING padding were stripped.
        let pair = try makePair()
        let pkcs1 = try RsaPublicKey.pkcs1(fromSPKI: try pair.private.publicKeySPKI())
        XCTAssertFalse(pkcs1.isEmpty)
        XCTAssertEqual(pkcs1.first, 0x30, "PKCS#1 RSAPublicKey is a SEQUENCE")
    }
}
