import Security
import XCTest
@testable import WardenCrypto

final class FingerprintTests: XCTestCase {
    /// A 32-byte big-endian hash whose value is set by its trailing bytes.
    private func hash32(trailing: [UInt8]) -> Data {
        Data([UInt8](repeating: 0, count: 32 - trailing.count) + trailing)
    }

    func testBaseConversionSingleDigit() throws {
        let words = try Wordlist.effLarge()
        // number = 5 → words[5], then zeros.
        XCTAssertEqual(
            Fingerprint.hashPhrase(hash32(trailing: [5]), wordCount: 5),
            [words[5], words[0], words[0], words[0], words[0]]
        )
    }

    func testBaseConversionMultiDigit() throws {
        let words = try Wordlist.effLarge()
        // 7779 = 1·7776 + 3 → words[3], words[1], then zeros. (0x1E63 = 7779)
        XCTAssertEqual(
            Fingerprint.hashPhrase(hash32(trailing: [0x1E, 0x63]), wordCount: 5),
            [words[3], words[1], words[0], words[0], words[0]]
        )
    }

    func testPhraseIsDeterministicAndDrawnFromWordlist() throws {
        let words = Set(try Wordlist.effLarge())
        let spki = try Self.sampleSPKI()
        let uid = "a09726a0-9590-49d1-a352-abd8007a53b1"
        let first = Fingerprint.phrase(userId: uid, publicKeySPKI: spki)
        let second = Fingerprint.phrase(userId: uid, publicKeySPKI: spki)
        XCTAssertEqual(first, second, "same inputs → same phrase")
        XCTAssertEqual(first.count, 5)
        XCTAssertTrue(first.allSatisfy { words.contains($0) })
    }

    func testUserIdChangesPhrase() throws {
        let spki = try Self.sampleSPKI()
        XCTAssertNotEqual(
            Fingerprint.phrase(userId: "user-a", publicKeySPKI: spki),
            Fingerprint.phrase(userId: "user-b", publicKeySPKI: spki)
        )
    }

    func testSPKIWrapsPkcs1Exactly() {
        // Tiny fake RSAPublicKey body; validates the envelope byte-for-byte.
        let pkcs1 = Data([0x30, 0x03, 0x02, 0x01, 0x2A])
        let algId: [UInt8] = [0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00]
        let bitString: [UInt8] = [0x03, 0x06, 0x00, 0x30, 0x03, 0x02, 0x01, 0x2A] // 00 || pkcs1
        XCTAssertEqual(Array(RsaPrivateKey.spki(fromPkcs1: pkcs1)), [0x30, 0x17] + algId + bitString)
    }

    func testDerLengthShortAndLongForm() {
        XCTAssertEqual(Array(RsaPrivateKey.derLength(0x7F)), [0x7F])
        XCTAssertEqual(Array(RsaPrivateKey.derLength(0x80)), [0x81, 0x80])
        XCTAssertEqual(Array(RsaPrivateKey.derLength(0x0121)), [0x82, 0x01, 0x21])
    }

    /// A real (random) RSA public key in SPKI DER, for property tests that
    /// don't depend on the exact key bytes.
    private static func sampleSPKI() throws -> Data {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
        ]
        var error: Unmanaged<CFError>?
        guard let priv = SecKeyCreateRandomKey(attributes as CFDictionary, &error),
              let pub = SecKeyCopyPublicKey(priv),
              let pkcs1 = SecKeyCopyExternalRepresentation(pub, &error) as Data? else {
            throw XCTSkip("could not generate an RSA key on this host")
        }
        return RsaPrivateKey.spki(fromPkcs1: pkcs1)
    }
}
