import Foundation
import XCTest
@testable import WardenCrypto

final class SymmetricCryptoKeyTests: XCTestCase {
    private var userKey: SymmetricCryptoKey {
        get throws { try SymmetricCryptoKey(keyMaterial: TestVectors.userKey) }
    }

    // MARK: Key material handling

    func testInit64ByteKeySplitsEncAndMac() throws {
        let key = try userKey
        XCTAssertEqual(key.encryptionKey, Data(TestVectors.userKey.prefix(32)))
        XCTAssertEqual(key.macKey, Data(TestVectors.userKey.suffix(32)))
        XCTAssertEqual(key.keyMaterial, TestVectors.userKey)
    }

    func testInit32ByteKeyHasNoMacKey() throws {
        let key = try SymmetricCryptoKey(keyMaterial: Data(repeating: 5, count: 32))
        XCTAssertNil(key.macKey)
    }

    func testWithKeyMaterialYieldsFullBlobForBothKeyShapes() throws {
        try userKey.withKeyMaterial { material in
            XCTAssertEqual(material, TestVectors.userKey)
        }
        let legacy = Data(repeating: 5, count: 32)
        try SymmetricCryptoKey(keyMaterial: legacy).withKeyMaterial { material in
            XCTAssertEqual(material, legacy)
        }
    }

    func testInitRejectsOtherLengths() {
        assertThrowsCryptoError(
            .invalidKeyLength(actual: 63),
            try SymmetricCryptoKey(keyMaterial: Data(repeating: 5, count: 63))
        )
    }

    func testGenerateProducesDistinctAuthenticatedKeys() throws {
        let first = try SymmetricCryptoKey.generate()
        let second = try SymmetricCryptoKey.generate()
        XCTAssertNotNil(first.macKey)
        XCTAssertNotEqual(first, second)
    }

    // MARK: Fixture compatibility

    func testDecryptVaultItemFixture() throws {
        let item = try EncString(parsing: TestVectors.vaultItem)
        XCTAssertEqual(try userKey.decryptUTF8(item), TestVectors.vaultItemPlaintext)
    }

    func testEncryptWithFixtureIvReproducesFixture() throws {
        let fixture = try EncString(parsing: TestVectors.vaultItem)
        guard case let .aesCbc256Hmac(iv, _, _) = fixture else {
            return XCTFail("expected aesCbc256Hmac fixture")
        }
        let encrypted = try userKey.encrypt(Data(TestVectors.vaultItemPlaintext.utf8), iv: iv)
        XCTAssertEqual(encrypted.serialized, TestVectors.vaultItem)
    }

    func testEncryptDecryptRoundTripWithRandomIv() throws {
        let key = try SymmetricCryptoKey.generate()
        let plaintext = Data("round trip 🔐".utf8)
        let decrypted = try key.decrypt(key.encrypt(plaintext))
        XCTAssertEqual(decrypted, plaintext)
    }

    // MARK: Per-cipher key unwrap (Bitwarden "cipher key encryption")

    func testUnwrapKeyRoundTripsAWrappedCipherKey() throws {
        let userKey = try self.userKey
        // A per-cipher key, wrapped under the user key the way the server stores
        // it on a cipher-key-encrypted item.
        let cipherKey = try SymmetricCryptoKey.generate()
        let wrapped = try userKey.encrypt(cipherKey.keyMaterial)
        // Unwrapping recovers the exact per-cipher key…
        XCTAssertEqual(try userKey.unwrapKey(wrapped), cipherKey)
        // …and that key decrypts a field encrypted under it, which the user key
        // alone cannot (this is precisely why such items showed "unable to
        // decrypt" before per-cipher support).
        let field = try cipherKey.encrypt(Data("cipher-key field 🔑".utf8))
        XCTAssertEqual(try userKey.unwrapKey(wrapped).decryptUTF8(field), "cipher-key field 🔑")
        XCTAssertThrowsError(try userKey.decrypt(field))
    }

    func testUnwrapKeyRejectsMalformedKeyMaterial() throws {
        // A wrapped blob whose plaintext isn't a valid 32/64-byte key length.
        let bad = try userKey.encrypt(Data(repeating: 9, count: 20))
        assertThrowsCryptoError(.invalidKeyLength(actual: 20), try userKey.unwrapKey(bad))
    }

    // MARK: Tamper detection

    func testTamperedCiphertextFailsMacValidation() throws {
        guard case let .aesCbc256Hmac(iv, ciphertext, mac) = try EncString(parsing: TestVectors.vaultItem) else {
            return XCTFail("expected aesCbc256Hmac fixture")
        }
        var tampered = ciphertext
        tampered[0] ^= 0x01
        assertThrowsCryptoError(
            .macValidationFailed,
            try userKey.decrypt(.aesCbc256Hmac(iv: iv, ciphertext: tampered, mac: mac))
        )
    }

    func testTamperedMacFailsValidation() throws {
        guard case let .aesCbc256Hmac(iv, ciphertext, mac) = try EncString(parsing: TestVectors.vaultItem) else {
            return XCTFail("expected aesCbc256Hmac fixture")
        }
        var tampered = mac
        tampered[31] ^= 0x80
        assertThrowsCryptoError(
            .macValidationFailed,
            try userKey.decrypt(.aesCbc256Hmac(iv: iv, ciphertext: ciphertext, mac: tampered))
        )
    }

    // MARK: Key/EncString type mismatches

    func testAuthenticatedKeyRejectsUnauthenticatedEncString() throws {
        let legacy = try EncString(parsing: TestVectors.legacyProtectedUserKey)
        assertThrowsCryptoError(.keyTypeMismatch, try userKey.decrypt(legacy))
    }

    func testLegacyKeyRejectsAuthenticatedEncString() throws {
        let legacyKey = try SymmetricCryptoKey(keyMaterial: Data(repeating: 5, count: 32))
        let item = try EncString(parsing: TestVectors.vaultItem)
        assertThrowsCryptoError(.keyTypeMismatch, try legacyKey.decrypt(item))
    }

    func testLegacyKeyCannotEncrypt() throws {
        let legacyKey = try SymmetricCryptoKey(keyMaterial: Data(repeating: 5, count: 32))
        assertThrowsCryptoError(.keyTypeMismatch, try legacyKey.encrypt(Data([1])))
    }

    func testRsaEncStringIsRejected() throws {
        let rsa = try EncString(parsing: "4.\(Data(repeating: 7, count: 256).base64EncodedString())")
        assertThrowsCryptoError(.keyTypeMismatch, try userKey.decrypt(rsa))
    }

    func testType1DecryptIsUnsupported() throws {
        let iv = Data(repeating: 1, count: 16).base64EncodedString()
        let ct = Data(repeating: 2, count: 16).base64EncodedString()
        let mac = Data(repeating: 3, count: 32).base64EncodedString()
        let type1 = try EncString(parsing: "1.\(iv)|\(ct)|\(mac)")
        XCTAssertThrowsError(try userKey.decrypt(type1)) { error in
            guard case CryptoError.unsupportedOperation = error else {
                return XCTFail("expected unsupportedOperation, got \(error)")
            }
        }
    }
}
