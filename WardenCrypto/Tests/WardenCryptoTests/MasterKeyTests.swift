import Foundation
import WardenCrypto
import XCTest

final class MasterKeyTests: XCTestCase {
    func testExplicitSaltIsNotNormalized() throws {
        let key = try MasterKey.derive(masterPassword: "fixture password", salt: "  MiXeD-Salt+/  ", kdf: .pbkdf2(iterations: 1000))
        // Python hashlib.pbkdf2_hmac, independent of the Swift wrapper.
        XCTAssertEqual(key.keyMaterial.map { String(format: "%02x", $0) }.joined(),
            "a53f1306d4d0dddf4ad552d2d0645a11f25edc2197d4b5c1e48d2555b076210e")
    }
    private func deriveScenarioKey() throws -> MasterKey {
        try MasterKey.derive(
            masterPassword: TestVectors.password,
            email: TestVectors.email,
            kdf: .pbkdf2(iterations: TestVectors.iterations)
        )
    }

    func testDeriveMasterKey() throws {
        XCTAssertEqual(try deriveScenarioKey().keyMaterial, TestVectors.masterKey)
    }

    func testEmailIsNormalizedBeforeSalting() throws {
        let denormalized = try MasterKey.derive(
            masterPassword: TestVectors.password,
            email: "  User@Example.COM \n",
            kdf: .pbkdf2(iterations: TestVectors.iterations)
        )
        XCTAssertEqual(denormalized.keyMaterial, TestVectors.masterKey)
    }

    func testAuthorizationHashes() throws {
        let masterKey = try deriveScenarioKey()
        XCTAssertEqual(
            try masterKey.serverAuthorizationHash(masterPassword: TestVectors.password),
            TestVectors.serverAuthorizationHash
        )
        XCTAssertEqual(
            try masterKey.localAuthorizationHash(masterPassword: TestVectors.password),
            TestVectors.localAuthorizationHash
        )
    }

    func testStretchedKeyMatchesHkdfExpand() throws {
        let stretched = try deriveScenarioKey().stretched()
        XCTAssertEqual(stretched.encryptionKey, TestVectors.stretchedEncKey)
        XCTAssertEqual(stretched.macKey, TestVectors.stretchedMacKey)
    }

    func testDecryptUserKey() throws {
        let masterKey = try deriveScenarioKey()
        let userKey = try masterKey.decryptUserKey(EncString(parsing: TestVectors.protectedUserKey))
        XCTAssertEqual(userKey.keyMaterial, TestVectors.userKey)
    }

    func testDecryptLegacyUserKey() throws {
        let masterKey = try deriveScenarioKey()
        let userKey = try masterKey.decryptUserKey(EncString(parsing: TestVectors.legacyProtectedUserKey))
        XCTAssertEqual(userKey.keyMaterial, TestVectors.userKey)
    }

    func testDecryptUserKeyRejectsRsaEncString() throws {
        let masterKey = try MasterKey(keyMaterial: TestVectors.masterKey)
        let rsa = try EncString(parsing: "4.\(Data(repeating: 7, count: 256).base64EncodedString())")
        assertThrowsCryptoError(.keyTypeMismatch, try masterKey.decryptUserKey(rsa))
    }

    /// The full Argon2id account flow: derive (salt = SHA-256 of the
    /// normalized email, MiB converted to KiB), authorize, unwrap.
    func testArgon2idScenario() throws {
        let masterKey = try MasterKey.derive(
            masterPassword: TestVectors.password,
            email: "  User@Example.COM ",
            kdf: .argon2id(iterations: 3, memoryMiB: 1, parallelism: 4)
        )
        XCTAssertEqual(masterKey.keyMaterial, TestVectors.argon2MasterKey)
        XCTAssertEqual(
            try masterKey.serverAuthorizationHash(masterPassword: TestVectors.password),
            TestVectors.argon2ServerAuthorizationHash
        )
        let userKey = try masterKey.decryptUserKey(EncString(parsing: TestVectors.argon2ProtectedUserKey))
        XCTAssertEqual(userKey.keyMaterial, TestVectors.userKey)
    }

    func testRejectsZeroIterations() {
        assertThrowsCryptoError(
            .invalidKdfParameters(reason: "PBKDF2 iterations must be >= 1"),
            try MasterKey.derive(masterPassword: "x", email: "y@z.com", kdf: .pbkdf2(iterations: 0))
        )
    }

    func testEncryptUserKeyRoundTripsThroughDecrypt() throws {
        let masterKey = try MasterKey.derive(
            masterPassword: "correct horse battery staple", email: "user@example.com",
            kdf: .pbkdf2(iterations: 100_000)
        )
        let userKey = try SymmetricCryptoKey.generate()
        let protected = try masterKey.encryptUserKey(userKey)
        // Current wrapping is type-2 (stretched master key).
        guard case .aesCbc256Hmac = protected else { return XCTFail("expected a type-2 protected key") }
        XCTAssertEqual(try masterKey.decryptUserKey(protected), userKey)
    }
}
