import Foundation
import WardenAPI
import WardenCrypto
import XCTest

/// Decoding tests against JSON shapes captured from a live Vaultwarden
/// server (see scripts/setup_vaultwarden_fixtures.py).
final class ModelDecodingTests: XCTestCase {
    func testPreloginPbkdf2() throws {
        let json = #"{"kdf":0,"kdfIterations":600000,"kdfMemory":null,"kdfParallelism":null}"#
        let response = try JSONDecoder().decode(PreloginResponse.self, from: Data(json.utf8))
        XCTAssertEqual(try response.kdfConfiguration(), .pbkdf2(iterations: 600_000))
    }

    func testPreloginArgon2id() throws {
        let json = #"{"kdf":1,"kdfIterations":3,"kdfMemory":16,"kdfParallelism":4}"#
        let response = try JSONDecoder().decode(PreloginResponse.self, from: Data(json.utf8))
        XCTAssertEqual(
            try response.kdfConfiguration(),
            .argon2id(iterations: 3, memoryMiB: 16, parallelism: 4)
        )
    }

    func testPreloginUnknownKdfThrows() throws {
        let json = #"{"kdf":9,"kdfIterations":1,"kdfMemory":null,"kdfParallelism":null}"#
        let response = try JSONDecoder().decode(PreloginResponse.self, from: Data(json.utf8))
        XCTAssertThrowsError(try response.kdfConfiguration())
    }

    // MARK: KDF downgrade defense

    private func assertInsecureKdf(_ json: String, file: StaticString = #filePath, line: UInt = #line) throws {
        let response = try JSONDecoder().decode(PreloginResponse.self, from: Data(json.utf8))
        XCTAssertThrowsError(try response.kdfConfiguration(), file: file, line: line) { error in
            guard case WardenAPIError.insecureKdfParameters = error else {
                return XCTFail("expected insecureKdfParameters, got \(error)", file: file, line: line)
            }
        }
    }

    func testRejectsPbkdf2IterationDowngrade() throws {
        // A hostile/MITM server offering weak iterations must be refused, not
        // run. Prelogin is unauthenticated, so the floor is 100,000
        // (Bitwarden's pre-2023 client default), not the legacy 5,000.
        try assertInsecureKdf(#"{"kdf":0,"kdfIterations":1,"kdfMemory":null,"kdfParallelism":null}"#)
        try assertInsecureKdf(#"{"kdf":0,"kdfIterations":5000,"kdfMemory":null,"kdfParallelism":null}"#)
        try assertInsecureKdf(#"{"kdf":0,"kdfIterations":99999,"kdfMemory":null,"kdfParallelism":null}"#)
    }

    func testAcceptsPbkdf2FloorBoundary() throws {
        // 100,000 was the client default from 2018-2023; legacy accounts at
        // exactly the floor must still log in.
        let response = try JSONDecoder().decode(PreloginResponse.self, from: Data(
            #"{"kdf":0,"kdfIterations":100000,"kdfMemory":null,"kdfParallelism":null}"#.utf8))
        XCTAssertEqual(try response.kdfConfiguration(), .pbkdf2(iterations: 100_000))
    }

    func testRejectsAbsurdPbkdf2Iterations() throws {
        try assertInsecureKdf(#"{"kdf":0,"kdfIterations":4000000000,"kdfMemory":null,"kdfParallelism":null}"#)
    }

    func testRejectsArgon2ParameterDowngradeAndBlowup() throws {
        try assertInsecureKdf(#"{"kdf":1,"kdfIterations":1,"kdfMemory":64,"kdfParallelism":4}"#)   // too few iterations
        try assertInsecureKdf(#"{"kdf":1,"kdfIterations":3,"kdfMemory":8,"kdfParallelism":4}"#)    // too little memory
        try assertInsecureKdf(#"{"kdf":1,"kdfIterations":3,"kdfMemory":4194303,"kdfParallelism":4}"#) // absurd memory
        try assertInsecureKdf(#"{"kdf":1,"kdfIterations":3,"kdfMemory":64,"kdfParallelism":99}"#)  // too much parallelism
    }

    func testAcceptsBitwardenDefaults() throws {
        // Real cloud defaults must still pass.
        let pbkdf2 = try JSONDecoder().decode(PreloginResponse.self, from: Data(
            #"{"kdf":0,"kdfIterations":600000,"kdfMemory":null,"kdfParallelism":null}"#.utf8))
        XCTAssertEqual(try pbkdf2.kdfConfiguration(), .pbkdf2(iterations: 600_000))
        let argon2 = try JSONDecoder().decode(PreloginResponse.self, from: Data(
            #"{"kdf":1,"kdfIterations":3,"kdfMemory":64,"kdfParallelism":4}"#.utf8))
        XCTAssertEqual(try argon2.kdfConfiguration(), .argon2id(iterations: 3, memoryMiB: 64, parallelism: 4))
    }

    func testDecodesRepromptAndUriMatch() throws {
        let json = #"""
        {"id":"c1","type":1,"name":"2.a|b|c","reprompt":1,"organizationId":"org-1",
         "login":{"username":null,"password":null,"totp":null,
                  "uris":[{"uri":"2.r|r|r","match":5}]},
         "favorite":false}
        """#
        let cipher = try JSONDecoder().decode(Cipher.self, from: Data(json.utf8))
        XCTAssertEqual(cipher.reprompt, 1)
        XCTAssertEqual(cipher.organizationId, "org-1")
        XCTAssertEqual(cipher.login?.uris?.first?.match, 5) // "never"
    }

    func testDecodesSshKeyCipher() throws {
        // Cipher type 5 with an `sshKey` object (EncString fields), as
        // Vaultwarden serves an SSH-key item.
        let json = #"""
        {"id":"ssh1","type":5,"name":"2.n|n|n","favorite":false,
         "sshKey":{"privateKey":"2.pk|pk|pk","publicKey":"2.pub|pub|pub",
                   "keyFingerprint":"2.fp|fp|fp"}}
        """#
        let cipher = try JSONDecoder().decode(Cipher.self, from: Data(json.utf8))
        XCTAssertEqual(cipher.cipherType, .sshKey)
        XCTAssertEqual(cipher.sshKey?.privateKey, "2.pk|pk|pk")
        XCTAssertEqual(cipher.sshKey?.publicKey, "2.pub|pub|pub")
        XCTAssertEqual(cipher.sshKey?.keyFingerprint, "2.fp|fp|fp")
    }

    func testNonSshCipherHasNilSshKey() throws {
        let json = #"{"id":"c1","type":1,"name":"2.a|b|c","favorite":false}"#
        let cipher = try JSONDecoder().decode(Cipher.self, from: Data(json.utf8))
        XCTAssertNil(cipher.sshKey)
    }

    func testIdentityTokenResponse() throws {
        let json = #"""
        {"access_token":"tok","expires_in":7200,"token_type":"Bearer","refresh_token":"ref",
         "Key":"2.aa|bb|cc","PrivateKey":"2.dd|ee|ff","Kdf":0,"KdfIterations":600000,
         "ForcePasswordReset":false,"ResetMasterPassword":false,"scope":"api offline_access"}
        """#
        let response = try JSONDecoder().decode(IdentityTokenResponse.self, from: Data(json.utf8))
        XCTAssertEqual(response.accessToken, "tok")
        XCTAssertEqual(response.tokenType, "Bearer")
        XCTAssertEqual(response.refreshToken, "ref")
        XCTAssertEqual(response.key, "2.aa|bb|cc")
        XCTAssertEqual(response.privateKey, "2.dd|ee|ff")
    }

    func testSyncResponse() throws {
        let json = #"""
        {"object":"sync",
         "profile":{"id":"u1","email":"user@example.com","name":"user","key":"2.k|k|k","privateKey":"2.p|p|p","object":"profile"},
         "folders":[{"id":"f1","name":"2.n|n|n","revisionDate":"2026-07-04T00:00:00Z","object":"folder"}],
         "ciphers":[
            {"id":"c1","type":1,"name":"2.a|b|c","notes":null,
             "login":{"username":"2.u|u|u","password":"2.w|w|w","totp":null,"uri":"2.r|r|r","uris":[{"uri":"2.r|r|r","match":null}]},
             "favorite":false,"folderId":null,"revisionDate":"2026-07-04T00:00:00Z","edit":true,"object":"cipherDetails"},
            {"id":"c2","type":2,"name":"2.s|s|s","notes":"2.t|t|t","login":null,"favorite":true,"folderId":"f1"}
         ],
         "collections":[],"domains":null,"policies":[],"sends":[]}
        """#
        let response = try JSONDecoder().decode(SyncResponse.self, from: Data(json.utf8))
        XCTAssertEqual(response.profile.email, "user@example.com")
        XCTAssertEqual(response.folders.count, 1)
        XCTAssertEqual(response.ciphers.count, 2)

        let loginCipher = response.ciphers[0]
        XCTAssertEqual(loginCipher.cipherType, .login)
        XCTAssertEqual(loginCipher.login?.username, "2.u|u|u")
        XCTAssertEqual(loginCipher.login?.uris?.first?.uri, "2.r|r|r")

        let noteCipher = response.ciphers[1]
        XCTAssertEqual(noteCipher.cipherType, .secureNote)
        XCTAssertNil(noteCipher.login)
        XCTAssertEqual(noteCipher.folderId, "f1")
    }
}
