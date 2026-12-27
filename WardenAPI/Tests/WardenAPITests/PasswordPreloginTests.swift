import Foundation
import WardenCrypto
import WardenTestSupport
import XCTest
@testable import WardenAPI

private final class DiscoveryProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var responses: [String: (Int, Data)] = [:]
    nonisolated(unsafe) static var paths: [String] = []
    nonisolated(unsafe) static var requests: [URLRequest] = []
    nonisolated(unsafe) static var bodies: [String: Data] = [:]
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
        let path = request.url!.path
        Self.paths.append(path)
        Self.requests.append(request)
        if let data = request.httpBody { Self.bodies[path] = data }
        else if let stream = request.httpBodyStream {
            stream.open()
            defer { stream.close() }
            var data = Data()
            var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let count = stream.read(&buffer, maxLength: buffer.count)
                if count <= 0 { break }
                data.append(contentsOf: buffer.prefix(count))
            }
            Self.bodies[path] = data
        }
        let (status, body) = Self.responses[path] ?? (404, Data())
        client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: status,
            httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: body)
        client?.urlProtocolDidFinishLoading(self)
    }
}

final class PasswordPreloginTests: XCTestCase {
    private let modernPath = "/identity/accounts/prelogin/password"
    private let legacyPath = "/identity/accounts/prelogin"
    private let legacy = Data(#"{"kdf":0,"kdfIterations":100000}"#.utf8)
    private let modern = Data(#"{"kdfSettings":{"kdfType":0,"iterations":100000},"salt":"CaseSensitive+Salt="}"#.utf8)

    private func client(status: Int = 200, body: Data) -> WardenClient {
        DiscoveryProtocol.paths = []
        DiscoveryProtocol.requests = []
        DiscoveryProtocol.responses = [modernPath: (status, body), legacyPath: (200, legacy)]
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [DiscoveryProtocol.self]
        return WardenClient(environment: .selfHosted(URL(string: "https://discovery.test.invalid")!),
            session: URLSession(configuration: configuration))
    }

    func testModernAndLegacyBodiesAtPreferredEndpoint() async throws {
        for body in [modern, legacy] {
            let response = try await client(body: body).prelogin(email: "USER@test.invalid")
            XCTAssertEqual(try response.kdfConfiguration(), .pbkdf2(iterations: 100_000))
            XCTAssertEqual(DiscoveryProtocol.paths, [modernPath])
            XCTAssertEqual(response.derivationSalt(email: " USER@test.invalid "), body == modern ? "CaseSensitive+Salt=" : "user@test.invalid")
        }
    }

    func testOnlyMissingOrUnsupportedRoutesFallBack() async throws {
        for status in [404, 405] {
            _ = try await client(status: status, body: Data()).prelogin(email: "user@test.invalid")
            XCTAssertEqual(DiscoveryProtocol.paths, [modernPath, legacyPath])
        }
        for status in [400, 401, 403, 429, 500, 501] {
            do { _ = try await client(status: status, body: Data()).prelogin(email: "user@test.invalid"); XCTFail("must fail") }
            catch { XCTAssertEqual(DiscoveryProtocol.paths, [modernPath]) }
        }
    }

    func testMalformedModernSettingsNeverUseLegacyFields() async throws {
        for fields in [#"null"#, #"{}"#, #"{"kdfType":0,"iterations":-1}"#] {
            let body = Data((#"{"kdf":0,"kdfIterations":600000,"kdfSettings":DATA}"#
                .replacingOccurrences(of: "DATA", with: fields)).utf8)
            do { _ = try await client(body: body).prelogin(email: "u@test.invalid"); XCTFail("must reject") }
            catch { XCTAssertEqual(DiscoveryProtocol.paths, [modernPath]) }
        }
    }

    func testWeakModernSettingsStopBeforeCredentialsAreSent() async throws {
        let body = Data(#"{"kdf":0,"kdfIterations":600000,"kdfSettings":{"kdfType":0,"iterations":1}}"#.utf8)
        do {
            _ = try await client(body: body).loginWithMasterPassword(email: "u@test.invalid",
                masterPassword: "fixture", deviceIdentifier: "test")
            XCTFail("must reject unsafe KDF")
        } catch WardenAPIError.insecureKdfParameters {
            XCTAssertEqual(DiscoveryProtocol.paths, [modernPath])
        }
    }

    func testExplicitSaltControlsThePasswordGrantKey() async throws {
        let client = client(body: modern)
        let response = try JSONDecoder().decode(PreloginResponse.self, from: modern)
        let master = try response.deriveMasterKey(masterPassword: "fixture password", email: "u@test.invalid")
        let user = try SymmetricCryptoKey.generate()
        let token = try JSONSerialization.data(withJSONObject: ["access_token": "fixture", "token_type": "Bearer",
            "Key": try master.encryptUserKey(user).serialized])
        DiscoveryProtocol.responses["/identity/connect/token"] = (200, token)
        let result = try await client.loginWithMasterPassword(email: "u@test.invalid",
            masterPassword: "fixture password", deviceIdentifier: "test")
        XCTAssertEqual(result.userKey, user)
        XCTAssertEqual(result.prelogin.masterPasswordSalt, "CaseSensitive+Salt=")
    }

    func testModernArgon2AndNullSalt() async throws {
        let body = Data(#"{"kdfSettings":{"kdfType":1,"iterations":3,"memory":64,"parallelism":4},"salt":null}"#.utf8)
        let response = try await client(body: body).prelogin(email: " USER@test.invalid ")
        XCTAssertEqual(try response.kdfConfiguration(), .argon2id(iterations: 3, memoryMiB: 64, parallelism: 4))
        XCTAssertEqual(response.derivationSalt(email: " USER@test.invalid "), "user@test.invalid")
    }

    func testStrongerPinnedKdfStopsModernPasswordGrant() async throws {
        do {
            _ = try await client(body: modern).loginWithMasterPassword(email: "u@test.invalid",
                masterPassword: "fixture", deviceIdentifier: "test", pinnedKdf: .pbkdf2(iterations: 600_000))
            XCTFail("must reject downgrade")
        } catch WardenAPIError.insecureKdfParameters {
            XCTAssertEqual(DiscoveryProtocol.paths, [modernPath])
        }
    }

    func testCancelledDiscoveryDoesNotStartEitherRoute() async throws {
        let client = client(body: modern)
        let task = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await client.prelogin(email: "u@test.invalid")
        }
        do { _ = try await task.value; XCTFail("must cancel") }
        catch is CancellationError { XCTAssertTrue(DiscoveryProtocol.paths.isEmpty) }
    }

    func testSaltMustBeAValidNonemptyStringWhenPresent() throws {
        for salt in ["\"\"", "123"] {
            let body = Data((#"{"kdf":0,"kdfIterations":100000,"salt":DATA}"#.replacingOccurrences(of: "DATA", with: salt)).utf8)
            XCTAssertThrowsError(try JSONDecoder().decode(PreloginResponse.self, from: body))
        }
    }

    func testSsoDecryptsWithExplicitSalt() async throws {
        let client = client(body: modern)
        let prelogin = try JSONDecoder().decode(PreloginResponse.self, from: modern)
        let master = try prelogin.deriveMasterKey(masterPassword: "fixture", email: "u@test.invalid")
        let key = try SymmetricCryptoKey.generate()
        DiscoveryProtocol.responses["/identity/connect/token"] = (200, try JSONSerialization.data(withJSONObject: [
            "access_token": "fixture", "token_type": "Bearer", "Key": try master.encryptUserKey(key).serialized,
        ]))
        let result = try await client.loginWithSSO(authorizationCode: "code", codeVerifier: "verifier",
            redirectURI: "iwarden://fixture", email: "u@test.invalid", masterPassword: "fixture", deviceIdentifier: "test")
        XCTAssertEqual(result.userKey, key)
    }

    func testUnsupportedEncryptionRemainsActionableAcrossTokenAndProfileRequests() async throws {
        let client = client(body: modern)
        let body: [String: Any] = ["access_token": "fixture", "token_type": "Bearer",
            "id": "generated", "email": "generated@example.test", "Key": "legacy-fixture",
            "AccountKeys": ["signatureKeyPair": ["generated": "fixture"]]]
        let encoded = try JSONSerialization.data(withJSONObject: body)
        DiscoveryProtocol.responses["/identity/connect/token"] = (200, encoded)
        DiscoveryProtocol.responses["/api/accounts/profile"] = (200, encoded)
        for operation in 0..<4 {
            do {
                switch operation {
                case 0: _ = try await client.login(email: "generated@example.test", masterPasswordHash: "fixture", deviceIdentifier: "fixture")
                case 1: _ = try await client.refresh(refreshToken: "fixture")
                case 2: _ = try await client.exchangeAuthorizationCode(code: "fixture", codeVerifier: "fixture",
                    redirectURI: "iwarden://sso-callback", deviceIdentifier: "fixture")
                default: _ = try await client.profile(accessToken: "fixture")
                }
                XCTFail("Unsupported encryption was accepted")
            } catch WardenAPIError.unsupportedAccountEncryption {
                // Remains distinct from bad passwords, expired sessions and
                // malformed JSON, including the generic profile transport.
            }
        }
    }

    func testIndependentSplitDerivationForPasswordAndSso() async throws {
        let fixture = PasswordUnlockFixture.self
        for pascal in [false, true] {
            let client = client(body: try JSONSerialization.data(withJSONObject: fixture.authentication))
            let options: [String: Any] = pascal
                ? ["HasMasterPassword": true, "MasterPasswordUnlock": fixture.unlock(pascalCase: true)]
                : ["hasMasterPassword": true, "masterPasswordUnlock": fixture.unlock()]
            DiscoveryProtocol.responses["/identity/connect/token"] = (200, try JSONSerialization.data(withJSONObject: [
                "access_token": "fixture", "token_type": "Bearer", "Key": fixture.legacyWrappedUserKey,
                pascal ? "UserDecryptionOptions" : "userDecryptionOptions": options,
            ]))
            let login = try await client.loginWithMasterPassword(email: "fixture@example.test",
                masterPassword: fixture.password, deviceIdentifier: "fixture",
                pinnedKdf: .pbkdf2(iterations: 100000), pinnedUnlockKdf: .pbkdf2(iterations: 200000))
            XCTAssertEqual(login.userKey.keyMaterial, fixture.userKey)
            XCTAssertEqual(login.token.key, fixture.wrappedUserKey)
            XCTAssertEqual(login.prelogin.masterPasswordSalt, fixture.authenticationSalt)
            XCTAssertEqual(login.unlockParameters.masterPasswordSalt, fixture.unlockSalt)
            let body = String(decoding: try XCTUnwrap(DiscoveryProtocol.bodies["/identity/connect/token"]), as: UTF8.self)
            let form = try XCTUnwrap(URLComponents(string: "https://fixture.test/?" + body))
            XCTAssertEqual(form.queryItems?.first { $0.name == "password" }?.value, fixture.authenticationHash)
            let sso = try await client.loginWithSSO(authorizationCode: "fixture", codeVerifier: "fixture",
                redirectURI: "iwarden://fixture", email: "fixture@example.test", masterPassword: fixture.password,
                deviceIdentifier: "fixture", pinnedUnlockKdf: .pbkdf2(iterations: 200000))
            XCTAssertEqual(sso.userKey.keyMaterial, fixture.userKey)
            XCTAssertEqual(sso.unlockParameters, login.unlockParameters)
        }
    }

    func testModernUnlockKdfCannotDowngradeItsSeparatePin() async throws {
        let fixture = PasswordUnlockFixture.self
        let client = client(body: try JSONSerialization.data(withJSONObject: fixture.authentication))
        DiscoveryProtocol.responses["/identity/connect/token"] = (200, try JSONSerialization.data(withJSONObject: [
            "access_token": "fixture", "token_type": "Bearer",
            "UserDecryptionOptions": ["HasMasterPassword": true, "MasterPasswordUnlock": fixture.unlock()],
        ]))
        do {
            _ = try await client.loginWithMasterPassword(email: "fixture@example.test", masterPassword: fixture.password,
                deviceIdentifier: "fixture", pinnedKdf: .pbkdf2(iterations: 100000),
                pinnedUnlockKdf: .pbkdf2(iterations: 600000))
            XCTFail("Unlock KDF downgrade accepted")
        } catch WardenAPIError.insecureKdfParameters {}
    }

    func testMalformedUnlockMetadataNeverUsesValidLegacyKey() throws {
        let fixture = PasswordUnlockFixture.self
        var conflicting = fixture.unlock(); conflicting["masterKeyWrappedUserKey"] = fixture.legacyWrappedUserKey
        var weak = fixture.unlock(); weak["kdf"] = ["kdfType": 0, "iterations": 1]
        var missing = fixture.unlock(); missing.removeValue(forKey: "salt")
        var ambiguous = fixture.unlock(); ambiguous["Salt"] = fixture.unlockSalt
        for invalid: Any in ["not-an-object", [:], conflicting, weak, missing, ambiguous] {
            let body: [String: Any] = ["access_token": "fixture", "token_type": "Bearer", "Key": fixture.legacyWrappedUserKey,
                "UserDecryptionOptions": ["HasMasterPassword": true, "MasterPasswordUnlock": invalid]]
            XCTAssertThrowsError(try JSONDecoder().decode(IdentityTokenResponse.self,
                from: JSONSerialization.data(withJSONObject: body)))
        }
    }

    func testPasswordlessAccountDoesNotInterpretLegacyKeyAsPasswordWrapped() throws {
        let body: [String: Any] = ["access_token": "fixture", "token_type": "Bearer",
            "Key": PasswordUnlockFixture.legacyWrappedUserKey,
            "UserDecryptionOptions": ["HasMasterPassword": false, "KeyConnectorOption": ["fixture": true]]]
        XCTAssertThrowsError(try JSONDecoder().decode(IdentityTokenResponse.self,
            from: JSONSerialization.data(withJSONObject: body))) { error in
            guard case WardenAPIError.unsupportedAccountUnlock = error else { return XCTFail("Wrong rejection") }
        }
    }

    func testSyncUsesStructuredUnlockProofInsteadOfDeprecatedProfileKey() throws {
        let body: [String: Any] = ["profile": ["id": "fixture", "email": "fixture@example.test", "key": "stale"],
            "ciphers": [], "folders": [], "userDecryption": ["masterPasswordUnlock": PasswordUnlockFixture.unlock()]]
        let sync = try JSONDecoder().decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject: body))
        XCTAssertEqual(sync.protectedUserKey, PasswordUnlockFixture.wrappedUserKey)
        XCTAssertEqual(sync.masterPasswordUnlock?.parameters.masterPasswordSalt, PasswordUnlockFixture.unlockSalt)
    }
}

final class CurrentServerRequestTests: XCTestCase {
    private let verification = "/identity/accounts/register/send-verification-email"
    private let finish = "/identity/accounts/register/finish"
    private let legacyIdentity = "/identity/accounts/register"
    private let legacyAPI = "/api/accounts/register"
    private let registration = RegisterRequest(email: "fixture@test.invalid", name: "Fixture",
        masterPasswordHash: "fixture-hash", masterPasswordHint: nil, key: "fixture-encrypted-key",
        kdf: 0, kdfIterations: 600_000, kdfMemory: nil, kdfParallelism: nil,
        keys: .init(publicKey: "fixture-public", encryptedPrivateKey: "fixture-encrypted-private"))

    private func client(_ responses: [String: (Int, Data)]) -> WardenClient {
        DiscoveryProtocol.paths = []
        DiscoveryProtocol.requests = []
        DiscoveryProtocol.bodies = [:]
        DiscoveryProtocol.responses = responses
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [DiscoveryProtocol.self]
        return WardenClient(environment: .selfHosted(URL(string: "https://requests.test.invalid")!),
            session: URLSession(configuration: configuration))
    }

    private func body(_ path: String) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(DiscoveryProtocol.bodies[path])) as? [String: Any])
    }

    func testCurrentRegistrationPassesVerificationTokenToFinish() async throws {
        let client = client([verification: (200, Data(#""fixture-verification-token""#.utf8)), finish: (200, Data())])
        try await client.register(registration)
        XCTAssertEqual(DiscoveryProtocol.paths, [verification, finish])
        XCTAssertEqual(DiscoveryProtocol.requests[0].value(forHTTPHeaderField: "Accept"), "application/json")
        XCTAssertNil(try body(verification)["masterPasswordHash"])
        XCTAssertEqual(try body(finish)["emailVerificationToken"] as? String, "fixture-verification-token")
        XCTAssertEqual(try body(finish)["key"] as? String, registration.key)
    }

    func testMissingVerificationRouteSupportsBothLegacyRoutes() async throws {
        for identityStatus in [200, 404] {
            try await client([verification: (404, Data()), legacyIdentity: (identityStatus, Data()), legacyAPI: (200, Data())])
                .register(registration)
            XCTAssertEqual(DiscoveryProtocol.paths, identityStatus == 200 ? [verification, legacyIdentity] : [verification, legacyIdentity, legacyAPI])
            XCTAssertNil(try body(DiscoveryProtocol.paths.last!)["emailVerificationToken"])
        }
    }

    func testVerificationChallengesAndFailuresNeverRetryLegacyRegistration() async throws {
        for (status, data) in [(204, Data()), (200, Data()), (200, Data("{}".utf8)), (400, Data()), (429, Data()), (500, Data())] {
            do { try await client([verification: (status, data)]).register(registration); XCTFail("must reject") }
            catch { XCTAssertEqual(DiscoveryProtocol.paths, [verification]) }
        }
        do { try await client([verification: (204, Data())]).register(registration); XCTFail("must require verification") }
        catch WardenAPIError.registrationVerificationRequired {}
    }

    func testRejectedModernFinishNeverRetriesLegacyRegistration() async throws {
        do {
            try await client([verification: (200, Data(#""token""#.utf8)), finish: (404, Data())]).register(registration)
            XCTFail("must reject")
        } catch { XCTAssertEqual(DiscoveryProtocol.paths, [verification, finish]) }
    }

    func testEveryCipherWriteRoutesToTheAuthenticatedSubject() async throws {
        let response = Data(#"{"id":"cipher-1","type":1,"name":"encrypted"}"#.utf8)
        let paths = ["/api/ciphers", "/api/ciphers/cipher-1", "/api/ciphers/create", "/api/ciphers/cipher-1/share", "/api/ciphers/import"]
        let client = client(Dictionary(uniqueKeysWithValues: paths.map { ($0, (200, response)) }))
        let claims = Data(#"{"sub":"account-subject"}"#.utf8).base64EncodedString()
        let token = "header.\(claims).signature"
        var cipher = CipherWriteRequest(type: 1, name: "encrypted", favorite: false)
        cipher.organizationId = "organization-1"
        _ = try await client.createCipher(cipher, accessToken: token)
        _ = try await client.updateCipher(id: "cipher-1", cipher, accessToken: token)
        _ = try await client.createCipherInOrganization(cipher, collectionIds: ["collection-1"], accessToken: token)
        _ = try await client.shareCipher(id: "cipher-1", cipher, collectionIds: ["collection-1"], accessToken: token)
        try await client.importCiphers(.init(ciphers: [cipher], folders: [], folderRelationships: []), accessToken: token)
        for path in paths {
            let root = try body(path)
            let written = (root["cipher"] as? [String: Any]) ?? (root["ciphers"] as? [[String: Any]])?.first ?? root
            XCTAssertEqual(written["encryptedFor"] as? String, "account-subject", path)
            XCTAssertEqual(written["organizationId"] as? String, "organization-1", path)
        }
        XCTAssertTrue(DiscoveryProtocol.requests.allSatisfy { $0.value(forHTTPHeaderField: "Authorization") == "Bearer \(token)" })
    }

    func testExplicitRoutingIsPreservedAndOpaqueTokensRemainCompatible() async throws {
        let path = "/api/ciphers"
        let client = client([path: (200, Data(#"{"id":"cipher-1","type":1}"#.utf8))])
        var cipher = CipherWriteRequest(type: 1, name: "encrypted", favorite: false)
        cipher.encryptedFor = "explicit-subject"
        _ = try await client.createCipher(cipher, accessToken: "opaque-token")
        XCTAssertEqual(try body(path)["encryptedFor"] as? String, "explicit-subject")
        cipher.encryptedFor = nil
        for token in ["opaque-token", "header.invalid.signature", "header.e30.signature"] {
            _ = try await client.createCipher(cipher, accessToken: token)
            XCTAssertNil(try body(path)["encryptedFor"])
        }
    }

    func testCurrentSendAccessAndFileTokensStayScopedToRecipientRequests() async throws {
        let legacyAccess = "/api/sends/access/AAECAwQFBgcICQoLDA0ODw"
        let legacyFile = "/api/sends/00010203-0405-0607-0809-0a0b0c0d0e0f/access/file/file-1"
        let grant = "/identity/connect/token"
        let client = client([
            legacyAccess: (404, Data()), legacyFile: (404, Data()),
            grant: (200, Data(#"{"access_token":"send-only-token","token_type":"Bearer"}"#.utf8)),
            "/api/sends/access": (200, Data(#"{"id":"send-1","type":0}"#.utf8)),
            "/api/sends/access/file/file-1": (200, Data(#"{"url":"https://blob.test.invalid/file"}"#.utf8)),
            "/file": (200, Data([1, 2, 3])),
        ])
        _ = try await client.accessSend(accessId: "AAECAwQFBgcICQoLDA0ODw", passwordHash: "hash+with=/punctuation")
        let info = try await client.sendFileDownloadInfo(sendId: "00010203-0405-0607-0809-0a0b0c0d0e0f", fileId: "file-1", passwordHash: "hash+with=/punctuation")
        _ = try await client.sendFileDownloadInfo(sendId: "AAECAwQFBgcICQoLDA0ODw", fileId: "file-1", passwordHash: "hash+with=/punctuation")
        _ = try await client.downloadSendFile(from: info.url)
        for request in DiscoveryProtocol.requests {
            let path = request.url!.path
            XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"),
                ["/api/sends/access", "/api/sends/access/file/file-1"].contains(path) ? "Bearer send-only-token" : nil)
        }
        let form = try XCTUnwrap(String(data: XCTUnwrap(DiscoveryProtocol.bodies[grant]), encoding: .utf8))
        let fields = URLComponents(string: "https://fixture.invalid/?\(form)")!.queryItems!
        XCTAssertEqual(fields.first { $0.name == "send_id" }?.value, "AAECAwQFBgcICQoLDA0ODw")
        XCTAssertEqual(fields.first { $0.name == "password_hash_b64" }?.value, "hash+with=/punctuation")
        XCTAssertEqual(fields.first { $0.name == "grant_type" }?.value, "send_access")
    }

    func testSendGrantFailuresDoNotRetryAccessWithoutAuthorization() async throws {
        let access = "/api/sends/access/fixture"
        let grant = "/identity/connect/token"
        for kind in ["password_hash_b64_required", "password_hash_b64_invalid", "send_id_invalid"] {
            let client = client([access: (404, Data()), grant: (404, try JSONSerialization.data(withJSONObject: ["send_access_error_type": kind]))])
            do { _ = try await client.accessSend(accessId: "fixture"); XCTFail("must reject") }
            catch WardenAPIError.httpFailure(let status, _) { XCTAssertEqual(status, kind == "send_id_invalid" ? 404 : 401) }
            XCTAssertEqual(DiscoveryProtocol.paths, [access, grant])
        }
        for (status, response) in [(429, Data()), (500, Data()), (200, Data("{}".utf8)), (200, Data(#"{"access_token":"","token_type":"Bearer"}"#.utf8))] {
            let client = client([access: (404, Data()), grant: (status, response)])
            do { _ = try await client.accessSend(accessId: "fixture"); XCTFail("must reject") }
            catch { XCTAssertEqual(DiscoveryProtocol.paths, [access, grant]) }
        }
    }

    func testLegacySendSuccessOrPasswordRejectionDoesNotRequestAToken() async throws {
        let path = "/api/sends/access/fixture"
        _ = try await client([path: (200, Data(#"{"id":"send-1","type":0}"#.utf8))]).accessSend(accessId: "fixture")
        XCTAssertEqual(DiscoveryProtocol.paths, [path])
        do { _ = try await client([path: (401, Data())]).accessSend(accessId: "fixture"); XCTFail("must reject") }
        catch WardenAPIError.httpFailure(let status, _) { XCTAssertEqual(status, 401) }
        XCTAssertEqual(DiscoveryProtocol.paths, [path])
    }

    func testUnavailableLegacySendPreserves404ForUnsupportedGrant() async throws {
        for response in [#"{"error":"unsupported_grant_type"}"#, #"{"ErrorModel":{"Message":"Invalid type"}}"#, #"{"errorModel":{"message":"Invalid type"}}"#] {
            do {
                _ = try await client(["/api/sends/access/fixture": (404, Data()),
                    "/identity/connect/token": (400, Data(response.utf8))]).accessSend(accessId: "fixture")
                XCTFail("must reject")
            } catch WardenAPIError.httpFailure(let status, _) { XCTAssertEqual(status, 404) }
        }
    }
}
