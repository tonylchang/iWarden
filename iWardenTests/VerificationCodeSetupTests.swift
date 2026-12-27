import WardenAPI
import WardenCrypto
import WardenStore
import WardenVault
import XCTest
@testable import iWarden

@MainActor
final class VerificationCodeSetupTests: XCTestCase {
    private let link = URL(string: "apple-otpauth://totp/Example:alice%40example.test?secret=JBSWY3DPEHPK3PXP")!
    private let cipherPath = "/api/ciphers/generated-login"

    func testAppleAndStandardLinksProduceTheSameBitwardenField() throws {
        let setup = try XCTUnwrap(VerificationCodeSetup(url: link))
        let standard = try XCTUnwrap(VerificationCodeSetup(url: URL(string: setup.bitwardenField)!))
        XCTAssertEqual(standard.bitwardenField, setup.bitwardenField)
        XCTAssertEqual(setup.issuer, "Example")
        XCTAssertEqual(setup.accountName, "alice@example.test")
        XCTAssertEqual(TotpGenerator(bitwardenField: setup.bitwardenField)?.digits, 6)

        let custom = URL(string: "otpauth://totp/alice?SECRET=JBSWY3DPEHPK3PXP&issuer=Example&digits=8&period=60&algorithm=sha256")!
        let field = try XCTUnwrap(VerificationCodeSetup(url: custom)?.bitwardenField)
        let generator = try XCTUnwrap(TotpGenerator(bitwardenField: field))
        XCTAssertEqual(generator.digits, 8)
        XCTAssertEqual(generator.period, 60)
        XCTAssertEqual(generator.algorithm, .sha256)
    }

    func testRejectsUnsupportedOrAmbiguousLinks() {
        for value in [
            "https://totp/example?secret=JBSWY3DPEHPK3PXP",
            "otpauth://hotp/example?secret=JBSWY3DPEHPK3PXP&counter=0",
            "otpauth://totp/example?secret=A",
            "otpauth://totp/example?secret=JBSWY3DPEHPK3PXP&SECRET=BBBBBBBB",
            "otpauth://totp/example?secret=JBSWY3DPEHPK3PXP&period=inf",
            "otpauth://totp/example?secret=JBSWY3DPEHPK3PXP&period=86401",
            "otpauth://totp/example?secret=JBSWY3DPEHPK3PXP&digits=no",
            "otpauth://totp/example?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
            "otpauth://totp/?secret=JBSWY3DPEHPK3PXP",
        ] {
            XCTAssertNil(VerificationCodeSetup(url: URL(string: value)!))
        }
    }

    func testSetupWaitsForTheOriginalLockedAccountAndIsClearedOnLockOrSwitch() async throws {
        let (model, _) = try makeLockedModel()
        XCTAssertEqual(model.currentProfileId, "A")
        model.open(link)
        let originalID = try XCTUnwrap(model.pendingVerificationCodeSetup?.id)
        XCTAssertNil(model.verificationCodeSetupSession)
        model.open(link)
        XCTAssertEqual(model.pendingVerificationCodeSetup?.id, originalID)

        model.switchTo(profileId: "B")
        XCTAssertNil(model.pendingVerificationCodeSetup)
        model.open(link)
        await model.unlock(masterPassword: "generated password")
        XCTAssertEqual(model.verificationCodeSetupSession?.profileId, "B")
        model.lock()
        XCTAssertNil(model.pendingVerificationCodeSetup)
        XCTAssertNil(model.verificationCodeSetupSession)
    }

    func testNewLoginSavesEncryptedSeedAndOnlyInTheConfirmedAccount() async throws {
        let (model, store) = try makeLockedModel()
        model.open(link)
        await model.unlock(masterPassword: "generated password")
        let request = try XCTUnwrap(model.pendingVerificationCodeSetup)
        let result = await model.saveVerificationCode(requestID: request.id, to: nil, newLoginName: "Generated login")
        XCTAssertNil(result)
        XCTAssertNil(model.pendingVerificationCodeSetup)
        let journal = try XCTUnwrap(store.pendingWrites(profileId: "A").first?.payloadJSON)
        XCTAssertFalse(journal.contains("JBSWY3DPEHPK3PXP"))
        XCTAssertTrue(try store.ciphers(profileId: "B").isEmpty)
        guard case .unlocked(let unlocked) = model.state else { return XCTFail("Expected an unlocked fixture") }
        let login = try XCTUnwrap(unlocked.items.first)
        XCTAssertEqual(unlocked.decryptField(login.encryptedTotp, for: login), request.setup.bitwardenField)
    }

    func testUpdatingExistingLoginPreservesUnrelatedEncryptedAndUnknownFields() async throws {
        let (server, store, session, item, response) = try makeExistingLogin()
        let field = try XCTUnwrap(VerificationCodeSetup(url: link)?.bitwardenField)
        let work = Task { try await VaultService(store: store).setVerificationCode(field, on: item, session: session) }
        defer { work.cancel() }
        try await server.waitForRequest(cipherPath)
        server.reply(cipherPath, data: try JSONSerialization.data(withJSONObject: response))
        try await server.waitForRequest(cipherPath)
        let body = try XCTUnwrap(server.body(cipherPath))
        let request = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
        let login = try XCTUnwrap(request["login"] as? [String: Any])
        let totp = try XCTUnwrap(login["totp"] as? String)
        XCTAssertEqual(try session.userKey.decryptUTF8(EncString(parsing: totp)), field)
        XCTAssertEqual(login["password"] as? String, "opaque password")
        XCTAssertEqual(login["futureField"] as? String, "opaque future field")
        XCTAssertEqual((login["fido2Credentials"] as? [[String: String]])?.first?["credentialId"], "opaque id")
        XCTAssertEqual(request["notes"] as? String, "opaque notes")
        XCTAssertEqual(request["lastKnownRevisionDate"] as? String, item.revisionDate)

        var saved = response
        saved["login"] = login
        server.reply(cipherPath, data: try JSONSerialization.data(withJSONObject: saved))
        try await work.value
        XCTAssertEqual(try store.ciphers(profileId: "A").first?.totp, totp)
    }

    func testRefusesToReplaceAKeyAddedAfterReview() async throws {
        let (server, store, session, item, original) = try makeExistingLogin()
        let field = try XCTUnwrap(VerificationCodeSetup(url: link)?.bitwardenField)
        let work = Task { try await VaultService(store: store).setVerificationCode(field, on: item, session: session) }
        defer { work.cancel() }
        try await server.waitForRequest(cipherPath)
        var changed = original
        changed["login"] = ["totp": "different encrypted seed"]
        server.reply(cipherPath, data: try JSONSerialization.data(withJSONObject: changed))
        do { try await work.value; XCTFail("A changed login must be reviewed again") }
        catch VerificationCodeSetup.Failure.destinationChanged {}
        XCTAssertEqual(server.requestCount, 1)
    }

    private func makeLockedModel() throws -> (AppModel, VaultStore) {
        let store = try VaultStore(inMemory: true)
        let url = URL(string: "http://127.0.0.1:9")!
        for profile in ["A", "B"] {
            _ = try store.installGeneratedVaultBinding(profileId: profile, email: "\(profile)@example.test",
                environment: .selfHosted(url), key: .generate())
        }
        let config = VaultConfiguration(appGroupIdentifier: "unused", keychainAccessGroup: "unused",
            keychainService: "iwarden-otp-tests-\(UUID())", ephemeralStoreDirectory: FileManager.default.temporaryDirectory)
        config.setActiveProfileId("A")
        return (AppModel(configuration: config, store: store), store)
    }

    private func makeExistingLogin() throws -> (ControlledHTTP, VaultStore, VaultSession, VaultItem, [String: Any]) {
        let server = ControlledHTTP()
        let store = try VaultStore(inMemory: true)
        let session = try server.boundVaultSession(store: store, profileId: "A")
        let response: [String: Any] = [
            "id": "generated-login", "type": 1, "name": try session.userKey.encrypt(Data("Example".utf8)).serialized,
            "notes": "opaque notes", "revisionDate": "2026-12-01T00:00:00Z",
            "login": ["password": "opaque password", "futureField": "opaque future field",
                      "fido2Credentials": [["credentialId": "opaque id"]]],
        ]
        let cipher = try JSONDecoder().decode(Cipher.self, from: JSONSerialization.data(withJSONObject: response))
        try store.upsertCipher(profileId: "A", cipher: cipher)
        let login = try XCTUnwrap(VaultItem.items(fromStored: store.ciphers(profileId: "A"), userKey: session.userKey).first)
        return (server, store, session, login, response)
    }
}
