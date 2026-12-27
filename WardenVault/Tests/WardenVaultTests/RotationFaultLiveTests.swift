import Foundation
import XCTest
import WardenAPI
import WardenCrypto
import WardenPasskey
import WardenTestSupport
@testable import WardenVault

/// Destructive only to an explicitly restored scratch COPY of the generated
/// fixture. Establishes the real server's uncertain-outcome contract; it does
/// not certify AppModel recovery or allow this fork to replace native evidence.
final class RotationFaultLiveTests: XCTestCase {
    func testLostRotationReplyCanMeanTheAccountKeyAlreadyChanged() async throws {
        guard ProcessInfo.processInfo.environment["IWARDEN_ROTATION_FAULT_SCRATCH"] == "1" else {
            throw XCTSkip("Requires an expendable generated scratch copy with --drop-rotation-response")
        }
        let (marker, response) = try await URLSession.shared.data(from:
            URL(string: "http://localhost:61825/__iwarden_fixture__/rotation-scratch")!)
        guard (response as? HTTPURLResponse)?.statusCode == 200,
              (try JSONSerialization.jsonObject(with: marker) as? [String: String])?["mode"] == "generated-rotation-scratch" else {
            return XCTFail("Refusing account mutation without the explicit scratch-fault fixture")
        }
        let environment = ServerEnvironment.selfHosted(URL(string: "http://localhost:61825")!)
        let writer = WardenClient(environment: environment)
        let reader = WardenClient(environment: environment)
        let email = "native-two@iwarden.test", password = "fixture master password 2026!"
        let login = try await writer.loginWithMasterPassword(email: email,
            masterPassword: password, deviceIdentifier: UUID().uuidString)
        guard case .pbkdf2(let iterations) = try login.unlockParameters.kdfConfiguration() else {
            return XCTFail("This scratch control requires the original generated PBKDF2 fixture")
        }
        let before = try await reader.sync(accessToken: login.token.accessToken)
        let raw = try await reader.rawSync(accessToken: login.token.accessToken)
        let newKey = try SymmetricCryptoKey.generate()
        var privateDER = try login.userKey.decrypt(EncString(parsing: XCTUnwrap(login.token.privateKey)))
        defer { privateDER.zeroize() }
        let protected = try login.masterKey.encryptUserKey(newKey).serialized
        let hash = try login.masterKey.serverAuthorizationHash(masterPassword: password)
        let payload = try KeyRotation.buildPayload(rawSync: raw,
            oldUserKey: login.userKey, newUserKey: newKey,
            masterPasswordUnlock: .init(kdfType: 0, kdfIterations: Int(iterations),
                kdfMemory: nil, kdfParallelism: nil, email: email,
                masterKeyAuthenticationHash: hash, masterKeyEncryptedUserKey: protected),
            accountPublicKey: try RsaPrivateKey(der: privateDER).publicKeySPKI().base64EncodedString(),
            userKeyEncryptedAccountPrivateKey: try newKey.encrypt(privateDER).serialized,
            oldMasterKeyAuthenticationHash: hash)
        do {
            try await writer.rotateUserAccountKeys(jsonPayload: payload, accessToken: login.token.accessToken)
            XCTFail("The fixture must lose the successful rotation reply")
        } catch {
            XCTAssertTrue(error is URLError, "Expected a transport failure, not a server rejection")
        }
        // A fresh authentication and independent read prove commit despite
        // the writer's error. Do not blindly send the old payload again.
        let fresh = try await reader.loginWithMasterPassword(email: email,
            masterPassword: password, deviceIdentifier: UUID().uuidString)
        XCTAssertTrue(fresh.userKey == newKey)
        XCTAssertFalse(fresh.userKey == login.userKey)
        XCTAssertEqual(fresh.token.key, protected)
        let after = try await reader.sync(accessToken: fresh.token.accessToken)
        XCTAssertEqual(after.profile.id, before.profile.id)
        XCTAssertEqual(Set(after.ciphers.map(\.id)), Set(before.ciphers.map(\.id)))
        XCTAssertEqual(Set(after.folders.map(\.id)), Set(before.folders.map(\.id)))
        var freshDER = try fresh.userKey.decrypt(EncString(parsing: XCTUnwrap(fresh.token.privateKey)))
        defer { freshDER.zeroize() }
        XCTAssertTrue(freshDER == privateDER, "Rotation must preserve the RSA keypair")
    }

    func testRotatedAttachmentAndSendRemainUsableOnGeneratedHTTPSFixture() async throws {
        let environment = ProcessInfo.processInfo.environment
        guard let email = environment["IWARDEN_ROTATION_ENVELOPE_EMAIL"] else {
            throw XCTSkip("Requires a newly seeded disposable rotation account")
        }
        let prefix = "rotate-", suffix = "@iwarden.test"
        guard email.hasPrefix(prefix), email.hasSuffix(suffix),
              UUID(uuidString: String(email.dropFirst(prefix.count).dropLast(suffix.count))) != nil,
              LiveVaultwarden.baseURL.scheme == "https", LiveVaultwarden.baseURL.host == "127.0.0.1",
              environment["VAULTWARDEN_CA_CERTIFICATE"] != nil else {
            return XCTFail("Refusing rotation outside the generated loopback HTTPS fixture")
        }
        try await LiveVaultwarden.requireServer()
        let server = ServerEnvironment.selfHosted(LiveVaultwarden.baseURL)
        let writer = WardenClient(environment: server, session: LiveVaultwarden.session)
        let password = "fixture master password 2026!"
        let login = try await writer.loginWithMasterPassword(email: email, masterPassword: password, deviceIdentifier: UUID().uuidString)
        let token = login.token.accessToken
        let empty = try await writer.sync(accessToken: token)
        XCTAssertTrue(empty.ciphers.isEmpty)
        let bytes = Data((0..<417).map { UInt8(truncatingIfNeeded: $0) })
        var attachments: [String: String] = [:]
        for keyed in [false, true] {
            let key = keyed ? try SymmetricCryptoKey.generate() : login.userKey
            let name = try key.encrypt(Data("Generated rotation login".utf8)).serialized
            let secret = try key.encrypt(Data("Generated rotation password".utf8)).serialized
            let wrap = keyed ? try key.withKeyMaterial { try login.userKey.encrypt($0).serialized } : nil
            var request = CipherWriteRequest(type: 1, name: name, login: .init(password: secret), key: wrap)
            request.encryptedFor = empty.profile.id
            let cipher = try await writer.createCipher(request, accessToken: token)
            attachments[cipher.id] = try await AttachmentEngine.upload(fileName: "Generated attachment.bin", data: bytes,
                cipherId: cipher.id, userKey: key, client: writer, accessToken: token)
        }
        let expires = Date().addingTimeInterval(3600)
        let textSend = try await SendEngine.createTextSend(name: "Generated text share", text: "unchanged share text",
            deletionDate: expires, userKey: login.userKey, client: writer, accessToken: token)
        let fileSend = try await SendEngine.createFileSend(name: "Generated file share", fileName: "Generated share.bin", data: bytes,
            deletionDate: expires, userKey: login.userKey, client: writer, accessToken: token)
        let folder = try await writer.createFolder(encryptedName: login.userKey.encrypt(Data("Generated rotation folder".utf8)).serialized,
            accessToken: token)
        let records = try await createFieldFixtures(client: writer, token: token, profileID: empty.profile.id,
            folderID: folder.id, userKey: login.userKey)
        let before = try await writer.syncWithRawData(accessToken: token)
        XCTAssertTrue(before.snapshot.ciphers.contains { records.contains($0.id) && $0.archivedDate != nil })
        XCTAssertTrue(before.snapshot.ciphers.contains { records.contains($0.id) && $0.deletedDate != nil })
        let originalFields = try decryptedRecords(before.rawData, ids: records, userKey: login.userKey)
        let newKey = try SymmetricCryptoKey.generate()
        var privateDER = try login.userKey.decrypt(EncString(parsing: XCTUnwrap(login.token.privateKey)))
        defer { privateDER.zeroize() }
        let protected = try login.masterKey.encryptUserKey(newKey).serialized
        let hash = try login.masterKey.serverAuthorizationHash(masterPassword: password)
        guard case .pbkdf2(let iterations) = try login.unlockParameters.kdfConfiguration() else {
            return XCTFail("Expected the disposable PBKDF2 account")
        }
        let payload = try KeyRotation.buildPayload(rawSync: before.rawData, oldUserKey: login.userKey, newUserKey: newKey,
            masterPasswordUnlock: .init(kdfType: 0, kdfIterations: Int(iterations), kdfMemory: nil, kdfParallelism: nil,
                email: email, masterKeyAuthenticationHash: hash, masterKeyEncryptedUserKey: protected),
            accountPublicKey: try RsaPrivateKey(der: privateDER).publicKeySPKI().base64EncodedString(),
            userKeyEncryptedAccountPrivateKey: try newKey.encrypt(privateDER).serialized, oldMasterKeyAuthenticationHash: hash)
        try await writer.rotateUserAccountKeys(jsonPayload: payload, accessToken: token)

        let reader = WardenClient(environment: server, session: LiveVaultwarden.session)
        let fresh = try await reader.loginWithMasterPassword(email: email, masterPassword: password, deviceIdentifier: UUID().uuidString)
        XCTAssertEqual(fresh.userKey, newKey)
        let after = try await reader.syncWithRawData(accessToken: fresh.token.accessToken)
        try KeyRotation.validateRecoverySnapshot(original: before.rawData, current: after.rawData, userKey: fresh.userKey)
        let resultingFields = try decryptedRecords(after.rawData, ids: records, userKey: fresh.userKey)
        XCTAssertTrue(resultingFields == originalFields,
            "Rotation must preserve the contents and flags of every generated record")
        let updatedFolder = try XCTUnwrap(after.snapshot.folders.first { $0.id == folder.id })
        XCTAssertEqual(try newKey.decryptUTF8(EncString(parsing: updatedFolder.name)), "Generated rotation folder")
        for (cipherId, attachmentId) in attachments {
            let cipher = try XCTUnwrap(after.snapshot.ciphers.first { $0.id == cipherId })
            let key = try newKey.contentKey(wrappedKey: cipher.key)
            XCTAssertEqual(try key.decryptUTF8(EncString(parsing: XCTUnwrap(cipher.login?.password))), "Generated rotation password")
            let attachment = try XCTUnwrap(cipher.attachments?.first { $0.id == attachmentId })
            let recovered = try await AttachmentEngine.download(attachment, cipherId: cipherId,
                userKey: key, client: reader, accessToken: fresh.token.accessToken)
            XCTAssertEqual(recovered.fileName, "Generated attachment.bin")
            XCTAssertEqual(recovered.data, bytes)
        }
        let sends = try await reader.sends(accessToken: fresh.token.accessToken)
        for (original, urlKey) in [(textSend.send, textSend.urlKey), (fileSend.send, fileSend.urlKey)] {
            let updated = try XCTUnwrap(sends.first { $0.id == original.id })
            XCTAssertEqual(try SendEngine.urlKey(of: updated, userKey: newKey), urlKey)
            XCTAssertEqual(updated.accessId, original.accessId)
        }
        let text = try await reader.accessSend(accessId: XCTUnwrap(textSend.send.accessId))
        XCTAssertEqual(try SendEngine.decryptText(text, urlKey: textSend.urlKey).text, "unchanged share text")
        let file = try await reader.accessSend(accessId: XCTUnwrap(fileSend.send.accessId))
        let downloaded = try await SendEngine.downloadFile(file, urlKey: fileSend.urlKey, client: reader)
        XCTAssertEqual(downloaded.fileName, "Generated share.bin")
        XCTAssertEqual(downloaded.data, bytes)
    }

    #if os(macOS)
    func testRecoveryRejectsMixedSnapshotAfterGeneratedCipherWriteFault() async throws {
        let environment = ProcessInfo.processInfo.environment
        guard environment["IWARDEN_ROTATION_CIPHER_WRITE_FAULT"] == "1" else {
            throw XCTSkip("Requires an explicitly enabled disposable SQLite server fixture")
        }
        let directory = URL(fileURLWithPath: try XCTUnwrap(environment["IWARDEN_FIXTURE_ARTIFACTS"]), isDirectory: true)
        let email = try XCTUnwrap(environment["IWARDEN_ROTATION_ENVELOPE_EMAIL"])
        let prefix = "rotate-", suffix = "@iwarden.test"
        guard directory.lastPathComponent.hasPrefix("native-https."),
              environment["VAULTWARDEN_CA_CERTIFICATE"] == directory.appending(path: "ca.pem").path,
              LiveVaultwarden.baseURL.scheme == "https", LiveVaultwarden.baseURL.host == "127.0.0.1",
              email.hasPrefix(prefix), email.hasSuffix(suffix),
              UUID(uuidString: String(email.dropFirst(prefix.count).dropLast(suffix.count))) != nil else {
            return XCTFail("Refusing the write fault outside the generated loopback HTTPS fixture")
        }
        let database = directory.appending(path: "data/db.sqlite3")
        try await LiveVaultwarden.requireServer()
        let server = ServerEnvironment.selfHosted(LiveVaultwarden.baseURL)
        let client = WardenClient(environment: server, session: LiveVaultwarden.session)
        let password = "fixture master password 2026!"
        let original = try await client.loginWithMasterPassword(email: email, masterPassword: password, deviceIdentifier: UUID().uuidString)
        let token = original.token.accessToken
        let empty = try await client.sync(accessToken: token)
        guard empty.ciphers.isEmpty, empty.folders.isEmpty else { return XCTFail("The rotation account must be freshly seeded") }
        let itemName = "Generated write-fault login"
        let folderName = "Generated write-fault folder"
        var request = try CipherWriteRequest(type: 1, name: original.userKey.encrypt(Data(itemName.utf8)).serialized, login: .init())
        request.encryptedFor = empty.profile.id
        let item = try await client.createCipher(request, accessToken: token)
        let folder = try await client.createFolder(encryptedName: original.userKey.encrypt(Data(folderName.utf8)).serialized, accessToken: token)
        let before = try await client.syncWithRawData(accessToken: token)
        let candidate = try SymmetricCryptoKey.generate()
        var privateKey = try original.userKey.decrypt(EncString(parsing: XCTUnwrap(original.token.privateKey)))
        defer { privateKey.zeroize() }
        guard case .pbkdf2(let iterations) = try original.unlockParameters.kdfConfiguration() else {
            return XCTFail("Expected the disposable PBKDF2 account")
        }
        let hash = try original.masterKey.serverAuthorizationHash(masterPassword: password)
        let payload = try KeyRotation.buildPayload(rawSync: before.rawData, oldUserKey: original.userKey, newUserKey: candidate,
            masterPasswordUnlock: .init(kdfType: 0, kdfIterations: Int(iterations), kdfMemory: nil, kdfParallelism: nil,
                email: email, masterKeyAuthenticationHash: hash, masterKeyEncryptedUserKey: original.masterKey.encryptUserKey(candidate).serialized),
            accountPublicKey: RsaPrivateKey(der: privateKey).publicKeySPKI().base64EncodedString(),
            userKeyEncryptedAccountPrivateKey: candidate.encrypt(privateKey).serialized, oldMasterKeyAuthenticationHash: hash)

        guard UUID(uuidString: item.id) != nil, try fixtureSQL(database, """
            SELECT COUNT(*) FROM ciphers JOIN users ON ciphers.user_uuid = users.uuid
            WHERE ciphers.uuid = '\(item.id)' AND users.email = '\(email)';
            """) == "1" else { return XCTFail("The SQLite fixture must own the generated cipher") }
        try fixtureSQL(database, """
            CREATE TRIGGER iwarden_fixture_reject_cipher_update BEFORE UPDATE OF name ON ciphers
            WHEN OLD.uuid = '\(item.id)' AND NEW.name <> OLD.name
            BEGIN SELECT RAISE(FAIL, 'Generated iWarden cipher write fault'); END;
            CREATE TRIGGER iwarden_fixture_reject_cipher_replace BEFORE INSERT ON ciphers
            WHEN NEW.uuid = '\(item.id)' AND NEW.name <> (SELECT name FROM ciphers WHERE uuid = NEW.uuid)
            BEGIN SELECT RAISE(FAIL, 'Generated iWarden cipher write fault'); END;
            """)
        defer {
            XCTAssertNoThrow(try fixtureSQL(database, """
                DROP TRIGGER iwarden_fixture_reject_cipher_update;
                DROP TRIGGER iwarden_fixture_reject_cipher_replace;
                """))
        }
        do {
            try await client.rotateUserAccountKeys(jsonPayload: payload, accessToken: token)
            XCTFail("The generated cipher write must fail")
        } catch let WardenAPIError.httpFailure(statusCode, _) {
            XCTAssertTrue((400...599).contains(statusCode))
        }

        let fresh = try await client.loginWithMasterPassword(email: email, masterPassword: password, deviceIdentifier: UUID().uuidString)
        XCTAssertTrue(fresh.userKey == original.userKey)
        let after = try await client.syncWithRawData(accessToken: fresh.token.accessToken)
        let savedFolder = try XCTUnwrap(after.snapshot.folders.first { $0.id == folder.id })
        let savedItem = try XCTUnwrap(after.snapshot.ciphers.first { $0.id == item.id })
        XCTAssertEqual(try candidate.decryptUTF8(EncString(parsing: savedFolder.name)), folderName)
        XCTAssertEqual(try fresh.userKey.decryptUTF8(EncString(parsing: XCTUnwrap(savedItem.name))), itemName)
        for key in [fresh.userKey, candidate] {
            XCTAssertThrowsError(try KeyRotation.validateRecoverySnapshot(original: before.rawData, current: after.rawData, userKey: key)) {
                guard case KeyRotation.RotationError.unreadableField = $0 else { return XCTFail("Expected mixed-key data rejection") }
            }
        }
    }

    @discardableResult
    private func fixtureSQL(_ database: URL, _ query: String) throws -> String {
        let command = Process()
        command.executableURL = URL(fileURLWithPath: "/usr/bin/sqlite3")
        command.arguments = ["-batch", "-bail", "-cmd", ".timeout 5000", database.path, query]
        let output = Pipe()
        command.standardOutput = output
        command.standardError = output
        try command.run()
        let result = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        command.waitUntilExit()
        return try XCTUnwrap(command.terminationStatus == 0 ? result.trimmingCharacters(in: .whitespacesAndNewlines) : nil,
            "Generated SQLite fixture hook failed")
    }
    #endif

    private func createFieldFixtures(client: WardenClient, token: String, profileID: String, folderID: String,
                                     userKey: SymmetricCryptoKey) async throws -> Set<String> {
        func encrypt(_ value: String) throws -> String {
            try userKey.encrypt(Data(value.utf8)).serialized
        }
        func create(_ draft: CipherWriteRequest) async throws -> Cipher {
            var request = draft
            request.encryptedFor = profileID
            return try await client.createCipher(request, accessToken: token)
        }
        let rpID = "rotation.iwarden.test"
        let userHandle = Data([1, 2, 3, 4])
        let registration = try PasskeyAuthenticator().makeCredential(rpId: rpID, userHandle: userHandle)
        let date = "2026-01-02T03:04:05.000Z"
        let passkey = try Fido2Credential(
            credentialId: encrypt(BitwardenCredentialIdentifier.encode(registration.credentialId)),
            keyType: encrypt("public-key"), keyAlgorithm: encrypt("ECDSA"), keyCurve: encrypt("P-256"),
            keyValue: encrypt(registration.privateKeyPKCS8Base64URL), rpId: encrypt(rpID),
            userHandle: encrypt(userHandle.base64URLEncodedString), userName: encrypt("generated-user"),
            userDisplayName: encrypt("Generated User"), counter: encrypt("7"), rpName: encrypt("Generated service"),
            discoverable: encrypt("true"), creationDate: date)
        let uri = try CipherWriteRequest.UriWrite.encrypting("https://\(rpID)/login", match: 3, using: userKey)
        let login = try await create(.init(type: 1, name: encrypt("Generated passkey login"), favorite: true, folderId: folderID,
            reprompt: 1, login: .init(username: encrypt("generated-user"), password: encrypt("generated password"),
                totp: encrypt("JBSWY3DPEHPK3PXP"), uris: [uri], fido2Credentials: [passkey]),
            passwordHistory: [.init(lastUsedDate: date, password: encrypt("generated old password"))],
            fields: [.init(type: 0, name: encrypt("label"), value: encrypt("generated value")),
                .init(type: 2, name: encrypt("flag"), value: encrypt("true")),
                .init(type: 3, name: encrypt("linked username"), value: nil, linkedId: 100)]))
        let note = try await create(.init(type: 2, name: encrypt("Generated note"), notes: encrypt("Generated note text"),
            secureNote: .init()))
        let card = try await create(.init(type: 3, name: encrypt("Generated card"), card: .init(
            cardholderName: encrypt("Generated User"), brand: encrypt("Visa"), number: encrypt("4111111111111111"),
            expMonth: encrypt("12"), expYear: encrypt("2030"), code: encrypt("123"))))
        let identityKey = try SymmetricCryptoKey.generate()
        var identity = Cipher.Identity()
        identity.firstName = try identityKey.encrypt(Data("Generated".utf8)).serialized
        identity.lastName = try identityKey.encrypt(Data("Person".utf8)).serialized
        identity.address1 = try identityKey.encrypt(Data("123 Example Street".utf8)).serialized
        identity.email = try identityKey.encrypt(Data("generated@iwarden.test".utf8)).serialized
        identity.passportNumber = try identityKey.encrypt(Data("GEN-000001".utf8)).serialized
        let identityWrap = try identityKey.withKeyMaterial { try userKey.encrypt($0).serialized }
        let identityRecord = try await create(.init(type: 4, name: identityKey.encrypt(Data("Generated identity".utf8)).serialized,
            identity: identity, key: identityWrap))
        var ssh = try CipherWriteRequest(type: 5, name: encrypt("Generated SSH field fixture"))
        ssh.sshKey = try .init(privateKey: encrypt("generated opaque private-key text"),
            publicKey: encrypt("generated opaque public-key text"), keyFingerprint: encrypt("SHA256:generated"))
        let sshRecord = try await create(ssh)

        XCTAssertNotNil(login.login?.fido2Credentials?.first)
        XCTAssertNotNil(login.login?.uris?.first?.uriChecksum)
        XCTAssertEqual(login.fields?.count, 3)
        XCTAssertEqual(login.passwordHistory?.count, 1)
        XCTAssertNotNil(card.card)
        XCTAssertNotNil(identityRecord.identity)
        XCTAssertNotNil(sshRecord.sshKey)
        try await client.archiveCipher(id: card.id, accessToken: token)
        try await client.softDeleteCipher(id: note.id, accessToken: token)
        return [login.id, note.id, card.id, identityRecord.id, sshRecord.id]
    }

    private func decryptedRecords(_ raw: Data, ids: Set<String>, userKey: SymmetricCryptoKey) throws -> [String: Data] {
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: raw) as? [String: Any])
        let records = try XCTUnwrap(root["ciphers"] as? [[String: Any]])
        var result: [String: Data] = [:]
        for record in records {
            guard let id = record["id"] as? String, ids.contains(id) else { continue }
            let key = try userKey.contentKey(wrappedKey: record["key"] as? String)
            func decrypt(_ value: Any) throws -> Any {
                switch value {
                case let string as String:
                    guard let encrypted = try? EncString(parsing: string) else { return string }
                    return try key.decryptUTF8(encrypted)
                case let array as [Any]:
                    return try array.map(decrypt)
                case let object as [String: Any]:
                    return try object.mapValues(decrypt)
                default:
                    return value
                }
            }
            let content = record.filter { field, _ in
                ["name", "notes", "type", "favorite", "folderId", "reprompt", "login", "secureNote", "card",
                 "identity", "sshKey", "fields", "passwordHistory", "archivedDate", "deletedDate"].contains(field)
            }
            result[id] = try JSONSerialization.data(withJSONObject: content.mapValues(decrypt), options: .sortedKeys)
        }
        XCTAssertEqual(Set(result.keys), ids)
        return result
    }
}
