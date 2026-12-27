import Foundation
import AuthenticationServices
import WardenAPI
import WardenCrypto
import WardenPortability
import WardenSecurity
import WardenStore
import WardenVault
import XCTest
@testable import iWarden

@MainActor
final class ExportServiceTests: XCTestCase {
    private func fixture(extra: [String: Any] = [:], includeCredentials: Bool = false) throws -> (VaultSession, SyncResponse) {
        let userKey = try SymmetricCryptoKey.generate()
        let itemKey = try SymmetricCryptoKey.generate()
        var item: [String: Any] = [
            "id": "item", "type": 1,
            "key": try userKey.encrypt(itemKey.keyMaterial).serialized,
            "name": try itemKey.encrypt(Data("Preserved Login".utf8)).serialized,
            "login": ["password": try itemKey.encrypt(Data("preserved-password".utf8)).serialized],
        ]
        var items: [[String: Any]] = []
        if includeCredentials {
            let fields = Fido2Credential(credentialId: "credential", keyType: "public-key", keyAlgorithm: "ECDSA",
                keyCurve: "P-256", keyValue: "private-key", rpId: "example.test", counter: "0",
                discoverable: "true", creationDate: "2026-11-09T00:00:00.000Z")
            let encrypted = try fields.mapEncryptedFields { try itemKey.encrypt(Data($0.utf8)).serialized }
            item["login"] = ["fido2Credentials": [try JSONSerialization.jsonObject(with: JSONEncoder().encode(encrypted))]]
            items.append(["id": "ssh", "type": 5, "name": try userKey.encrypt(Data("SSH".utf8)).serialized,
                "sshKey": ["privateKey": try userKey.encrypt(Data("PRIVATE SSH MATERIAL".utf8)).serialized]])
        }
        item.merge(extra) { _, new in new }
        items.insert(item, at: 0)
        let sync = try JSONDecoder().decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject: [
            "profile": ["id": "profile", "email": "test@example.invalid"], "folders": [], "ciphers": items,
        ]))
        let session = VaultSession(client: nil, accessToken: nil, profileId: "profile", userKey: userKey,
            email: "test@example.invalid", items: [], folders: [])
        return (session, sync)
    }

    func testEveryJSONModePreservesPerItemKeyPassword() throws {
        let (session, sync) = try fixture()
        for mode in [ExportService.Mode.plaintext, .encrypted, .passwordProtected("export-password")] {
            let prepared = try ExportService.prepare(sync: sync, session: session, mode: mode)
            let unlock: BitwardenJSONImporter.Unlock
            switch mode {
            case .encrypted: unlock = .userKey(session.userKey)
            case .passwordProtected(let password): unlock = .password(password)
            default: unlock = .none
            }
            let restored = try BitwardenJSONImporter().parse(prepared.data, unlock: unlock)
            XCTAssertEqual(restored.items.first?.name, "Preserved Login")
            XCTAssertEqual(restored.items.first?.login?.password, "preserved-password")
            XCTAssertTrue(prepared.omissions.isEmpty)
        }
    }

    func testOrganizationExportResolvesItsKeyAndDisclosesOwnershipLoss() throws {
        let userKey = try SymmetricCryptoKey.generate()
        let organizationKey = try SymmetricCryptoKey.generate()
        let rsa = try RsaPrivateKey.generate()
        let publicKey = try RsaPublicKey(spki: rsa.publicKeySPKI())
        let wrapped = try publicKey.encrypt(organizationKey.keyMaterial).serialized
        let sync = try JSONDecoder().decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject: [
            "profile": ["id": "profile", "email": "test@example.invalid",
                "privateKey": try userKey.encrypt(rsa.privateKeyPKCS8()).serialized,
                "organizations": [["id": "org", "key": wrapped, "status": 2]]],
            "folders": [], "ciphers": [["id": "shared", "type": 1, "organizationId": "org",
                "name": try organizationKey.encrypt(Data("Shared".utf8)).serialized,
                "login": ["password": try organizationKey.encrypt(Data("shared-password".utf8)).serialized]]],
        ]))
        let session = VaultSession(client: nil, accessToken: nil, profileId: "profile", userKey: userKey,
            email: "test@example.invalid", items: [], folders: [])
        let prepared = try ExportService.prepare(sync: sync, session: session, mode: .plaintext)
        let restored = try BitwardenJSONImporter().parse(prepared.data)
        XCTAssertEqual(restored.items.first?.login?.password, "shared-password")
        XCTAssertTrue(prepared.omissions.contains { $0.contains("organization/collection ownership") })
    }

    func testUnreadablePresentFieldStopsExport() throws {
        let (session, sync) = try fixture(extra: ["notes": "not-an-encstring"])
        XCTAssertThrowsError(try ExportService.prepare(sync: sync, session: session, mode: .encrypted)) { error in
            guard case ExportService.Failure.undecryptable = error else { return XCTFail("unexpected error") }
        }
    }

    func testRevokedSessionCannotExport() throws {
        let (session, sync) = try fixture()
        session.authorization.revoke()
        XCTAssertThrowsError(try ExportService.prepare(sync: sync, session: session, mode: .plaintext))
    }

    func testForeignAccountCannotExport() throws {
        let (session, sync) = try fixture()
        let other = VaultSession(client: nil, accessToken: nil, profileId: "different", userKey: session.userKey,
            email: "test@example.invalid", items: [], folders: [])
        XCTAssertThrowsError(try ExportService.prepare(sync: sync, session: other, mode: .plaintext))
    }

    func testFileExportPreparationRechecksOriginalKeyAfterTheSyncReply() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: "file-export-preparation-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appending(path: "vault.store")
        let store = try VaultStore(directURL: url)
        let server = ControlledHTTP()
        let session = try server.boundVaultSession(store: store, profileId: "export-profile")
        let security = try XCTUnwrap(store.accountSecurityLockURL)
        let original = try XCTUnwrap(store.account(profileId: "export-profile"))
        let response = try JSONSerialization.data(withJSONObject: [
            "profile": ["id": original.profileId, "email": original.email, "key": original.protectedUserKey],
            "ciphers": [], "folders": [],
        ])
        let work = Task { try await ExportService(store: store).export(session: session, mode: .encrypted) }
        defer { work.cancel() }
        try await server.waitForRequest("/api/sync")
        XCTAssertThrowsError(try ProcessFileLock.withLock(at: security, timeout: .zero) {})
        let competing = try VaultStore(directURL: url)
        _ = try server.boundVaultSession(store: competing, profileId: "export-profile")
        server.reply("/api/sync", data: response)
        do {
            _ = try await work.value
            XCTFail("An old session must not prepare an export after the persisted key changes")
        } catch VaultUnlockError.accountChanged {}
        XCTAssertNoThrow(try ProcessFileLock.withLock(at: security, timeout: .zero) {})
    }

    func testSystemFileWrapperRefusesBusyChangedOrRevokedVaults() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: "file-export-document-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appending(path: "vault.store")
        let store = try VaultStore(directURL: url)
        let server = ControlledHTTP()
        let session = try server.boundVaultSession(store: store, profileId: "export-document")
        let account = try XCTUnwrap(session.accountContext)
        let payload = Data("generated file export".utf8)
        let document = ExportFileDocument(data: payload, account: account, authorization: session.authorization, store: store)
        let security = try await ProcessFileLock.acquire(at: XCTUnwrap(store.accountSecurityLockURL), timeout: .zero)
        defer { security.release() }
        func writeFromSystemCallback(_ document: ExportFileDocument) async throws -> Data? {
            try await Task.detached { try document.makeFileWrapper().regularFileContents }.value
        }
        do {
            _ = try await writeFromSystemCallback(document)
            XCTFail("The file exporter cannot receive data during exclusive security access")
        } catch ExportService.Failure.accountSecurityBusy {}
        security.release()
        let contents = try await writeFromSystemCallback(document)
        XCTAssertEqual(contents, payload)

        let revoked = SessionAuthorization()
        let cancelled = ExportFileDocument(data: payload, account: account, authorization: revoked, store: store)
        revoked.revoke()
        do {
            _ = try await writeFromSystemCallback(cancelled)
            XCTFail("A locked vault cannot hand off its prepared file")
        } catch is CancellationError {}

        let competing = try VaultStore(directURL: url)
        _ = try server.boundVaultSession(store: competing, profileId: "export-document")
        do {
            _ = try await writeFromSystemCallback(document)
            XCTFail("A replaced account key must revoke the old export at the file handoff")
        } catch ExportService.Failure.accountChanged {}
    }

    func testUnsupportedSecretsAreDisclosedBeforeSaving() throws {
        let (session, sync) = try fixture(extra: [
            "attachments": [["id": "attachment", "fileName": "opaque"]],
            "archivedDate": "2026-01-01T00:00:00Z",
        ])
        let prepared = try ExportService.prepare(sync: sync, session: session, mode: .encrypted)
        XCTAssertEqual(prepared.omissions.count, 2)
        XCTAssertTrue(prepared.omissions.contains { $0.contains("attachment") })
        XCTAssertTrue(prepared.omissions.contains { $0.contains("archive") })
    }

    func testJSONPreservesPasskeysAndSshWhileCsvDisclosesTheirOmission() throws {
        let (session, sync) = try fixture(includeCredentials: true)
        let json = try ExportService.prepare(sync: sync, session: session, mode: .plaintext)
        let restored = try BitwardenJSONImporter().parse(json.data)
        XCTAssertEqual(restored.items.first?.login?.passkeys.first?.keyValue, "private-key")
        XCTAssertEqual(restored.items.last?.sshKey?.privateKey, "PRIVATE SSH MATERIAL")
        XCTAssertTrue(json.omissions.isEmpty)
        let csv = try ExportService.prepare(sync: sync, session: session, mode: .csv)
        XCTAssertTrue(csv.omissions.contains { $0.contains("SSH key") })
        XCTAssertTrue(csv.omissions.contains { $0.contains("passkey") })
    }

    func testNativeSelectionUsesPerItemKeyAndExactSelectedIDs() throws {
        let (session, sync) = try fixture()
        let exported = try ExportService.prepareNative(sync: sync, session: session, selectedIDs: ["item"])
        let imported = try CredentialExchangeAdapter.read(exported.data)
        XCTAssertEqual(imported.vault.items.count, 1)
        XCTAssertEqual(imported.vault.items[0].login?.password, "preserved-password")
        XCTAssertEqual(exported.data.accounts[0].id, Data("profile".utf8))
    }

    func testNativeSelectionRevalidatesOwnershipAndAvailability() throws {
        for extra: [String: Any] in [[:], ["organizationId": "org"],
            ["deletedDate": "2026-11-10T00:00:00Z"], ["archivedDate": "2026-11-10T00:00:00Z"]] {
            let (session, sync) = try fixture(extra: extra)
            let selection: Set<String> = extra.isEmpty ? ["missing"] : ["item"]
            XCTAssertThrowsError(try ExportService.prepareNative(sync: sync, session: session, selectedIDs: selection))
        }
        let (session, sync) = try fixture()
        session.authorization.revoke()
        XCTAssertThrowsError(try ExportService.prepareNative(sync: sync, session: session, selectedIDs: ["item"]))
    }

    func testNativeSelectionRejectsConflictingIDsAndMissingFolderMembership() throws {
        let (session, _) = try fixture()
        for missingFolder in [false, true] {
            var cipher: [String: Any] = ["id": "item", "type": 1,
                "name": try session.userKey.encrypt(Data("Fixture".utf8)).serialized,
                "login": ["password": try session.userKey.encrypt(Data("fixture password".utf8)).serialized]]
            if missingFolder { cipher["folderId"] = "missing" }
            let sync = try JSONDecoder().decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject: [
                "profile": ["id": "profile", "email": session.email], "folders": [],
                "ciphers": missingFolder ? [cipher] : [cipher, cipher],
            ]))
            XCTAssertThrowsError(try ExportService.prepareNative(sync: sync, session: session,
                selectedIDs: missingFolder ? ["item"] : ["item", "missing"]))
        }
    }

    func testNativeSelectionDoesNotDecryptUnselectedFolderData() throws {
        let (session, _) = try fixture()
        let sync = try JSONDecoder().decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject: [
            "profile": ["id": "profile", "email": session.email],
            "folders": [["id": "unselected", "name": "undecryptable"]],
            "ciphers": [["id": "item", "type": 2,
                "name": try session.userKey.encrypt(Data("Note".utf8)).serialized,
                "notes": try session.userKey.encrypt(Data("Generated note".utf8)).serialized]],
        ]))
        let exported = try ExportService.prepareNative(sync: sync, session: session, selectedIDs: ["item"])
        XCTAssertTrue(exported.data.accounts[0].collections.isEmpty)
        XCTAssertEqual(exported.data.accounts[0].items.count, 1)
    }
}
