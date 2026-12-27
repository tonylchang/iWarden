import Foundation
import WardenAPI
import WardenCrypto
import WardenStore
import WardenSecurity
import WardenVault
import XCTest
@testable import iWarden

@MainActor
final class WriteLifecycleTests: XCTestCase {
    func testOldSessionCannotQueueAnEditAfterAnotherStoreReplacesItsKey() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: "queue-key-binding-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appending(path: "vault.store")
        let store = try VaultStore(directURL: url)
        let server = ControlledHTTP()
        var offline = try server.boundVaultSession(store: store, profileId: "p")
        offline.client = nil
        offline.accessToken = nil
        let competingStore = try VaultStore(directURL: url)
        _ = try server.boundVaultSession(store: competingStore, profileId: "p")
        var draft = ItemDraft()
        draft.name = "Generated edit from old key"
        do {
            _ = try await VaultService(store: store).createItem(draft: draft, name: draft.name, session: offline)
            XCTFail("A stale session must not save old-key ciphertext to the new account cache")
        } catch VaultUnlockError.accountChanged {}
        XCTAssertTrue(try competingStore.pendingWrites(profileId: "p").isEmpty)
        XCTAssertTrue(try competingStore.ciphers(profileId: "p").isEmpty)
        XCTAssertEqual(server.requestCount, 0)
    }

    func testFolderWriteHoldsSharedSecurityAccessThroughResponse() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: "folder-security-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = try VaultStore(directURL: directory.appending(path: "vault.store"))
        let security = try XCTUnwrap(store.accountSecurityLockURL)
        let server = ControlledHTTP()
        let session = try server.boundVaultSession(store: store, profileId: "folder-test")
        let service = VaultService(store: store)
        let work = Task { try await service.createFolder(named: "Generated folder", session: session) }
        defer { work.cancel() }
        try await server.waitForRequest("/api/folders")
        XCTAssertThrowsError(try ProcessFileLock.withLock(at: security, timeout: .zero) {})
        server.reply("/api/folders", data: Data(#"{"id":"generated-folder","name":"encrypted name"}"#.utf8))
        try await work.value
        XCTAssertNoThrow(try ProcessFileLock.withLock(at: security, timeout: .zero) {})
    }

    func testLockAtAttachmentTicketStopsBeforeSendingTheBlob() async throws {
        let server = ControlledHTTP()
        let store = try VaultStore(inMemory: true)
        let session = try server.boundVaultSession(store: store, profileId: "attachment-test")
        let ticket = "/api/ciphers/item/attachment/v2"
        server.respondAutomatically("/api/ciphers/item/attachment/blob", data: Data())
        let work = Task {
            try await VaultService(store: store).withOnlineMutation(session: session) { client, token, _ in
                try await AttachmentEngine.upload(fileName: "generated.txt", data: Data("fixture".utf8),
                    cipherId: "item", userKey: session.userKey, client: client, accessToken: token,
                    authorization: session.authorization)
            }
        }
        defer { work.cancel() }
        try await server.waitForRequest(ticket)
        session.authorization.revoke()
        server.reply(ticket, data: Data(#"{"attachmentId":"blob","fileUploadType":0}"#.utf8))
        do {
            _ = try await work.value
            XCTFail("A revoked upload must stop before sending the blob")
        } catch is CancellationError {}
        XCTAssertEqual(server.requestCount, 1)
    }

    func testLockAtAttachmentDownloadTicketStopsBeforeFetchingTheBlob() async throws {
        let server = ControlledHTTP()
        let store = try VaultStore(inMemory: true)
        let session = try server.boundVaultSession(store: store, profileId: "attachment-read-test")
        let client = try XCTUnwrap(session.client)
        let token = try XCTUnwrap(session.accessToken)
        let fileName = try session.userKey.encrypt(Data("generated.txt".utf8)).serialized
        let attachment = Attachment(id: "generated", url: nil, fileName: fileName, key: nil, size: nil, sizeName: nil)
        let ticket = "/api/ciphers/item/attachment/generated"
        server.respondAutomatically("/generated-attachment", data: try session.userKey.encrypt(Data("fixture".utf8)).bufferRepresentation)
        let work = Task {
            try await AttachmentEngine.download(attachment, cipherId: "item", userKey: session.userKey,
                client: client, accessToken: token, authorization: session.authorization)
        }
        defer { work.cancel() }
        try await server.waitForRequest(ticket)
        session.authorization.revoke()
        server.reply(ticket, data: try JSONSerialization.data(withJSONObject: [
            "url": server.url.appending(path: "generated-attachment").absoluteString,
        ]))
        do {
            _ = try await work.value
            XCTFail("A revoked download must stop before fetching the blob")
        } catch is CancellationError {}
        XCTAssertEqual(server.requestCount, 1)
    }

    func testLockAtFileSendTicketStopsBeforeSendingTheBlob() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: "file-send-security-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = try VaultStore(directURL: directory.appending(path: "vault.store"))
        let security = try XCTUnwrap(store.accountSecurityLockURL)
        let server = ControlledHTTP()
        let session = try server.boundVaultSession(store: store, profileId: "file-send-test")
        let service = VaultService(store: store)
        let ticket = "/api/sends/file/v2"
        server.respondAutomatically("/api/sends/generated-send/file/generated-file", data: Data())
        let work = Task {
            try await service.withOnlineMutation(session: session) { client, token, _ in
                try await SendEngine.createFileSend(name: "Generated Send", fileName: "generated.txt",
                    data: Data("fixture".utf8), deletionDate: .now.addingTimeInterval(3600),
                    userKey: session.userKey, client: client, accessToken: token,
                    authorization: session.authorization)
            }
        }
        defer { work.cancel() }
        try await server.waitForRequest(ticket)
        XCTAssertThrowsError(try ProcessFileLock.withLock(at: security, timeout: .zero) {})
        session.authorization.revoke()
        server.reply(ticket, data: Data(#"{"fileUploadType":0,"sendResponse":{"id":"generated-send","type":1,"file":{"id":"generated-file","fileName":"generated"}}}"#.utf8))
        do {
            _ = try await work.value
            XCTFail("A revoked file Send must stop before sending the blob")
        } catch is CancellationError {}
        XCTAssertEqual(server.requestCount, 1)
        XCTAssertNoThrow(try ProcessFileLock.withLock(at: security, timeout: .zero) {})
    }

    private func fixture() throws -> (VaultStore, VaultSession, ControlledHTTP) {
        let store = try VaultStore(inMemory: true)
        let server = ControlledHTTP()
        let session = try server.boundVaultSession(store: store, profileId: "p")
        return (store, session, server)
    }

    private func perform(_ operation: String, store: VaultStore, session: VaultSession) async throws {
        let service = VaultService(store: store)
        var draft = ItemDraft()
        draft.name = "Pending save"
        draft.password = "secret"
        let request = try service.makeWriteRequest(draft: draft, name: draft.name, original: nil, session: session)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(request)) as? [String: Any])
        object["id"] = "item"
        let sync = try JSONDecoder().decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject: [
            "profile": ["id": "p", "email": "p@test.invalid"], "folders": [],
            "ciphers": [object],
        ]))
        let item = try XCTUnwrap(VaultItem.items(from: sync, userKey: session.userKey).first)
        switch operation {
        case "create": try await service.createItem(draft: draft, name: draft.name, session: session)
        case "update": try await service.updateItem(item, draft: draft, name: draft.name, session: session)
        default: try await service.deleteItem(item, session: session)
        }
    }

    private func path(_ operation: String) -> String {
        operation == "create" ? "/api/ciphers" : operation == "update" ? "/api/ciphers/item" : "/api/ciphers/item/delete"
    }

    func testDefiniteTLSAndURLFailuresDoNotBecomeOfflineWrites() async throws {
        for operation in ["create", "update", "delete"] {
            for code in [URLError.serverCertificateUntrusted, .badURL] {
                let (store, session, server) = try fixture()
                let work = Task { try await self.perform(operation, store: store, session: session) }
                try await server.waitForRequest(path(operation))
                server.fail(path(operation), error: URLError(code))
                if case .success = await work.result { XCTFail("\(operation)/\(code) must fail rather than queue") }
                XCTAssertEqual(try store.pendingWrites(profileId: "p").count, 0)
                XCTAssertEqual(try store.ciphers(profileId: "p").count, 0)
            }
        }
    }

    func testCallerCancellationAfterSendRetainsTheExistingDeliveryRecord() async throws {
        let (store, session, server) = try fixture()
        let work = Task { try await self.perform("create", store: store, session: session) }
        try await server.waitForRequest(path("create"))
        work.cancel()
        if case .success = await work.result { XCTFail("cancelled operation must fail") }
        XCTAssertEqual(try store.pendingWrites(profileId: "p").count, 1)
        XCTAssertNotNil(try store.pendingWriteAttempt(profileId: "p"))
        try await server.waitForStop(path("create"))
    }

    func testRevokedSaveRetainsOnlyTheIntentJournaledBeforeSending() async throws {
        for operation in ["create", "update", "delete"] {
            let (store, session, server) = try fixture()
            let work = Task { try await self.perform(operation, store: store, session: session) }
            try await server.waitForRequest(path(operation))
            session.authorization.revoke()
            server.fail(path(operation), error: URLError(.networkConnectionLost))
            if case .success = await work.result { XCTFail("a revoked save must not queue") }
            XCTAssertEqual(try store.pendingWrites(profileId: "p").count, 1)
            XCTAssertNotNil(try store.pendingWriteAttempt(profileId: "p"))
            XCTAssertEqual(server.requestCount, 1)
        }
    }

    func testLostDirectSaveReplyDoesNotBecomeAnAutomaticSecondMutation() async throws {
        for operation in ["create", "update", "delete"] {
            let (store, session, server) = try fixture()
            let work = Task { try await self.perform(operation, store: store, session: session) }
            try await server.waitForRequest(path(operation))
            XCTAssertEqual(try store.pendingWrites(profileId: "p").count, 1)
            XCTAssertNotNil(try store.pendingWriteAttempt(profileId: "p"))
            server.fail(path(operation), error: URLError(.networkConnectionLost))
            if case .success = await work.result { XCTFail("The server outcome is unknown") }
            let sync = SyncService(store: store, tokenVault: TokenVault(keychain: MemoryKeychain()))
            _ = try? await sync.drainPendingWrites(session: session, client: session.client!, accessToken: "access")
            XCTAssertEqual(server.requestCount, 1)
            XCTAssertEqual(try store.pendingWrites(profileId: "p").count, 1)
        }
    }

    func testGenuineConnectivityFailureStillQueuesEncryptedSave() async throws {
        let (store, session, server) = try fixture()
        let work = Task { try await self.perform("create", store: store, session: session) }
        try await server.waitForRequest(path("create"))
        server.fail(path("create"), error: URLError(.notConnectedToInternet))
        try await work.value
        let write = try XCTUnwrap(store.pendingWrites(profileId: "p").first)
        XCTAssertFalse(try XCTUnwrap(write.payloadJSON).contains("secret"))
    }
}
