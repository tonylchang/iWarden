import Foundation
import LocalAuthentication
import WardenAPI
import WardenCrypto
import WardenSecurity
import WardenStore
import WardenVault
import XCTest
@testable import iWarden

/// Saves that meet an expired access token, and edits queued behind each other.
@MainActor
final class WriteRetryTests: XCTestCase {
    private final class Keys: KeychainClient, @unchecked Sendable {
        func set(_ data: Data, for key: KeychainKey) throws {}
        func data(for key: KeychainKey, context: LAContext?) throws -> Data? { nil }
        func containsItem(for key: KeychainKey) throws -> Bool { false }
        func removeItem(for key: KeychainKey) throws {}
    }
    private final class Refreshes { var count = 0 }
    private let created = Data(#"{"id":"new","type":1}"#.utf8)

    private func fixture() throws -> (VaultStore, ControlledHTTP, VaultSession) {
        let store = try VaultStore(inMemory: true); let server = ControlledHTTP()
        return (store, server, try server.boundVaultSession(store: store, profileId: "p"))
    }
    private func service(_ store: VaultStore, _ refreshes: Refreshes, succeeds: Bool = true) -> VaultService {
        VaultService(store: store) { session in
            refreshes.count += 1
            guard succeeds else { return nil }
            var updated = session; updated.accessToken = "fresh"
            return updated
        }
    }
    private func draft() -> ItemDraft {
        var draft = ItemDraft(); draft.name = "New login"; draft.password = "generated"
        return draft
    }

    // MARK: Expired token

    func testPersonalSaveRefreshesAnExpiredTokenAndRetriesOnce() async throws {
        let (store, server, session) = try fixture(); let refreshes = Refreshes()
        let work = Task { try await service(store, refreshes).createItem(draft: draft(), name: "New login", session: session) }
        try await server.waitForRequest("/api/ciphers")
        server.reply("/api/ciphers", data: Data(), status: 401)
        try await server.waitForRequest("/api/ciphers")
        server.reply("/api/ciphers", data: created)
        let outcome = try await work.value
        XCTAssertEqual(outcome, .sent)
        XCTAssertEqual(refreshes.count, 1)
        XCTAssertEqual(server.requestCount, 2)
        XCTAssertTrue(try store.pendingWrites(profileId: "p").isEmpty)
    }

    func testPersonalSaveIsKeptWhenTheTokenCannotBeRefreshed() async throws {
        for (succeeds, requests) in [(false, 1), (true, 2)] {
            let (store, server, session) = try fixture(); let refreshes = Refreshes()
            let work = Task { try await service(store, refreshes, succeeds: succeeds)
                .createItem(draft: draft(), name: "New login", session: session) }
            for _ in 0..<requests {
                try await server.waitForRequest("/api/ciphers")
                server.reply("/api/ciphers", data: Data(), status: 401)
            }
            let outcome = try await work.value
            XCTAssertEqual(outcome, .queued)
            XCTAssertEqual(server.requestCount, requests, "one retry at most")
            XCTAssertNil(try store.pendingWriteAttempt(profileId: "p"))
            XCTAssertEqual(try store.pendingWrites(profileId: "p").count, 1)
            XCTAssertEqual(try store.ciphers(profileId: "p").count, 1, "the saved item is visible")
        }
    }

    func testOnlineOnlyWriteRefreshesAndRetriesOnce() async throws {
        let (store, server, session) = try fixture(); let refreshes = Refreshes()
        let work = Task { try await service(store, refreshes).createFolder(named: "Work", session: session) }
        try await server.waitForRequest("/api/folders")
        server.reply("/api/folders", data: Data(), status: 401)
        try await server.waitForRequest("/api/folders")
        server.reply("/api/folders", data: Data(), status: 401)
        do { try await work.value; XCTFail("a second 401 must surface") }
        catch WardenAPIError.httpFailure(401, _) {}
        XCTAssertEqual(refreshes.count, 1)
        XCTAssertEqual(server.requestCount, 2)
    }

    /// Rerunning a half-finished operation could create something twice.
    func testAnOperationTheServerPartlyAcceptedIsNotRepeated() async throws {
        let (store, server, session) = try fixture(); let refreshes = Refreshes()
        let work = Task {
            try await service(store, refreshes).withOnlineMutation(session: session) { client, token, _ in
                try await client.archiveCipher(id: "one", accessToken: token)
                try await client.archiveCipher(id: "two", accessToken: token)
            }
        }
        try await server.waitForRequest("/api/ciphers/one/archive")
        server.reply("/api/ciphers/one/archive", data: Data("{}".utf8))
        try await server.waitForRequest("/api/ciphers/two/archive")
        server.reply("/api/ciphers/two/archive", data: Data(), status: 401)
        do { try await work.value; XCTFail("must surface") } catch WardenAPIError.httpFailure(401, _) {}
        XCTAssertEqual(refreshes.count, 0)
        XCTAssertEqual(server.requestCount, 2)
    }

    // MARK: Queued edits

    private func queueEdit(_ password: String, store: VaultStore, session: VaultSession) async throws {
        var offline = session; offline.client = nil; offline.accessToken = nil
        let item = try XCTUnwrap(VaultItem.items(fromStored: store.ciphers(profileId: "p"), userKey: session.userKey).first)
        var draft = ItemDraft.from(item, session: session); draft.password = password
        let outcome = try await VaultService(store: store).updateItem(item, draft: draft, name: item.name, session: offline)
        XCTAssertEqual(outcome, .queued)
    }
    private func sent(_ server: ControlledHTTP) throws -> CipherWriteRequest {
        try JSONDecoder().decode(CipherWriteRequest.self, from: XCTUnwrap(server.body("/api/ciphers/c1")))
    }
    private func seed(_ store: VaultStore, _ session: VaultSession) throws {
        let name = try session.userKey.encrypt(Data("Bank".utf8)).serialized
        try store.upsertCipher(profileId: "p", cipher: JSONDecoder().decode(Cipher.self,
            from: Data(#"{"id":"c1","type":1,"name":"\#(name)","revisionDate":"r0","login":{}}"#.utf8)))
    }

    func testTwoOfflineEditsArriveAsOneUpdate() async throws {
        let (store, server, session) = try fixture()
        try seed(store, session)
        try await queueEdit("first", store: store, session: session)
        try await queueEdit("second", store: store, session: session)
        let sync = SyncService(store: store, tokenVault: TokenVault(keychain: Keys()))
        server.respondAutomatically("/api/ciphers/c1", data: Data(#"{"id":"c1","type":1,"revisionDate":"r1"}"#.utf8))
        let changed = try await sync.drainPendingWrites(session: session, client: XCTUnwrap(session.client), accessToken: "t")
        XCTAssertTrue(changed)
        XCTAssertEqual(server.requestCount, 2, "reads the item, then sends one update; no conflict copy")
        XCTAssertEqual(try sent(server).lastKnownRevisionDate, "r0")
        XCTAssertEqual(try session.userKey.decryptUTF8(EncString(parsing: XCTUnwrap(sent(server).login?.password))), "second")
        XCTAssertTrue(try store.pendingWrites(profileId: "p").isEmpty)
    }

    /// Rows cached before history was stored have none, and 1.3.3 queued its
    /// edits without it. The server's list must survive either way.
    func testAQueuedEditKeepsHistoryTheCacheNeverHad() async throws {
        let (store, server, session) = try fixture()
        func enc(_ text: String) throws -> String { try session.userKey.encrypt(Data(text.utf8)).serialized }
        var item: [String: Any] = try ["id": "c1", "type": 1, "name": enc("Bank"), "revisionDate": "r0",
                                       "login": ["password": enc("current")]]
        try store.upsertCipher(profileId: "p", cipher: JSONDecoder().decode(Cipher.self,
            from: JSONSerialization.data(withJSONObject: item)))
        try await queueEdit("next", store: store, session: session)
        item["passwordHistory"] = try (1...5).map { ["lastUsedDate": "2026-0\($0)-01T00:00:00Z", "password": try enc("p\($0)")] }
        server.respondAutomatically("/api/ciphers/c1", data: try JSONSerialization.data(withJSONObject: item))
        _ = try await SyncService(store: store, tokenVault: TokenVault(keychain: Keys()))
            .drainPendingWrites(session: session, client: XCTUnwrap(session.client), accessToken: "t")
        XCTAssertEqual(try sent(server).passwordHistory?.map { try session.userKey.decryptUTF8(EncString(parsing: $0.password)) },
                       ["current", "p5", "p4", "p3", "p2"])
        XCTAssertTrue(try store.pendingWrites(profileId: "p").isEmpty)
    }

    /// The editor can be open while the first sync fills the history in.
    func testAnEditorOpenedBeforeTheBackfillStillKeepsHistory() async throws {
        let (store, server, session) = try fixture()
        func enc(_ text: String) throws -> String { try session.userKey.encrypt(Data(text.utf8)).serialized }
        for type in [1, 2] {
            var object: [String: Any] = try ["id": "c1", "type": type, "name": enc("Bank"), "revisionDate": "r0"]
            if type == 1 { object["login"] = ["password": try enc("current")] } else { object["secureNote"] = ["type": 0] }
            func cached() throws -> VaultItem {
                try store.upsertCipher(profileId: "p", cipher: JSONDecoder().decode(Cipher.self,
                    from: JSONSerialization.data(withJSONObject: object)))
                return try XCTUnwrap(VaultItem.items(fromStored: store.ciphers(profileId: "p"), userKey: session.userKey).first)
            }
            let opened = try cached()
            object["passwordHistory"] = [["lastUsedDate": "2026-01-01T00:00:00Z", "password": try enc("older")]]
            var online = session; online.allItems = [try cached()]
            server.respondAutomatically("/api/ciphers/c1", data: Data(#"{"id":"c1","type":1,"revisionDate":"r1"}"#.utf8))
            _ = try await VaultService(store: store).updateItem(opened, draft: ItemDraft.from(opened, session: online),
                                                               name: "Renamed", session: online)
            XCTAssertEqual(try sent(server).passwordHistory?.map { try session.userKey.decryptUTF8(EncString(parsing: $0.password)) },
                           ["older"], "type \(type)")
        }
    }

    /// 1.3.3 built each queued edit from a cache without history, so each one
    /// carries only the password it replaced, and a later edit may carry none.
    func testEveryQueuedEditContributesItsHistory() async throws {
        for operation in [PendingWriteOperation.update, .create] {
            let (store, server, session) = try fixture()
            func enc(_ text: String) throws -> String { try session.userKey.encrypt(Data(text.utf8)).serialized }
            let target = operation == .create ? "local-1" : "c1"
            for (index, replaced) in ["first", "second", nil].enumerated() {
                var request = CipherWriteRequest(type: 1, name: try enc("Bank"), favorite: replaced == nil)
                request.passwordHistory = try replaced.map {
                    [PasswordHistoryEntry(lastUsedDate: "2026-02-0\(index + 1)T00:00:00Z", password: try enc($0))]
                }
                _ = try store.appendPendingWrite(accountProfileId: "p", operation: index == 0 ? operation : .update,
                    cipherId: target, payloadJSON: String(decoding: JSONEncoder().encode(request), as: UTF8.self),
                    baseRevisionDate: "r0")
            }
            let path = operation == .create ? "/api/ciphers" : "/api/ciphers/c1"
            server.respondAutomatically(path, data: try JSONSerialization.data(withJSONObject: ["id": "c1", "type": 1,
                "passwordHistory": [["lastUsedDate": "2026-01-01T00:00:00Z", "password": try enc("server")]]]))
            _ = try await SyncService(store: store, tokenVault: TokenVault(keychain: Keys()))
                .drainPendingWrites(session: session, client: XCTUnwrap(session.client), accessToken: "t")
            let request = try JSONDecoder().decode(CipherWriteRequest.self, from: XCTUnwrap(server.body(path)))
            XCTAssertTrue(request.favorite, "the last edit still decides everything else")
            XCTAssertEqual(try request.passwordHistory?.map { try session.userKey.decryptUTF8(EncString(parsing: $0.password)) },
                           operation == .create ? ["second", "first"] : ["second", "first", "server"])
        }
    }

    /// Without the server's list the edit waits. A refusal alone doesn't prove
    /// the item is gone (Vaultwarden answers 400 for a missing one), so the
    /// full sync decides: its copy supplies the history, and only an item it
    /// lacks becomes a conflict copy.
    func testARefusedItemReadNeverSendsAnIncompleteHistory() async throws {
        enum Pull { case has, lacks, fails }
        for (status, pull) in [(500, Pull.has)] + [400, 403, 404].flatMap({ status in [Pull.has, .lacks, .fails].map { (status, $0) } }) {
            let label = "\(status) \(pull)"
            let (store, server, session) = try fixture()
            try seed(store, session)
            try await queueEdit("next", store: store, session: session)
            let older = try session.userKey.encrypt(Data("older".utf8)).serialized
            let item: [String: Any] = ["id": "c1", "type": 1, "revisionDate": "r0",
                "passwordHistory": [["lastUsedDate": "2026-01-01T00:00:00Z", "password": older]]]
            server.respondAutomatically("/api/ciphers", data: created)
            let sync = SyncService(store: store, tokenVault: TokenVault(keychain: Keys())), client = try XCTUnwrap(session.client)
            let drain = Task { try await sync.drainPendingWrites(session: session, client: client, accessToken: "t") }
            try await server.waitForRequest("/api/ciphers/c1")
            server.reply("/api/ciphers/c1", data: Data(), status: status)
            if status != 500 {
                try await server.waitForRequest("/api/sync")
                server.reply("/api/sync", data: try JSONSerialization.data(withJSONObject: [
                    "profile": ["id": "p", "email": session.email, "key": XCTUnwrap(store.account(profileId: "p")).protectedUserKey],
                    "folders": [], "ciphers": pull == .has ? [item] : []]), status: pull == .fails ? 500 : 200)
                if pull != .fails {
                    try await server.waitForRequest("/api/ciphers/c1")
                    server.reply("/api/ciphers/c1", data: Data(#"{"id":"c1","type":1}"#.utf8), status: pull == .has ? 200 : 404)
                }
            }
            _ = try await drain.value
            let waits = status == 500 || pull == .fails
            XCTAssertNil(try store.pendingWriteAttempt(profileId: "p"), label)
            XCTAssertEqual(try store.pendingWrites(profileId: "p").count, waits ? 1 : 0, label)
            XCTAssertEqual(server.requestedPaths.contains("/api/ciphers"), !waits && pull == .lacks, label)
            if waits { XCTAssertEqual(server.requestedPaths.filter { $0 == "/api/ciphers/c1" }.count, 1, label) }
            if !waits, pull == .has { XCTAssertEqual(try sent(server).passwordHistory?.map(\.password), [older], label) }
        }
    }

    func testAnEditQueuedWhileAnotherIsBeingSentFollowsItsRevision() async throws {
        let (store, server, session) = try fixture()
        try seed(store, session)
        try await queueEdit("first", store: store, session: session)
        let sync = SyncService(store: store, tokenVault: TokenVault(keychain: Keys())), client = try XCTUnwrap(session.client)
        let drain = Task { try await sync.drainPendingWrites(session: session, client: client, accessToken: "t") }
        try await server.waitForRequest("/api/ciphers/c1")
        server.reply("/api/ciphers/c1", data: Data(#"{"id":"c1","type":1,"revisionDate":"r0"}"#.utf8))
        try await server.waitForRequest("/api/ciphers/c1")
        try await queueEdit("second", store: store, session: session)
        server.reply("/api/ciphers/c1", data: Data(#"{"id":"c1","type":1,"revisionDate":"r1"}"#.utf8))
        _ = try await drain.value
        XCTAssertEqual(try store.pendingWrites(profileId: "p").map(\.baseRevisionDate), ["r1"])

        server.respondAutomatically("/api/ciphers/c1", data: Data(#"{"id":"c1","type":1,"revisionDate":"r2"}"#.utf8))
        _ = try await sync.drainPendingWrites(session: session, client: client, accessToken: "t")
        XCTAssertEqual(try sent(server).lastKnownRevisionDate, "r1")
        XCTAssertEqual(server.requestCount, 4, "each update reads the item first")
    }
}
