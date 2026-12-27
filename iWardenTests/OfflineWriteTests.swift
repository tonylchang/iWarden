import WardenAPI
import WardenCrypto
import WardenStore
import WardenVault
import XCTest
@testable import iWarden

/// Phase C of offline editing: offline writes queue the already-encrypted
/// request and apply it optimistically to the cache. Enforces the
/// OFFLINE_EDITING_SECURITY.md invariants (ciphertext-only payloads; org
/// targets refused).
@MainActor
final class OfflineWriteTests: XCTestCase {
    private func makeStore() throws -> VaultStore { try VaultStore(inMemory: true) }

    private func offlineSession(userKey: SymmetricCryptoKey, store: VaultStore) throws -> VaultSession {
        let environment = try ServerEnvironment.selfHosted(validating: "http://127.0.0.1:8888")
        let binding = try store.installGeneratedVaultBinding(profileId: "p1", email: "test@example.com",
            environment: environment, key: userKey)
        return VaultSession(
            client: nil, accessToken: nil, profileId: "p1",
            userKey: userKey, email: "test@example.com", items: [], folders: [], accountContext: binding
        )
    }

    func testOfflineCreateQueuesCiphertextAndAppliesToCache() async throws {
        let store = try makeStore()
        let userKey = try SymmetricCryptoKey.generate()
        let session = try offlineSession(userKey: userKey, store: store)
        let service = VaultService(store: store)

        var draft = ItemDraft()
        draft.name = "Offline Login"
        draft.username = "offline-user"
        draft.password = "offline-pass"
        try await service.createItem(draft: draft, name: "Offline Login", session: session)

        // Queued as a create with a local placeholder id…
        let queued = try store.pendingWrites(profileId: "p1")
        XCTAssertEqual(queued.count, 1)
        XCTAssertEqual(queued[0].operation, PendingWriteOperation.create.rawValue)
        XCTAssertTrue(queued[0].cipherId.hasPrefix("local-"))

        // …whose payload is ciphertext-only (security invariant 1).
        let payload = try XCTUnwrap(queued[0].payloadJSON)
        XCTAssertFalse(payload.contains("Offline Login"))
        XCTAssertFalse(payload.contains("offline-user"))
        XCTAssertFalse(payload.contains("offline-pass"))

        // …and applied optimistically to the cache, decryptable by this key.
        let cached = try store.ciphers(profileId: "p1")
        XCTAssertEqual(cached.count, 1)
        let name = try userKey.decryptUTF8(EncString(parsing: try XCTUnwrap(cached[0].name)))
        XCTAssertEqual(name, "Offline Login")
    }

    func testOfflineUpdateCarriesBaseRevisionForConflicts() async throws {
        let store = try makeStore()
        let userKey = try SymmetricCryptoKey.generate()
        let session = try offlineSession(userKey: userKey, store: store)
        let service = VaultService(store: store)

        let original = VaultItem(
            id: "c1", type: .login, name: "Old", username: nil, uri: nil, notes: nil,
            encryptedPassword: nil, favorite: false, folderId: nil,
            revisionDate: "2026-07-19T00:00:00Z",
            encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
            card: nil, identity: nil, fido2Credentials: nil, attachments: nil,
            collectionIds: nil, tags: []
        )
        var draft = ItemDraft.from(original, session: session)
        draft.name = "New Name"
        try await service.updateItem(original, draft: draft, name: "New Name", session: session)

        let queued = try store.pendingWrites(profileId: "p1")
        XCTAssertEqual(queued.map(\.operation), [PendingWriteOperation.update.rawValue])
        XCTAssertEqual(queued[0].cipherId, "c1")
        XCTAssertEqual(queued[0].baseRevisionDate, "2026-07-19T00:00:00Z",
                       "the drain needs the base revision for the server's conflict check")
        // Optimistic apply lands the new (encrypted) name in the cache.
        let cached = try store.ciphers(profileId: "p1").first { $0.cipherId == "c1" }
        let name = try userKey.decryptUTF8(EncString(parsing: try XCTUnwrap(cached?.name)))
        XCTAssertEqual(name, "New Name")
    }

    func testOfflineDeleteMarksCacheAndQueues() async throws {
        let store = try makeStore()
        let userKey = try SymmetricCryptoKey.generate()
        let session = try offlineSession(userKey: userKey, store: store)
        let service = VaultService(store: store)

        // Seed a cached personal item, then delete it offline.
        var draft = ItemDraft(); draft.name = "Doomed"
        try await service.createItem(draft: draft, name: "Doomed", session: session)
        let cipherId = try store.ciphers(profileId: "p1")[0].cipherId
        let item = VaultItem(
            id: cipherId, type: .login, name: "Doomed", username: nil, uri: nil, notes: nil,
            encryptedPassword: nil, favorite: false, folderId: nil, revisionDate: nil,
            encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
            card: nil, identity: nil, fido2Credentials: nil, attachments: nil,
            collectionIds: nil, tags: []
        )
        try await service.deleteItem(item, session: session)

        let queued = try store.pendingWrites(profileId: "p1")
        XCTAssertEqual(queued.map(\.operation),
                       [PendingWriteOperation.create.rawValue, PendingWriteOperation.softDelete.rawValue])
        XCTAssertNotNil(try store.ciphers(profileId: "p1").first?.deletedDate,
                        "the cached copy is marked trashed locally")
    }

    /// Security invariant 3: org-owned targets are refused offline.
    func testOfflineOrgWriteIsRefused() async throws {
        let store = try makeStore()
        let userKey = try SymmetricCryptoKey.generate()
        let orgKey = try SymmetricCryptoKey.generate()
        var session = try offlineSession(userKey: userKey, store: store)
        session.orgKeyring = OrgKeyring(keys: ["org-1": orgKey])

        let orgItem = VaultItem(
            id: "c1", type: .login, name: "Org Item", username: nil, uri: nil, notes: nil,
            encryptedPassword: nil, favorite: false, folderId: nil, revisionDate: nil,
            encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: "org-1",
            card: nil, identity: nil, fido2Credentials: nil, attachments: nil,
            collectionIds: nil, tags: []
        )
        let service = VaultService(store: store)
        var draft = ItemDraft.from(orgItem, session: session)
        draft.name = "Changed"

        do {
            try await service.updateItem(orgItem, draft: draft, name: "Changed", session: session)
            XCTFail("an offline org write must be refused")
        } catch is VaultService.NotOnline {
            // expected
        }
        XCTAssertEqual(try store.pendingWrites(profileId: "p1").count, 0)

        do {
            try await service.deleteItem(orgItem, session: session)
            XCTFail("an offline org delete must be refused")
        } catch is VaultService.NotOnline {}
        XCTAssertEqual(try store.pendingWrites(profileId: "p1").count, 0)
    }

    // MARK: Warm offline — signed in, then the server becomes unreachable

    /// A session that was online at unlock keeps its client (`canSync == true`)
    /// even after the server goes down. Round 18 found writes then errored and
    /// were *lost* instead of queued. A connectivity failure of the online
    /// attempt must divert to the offline queue.
    private func warmOfflineSession(userKey: SymmetricCryptoKey, store: VaultStore) throws -> VaultSession {
        // A real client whose requests always fail with a connectivity error.
        let client = try WardenClient(
            environment: .selfHosted(validating: "http://127.0.0.1:8888"),
            session: Self.unreachableSession()
        )
        var session = try offlineSession(userKey: userKey, store: store)
        session.client = client
        session.accessToken = "token"
        return session
    }

    func testWarmOfflineCreateQueuesInsteadOfLosingTheWrite() async throws {
        let store = try makeStore()
        let userKey = try SymmetricCryptoKey.generate()
        let session = try warmOfflineSession(userKey: userKey, store: store)
        let service = VaultService(store: store)

        var draft = ItemDraft()
        draft.name = "Warm Offline Create"
        draft.username = "u"; draft.password = "p"
        let outcome = try await service.createItem(draft: draft, name: "Warm Offline Create", session: session)

        XCTAssertEqual(outcome, .queued)
        XCTAssertEqual(try store.pendingWrites(profileId: "p1").count, 1)
        XCTAssertEqual(try store.ciphers(profileId: "p1").count, 1) // optimistic apply
    }

    func testWarmOfflineUpdateAndDeleteQueue() async throws {
        let store = try makeStore()
        let userKey = try SymmetricCryptoKey.generate()
        let session = try warmOfflineSession(userKey: userKey, store: store)
        let service = VaultService(store: store)

        let item = VaultItem(
            id: "c1", type: .login, name: "Existing", username: nil, uri: nil, notes: nil,
            encryptedPassword: nil, favorite: false, folderId: nil, revisionDate: "2026-01-01T00:00:00Z",
            encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
            card: nil, identity: nil, fido2Credentials: nil, attachments: nil,
            collectionIds: nil, tags: []
        )
        var draft = ItemDraft.from(item, session: session)
        draft.name = "Existing (edited)"
        let updateOutcome = try await service.updateItem(item, draft: draft, name: "Existing (edited)", session: session)
        XCTAssertEqual(updateOutcome, .queued)

        let deleteOutcome = try await service.deleteItem(item, session: session)
        XCTAssertEqual(deleteOutcome, .queued)

        XCTAssertEqual(try store.pendingWrites(profileId: "p1").count, 2)
    }

    /// The distinction that matters: a *reachable* server that rejects a write
    /// (HTTP 4xx) must NOT be mistaken for offline — the error surfaces, nothing
    /// is queued (a 401 belongs to token refresh, a 400 is a real rejection).
    func testWarmServerRejectionDoesNotQueue() async throws {
        let store = try makeStore()
        let userKey = try SymmetricCryptoKey.generate()
        let client = try WardenClient(
            environment: .selfHosted(validating: "http://127.0.0.1:8888"),
            session: Self.rejectingSession(status: 400)
        )
        var session = try offlineSession(userKey: userKey, store: store)
        session.client = client
        session.accessToken = "token"
        let service = VaultService(store: store)

        var draft = ItemDraft()
        draft.name = "Rejected"; draft.username = "u"; draft.password = "p"
        do {
            _ = try await service.createItem(draft: draft, name: "Rejected", session: session)
            XCTFail("a server rejection must surface, not queue")
        } catch {
            // expected — surfaced, not swallowed
        }
        XCTAssertEqual(try store.pendingWrites(profileId: "p1").count, 0)
        XCTAssertEqual(try store.ciphers(profileId: "p1").count, 0)
    }

    // MARK: URLProtocol stubs

    private static func unreachableSession() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [UnreachableURLProtocol.self]
        return URLSession(configuration: config)
    }

    private static func rejectingSession(status: Int) -> URLSession {
        RejectingURLProtocol.status = status
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [RejectingURLProtocol.self]
        return URLSession(configuration: config)
    }
}

/// Fails every request the way an unreachable server does.
private final class UnreachableURLProtocol: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
    }
    override func stopLoading() {}
}

/// Answers every request with an HTTP error status (server reachable, rejects).
private final class RejectingURLProtocol: URLProtocol {
    nonisolated(unsafe) static var status = 400
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let response = HTTPURLResponse(
            url: request.url!, statusCode: Self.status, httpVersion: nil, headerFields: nil
        )!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("{\"error\":\"bad request\"}".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}
