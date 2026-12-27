import Foundation
import LocalAuthentication
import WardenAPI
import WardenCrypto
import WardenSecurity
import WardenStore
import WardenVault
import XCTest
@testable import iWarden

/// Requests are held at the actual URLSession boundary, then completed in a
/// chosen order. No live server, sleeps, or real account state is involved.
@MainActor
final class SyncLifecycleTests: XCTestCase {
    func testOldLegacySnapshotCannotReplaceTheNewKeyCache() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: "sync-key-binding-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appending(path: "vault.store")
        let store = try VaultStore(directURL: url)
        let server = ControlledHTTP()
        let old = try server.boundVaultSession(store: store, profileId: "p")
        let service = SyncService(store: store, tokenVault: TokenVault(keychain: MemoryKeychain()))
        let task = Task { try await service.resync(session: old, client: XCTUnwrap(old.client), accessToken: "fixture access") }
        defer { task.cancel() }
        try await server.waitForRequest("/api/accounts/revision-date")
        server.reply("/api/accounts/revision-date", data: Data("2000".utf8))
        try await server.waitForRequest("/api/sync")
        let snapshot = try JSONSerialization.data(withJSONObject: [
            "profile": ["id": "p", "email": old.email], "folders": [],
            "ciphers": [["id": "old", "type": 1, "name": try old.userKey.encrypt(Data("Old snapshot".utf8)).serialized]],
        ])
        let second = try VaultStore(directURL: url)
        _ = try server.boundVaultSession(store: second, profileId: "p")
        server.reply("/api/sync", data: snapshot)
        if case .success = await task.result { XCTFail("A legacy snapshot under the old key must be rejected") }
        XCTAssertTrue(try second.ciphers(profileId: "p").isEmpty)
    }

    private func fixture(wrapping: String = "unused", kdf: PreloginResponse = .init(configuration: .pbkdf2(iterations: 1000)),
                         userKey: SymmetricCryptoKey? = nil) throws -> (VaultStore, VaultSession, SyncService, ControlledHTTP) {
        let key = try userKey ?? SymmetricCryptoKey.generate()
        let store = try VaultStore(inMemory: true)
        let server = ControlledHTTP()
        let environment = ServerEnvironment.selfHosted(server.url)
        let sync = try response(key: key, name: "Cached")
        try store.saveSession(profileId: "p", email: "p@test.invalid", environment: environment,
            kdf: kdf, protectedUserKey: wrapping, encryptedPrivateKey: nil,
            sync: sync, syncDate: .now, serverRevisionMs: 1000)
        let tokenVault = TokenVault(keychain: MemoryKeychain())
        try tokenVault.setRefreshToken("original", profileId: "p")
        let client = WardenClient(environment: environment, session: server.session())
        let session = VaultSession(client: client, accessToken: "access", profileId: "p", userKey: key,
            email: "p@test.invalid", items: [], folders: [],
            accountContext: try VaultAccountContext(XCTUnwrap(store.account(profileId: "p"))))
        let service = SyncService(store: store, tokenVault: tokenVault,
            makeClient: { environment in WardenClient(environment: environment, session: server.session()) })
        return (store, session, service, server)
    }

    private func response(key: SymmetricCryptoKey, name: String) throws -> SyncResponse {
        try JSONDecoder().decode(SyncResponse.self, from: responseData(key: key, name: name))
    }

    private func responseData(key: SymmetricCryptoKey, name: String) throws -> Data {
        try JSONSerialization.data(withJSONObject: [
            "profile": ["id": "p", "email": "p@test.invalid"], "folders": [],
            "ciphers": [["id": "item", "type": 1, "name": try key.encrypt(Data(name.utf8)).serialized]],
        ])
    }

    func testRevokedResponseCannotReplaceCache() async throws {
        let (store, session, service, server) = try fixture()
        server.respondAutomatically("/api/accounts/revision-date", data: Data("2000".utf8))
        let request = Task { try await service.resync(session: session, client: session.client!, accessToken: "access") }
        try await server.waitForRequest("/api/sync")
        session.authorization.revoke()
        server.reply("/api/sync", data: try responseData(key: session.userKey, name: "Stale"))
        if case .success = await request.result { XCTFail("revoked sync must not succeed") }
        let cipher = try XCTUnwrap(store.ciphers(profileId: "p").first)
        XCTAssertEqual(try session.userKey.decryptUTF8(EncString(parsing: XCTUnwrap(cipher.name))), "Cached")
        XCTAssertEqual(server.requestedPaths, ["/api/accounts/revision-date", "/api/sync"])
    }

    // MARK: Skipping unneeded pulls

    func testUnchangedServerIsNotPulledAgain() async throws {
        let (store, session, service, server) = try fixture()
        var current = session; current.serverRevisionMs = 1000
        server.respondAutomatically("/api/accounts/revision-date", data: Data("1000".utf8))
        let result = try await service.resyncIfChanged(session: current, client: XCTUnwrap(session.client), accessToken: "access")
        XCTAssertNil(result)
        XCTAssertEqual(server.requestedPaths, ["/api/accounts/revision-date"])
        XCTAssertEqual(try store.ciphers(profileId: "p").count, 1)
    }

    func testAChangeAnUnknownRevisionOrAFailedCheckStillPulls() async throws {
        for (known, reply, expected) in [(1000, "2000", 2000), (nil, "1000", 1000), (1000, "unsupported", nil)] as [(Int64?, String, Int64?)] {
            let (store, session, service, server) = try fixture()
            var current = session; current.serverRevisionMs = known
            server.respondAutomatically("/api/accounts/revision-date", data: Data(reply.utf8))
            server.respondAutomatically("/api/sync", data: try responseData(key: session.userKey, name: "Newer"))
            let result = try await service.resyncIfChanged(session: current, client: XCTUnwrap(session.client), accessToken: "access")
            XCTAssertEqual(result?.items.map(\.name), ["Newer"], reply)
            XCTAssertEqual(result?.serverRevisionMs, expected)
            XCTAssertEqual(try store.account(profileId: "p")?.serverRevisionMs, expected ?? 1000)
            XCTAssertEqual(server.requestedPaths, ["/api/accounts/revision-date", "/api/sync"],
                "the revision is read first, so a change during the pull is never recorded as already here")
        }
    }

    /// Each timeout is 30 seconds, so a second request would double the wait.
    func testAnUnreachableServerIsAskedOnlyOnce() async throws {
        for onlyIfChanged in [false, true] {
            let (store, session, service, server) = try fixture()
            let client = try XCTUnwrap(session.client)
            let work = Task {
                if onlyIfChanged { _ = try await service.resyncIfChanged(session: session, client: client, accessToken: "access") }
                else { _ = try await service.resync(session: session, client: client, accessToken: "access") }
            }
            try await server.waitForRequest("/api/accounts/revision-date")
            // Answered at once if asked, so a wrong second request can't hang the test.
            server.respondAutomatically("/api/sync", data: try responseData(key: session.userKey, name: "Newer"))
            server.fail("/api/accounts/revision-date", error: URLError(.timedOut))
            do { try await work.value; XCTFail("the sync must report the failure") }
            catch { XCTAssertEqual((error as? URLError)?.code, .timedOut) }
            XCTAssertEqual(server.requestedPaths, ["/api/accounts/revision-date"])
            XCTAssertEqual(try store.account(profileId: "p")?.serverRevisionMs, 1000)
        }
    }

    func testAServerWithoutRevisionDatesStillSyncs() async throws {
        let (_, session, service, server) = try fixture()
        server.respondAutomatically("/api/sync", data: try responseData(key: session.userKey, name: "Newer"))
        let work = Task { try await service.resync(session: session, client: XCTUnwrap(session.client), accessToken: "access") }
        try await server.waitForRequest("/api/accounts/revision-date")
        server.reply("/api/accounts/revision-date", data: Data(), status: 404)
        let result = try await work.value
        XCTAssertEqual(result.items.map(\.name), ["Newer"])
        XCTAssertNil(result.serverRevisionMs)
    }

    func testARevokedSessionIsNotReportedAsCurrent() async throws {
        let (_, session, service, server) = try fixture()
        var current = session; current.serverRevisionMs = 1000
        let work = Task { try await service.resyncIfChanged(session: current, client: XCTUnwrap(session.client), accessToken: "access") }
        try await server.waitForRequest("/api/accounts/revision-date")
        session.authorization.revoke()
        server.reply("/api/accounts/revision-date", data: Data("1000".utf8))
        if case .success = await work.result { XCTFail("a locked session must not continue") }
        XCTAssertEqual(server.requestCount, 1)
    }

    func testUnsentEditsKeepTheNextSyncAFullPull() async throws {
        let (store, session, service, server) = try fixture()
        let payload = String(decoding: try JSONEncoder().encode(CipherWriteRequest(type: 1,
            name: session.userKey.encrypt(Data("Queued".utf8)).serialized)), as: UTF8.self)
        _ = try store.appendPendingWrite(accountProfileId: "p", operation: .create,
            cipherId: "local-1", payloadJSON: payload, baseRevisionDate: nil)
        server.respondAutomatically("/api/accounts/revision-date", data: Data("2000".utf8))
        server.respondAutomatically("/api/sync", data: try responseData(key: session.userKey, name: "Newer"))
        let result = try await service.resync(session: session, client: XCTUnwrap(session.client), accessToken: "access")
        XCTAssertEqual(Set(result.items.map(\.name)), ["Newer", "Queued"])
        XCTAssertNil(result.serverRevisionMs)
    }

    /// The cache doesn't store membership status, so an unlock that skips the
    /// pull must take the organization list from elsewhere or pull later.
    func testSkippingThePullAtUnlockKeepsTheOrganizationList() async throws {
        let listed = #","organizations":[{"id":"o","name":"Team","status":2,"enabled":true},{"id":"x","name":"Disabled","status":2,"enabled":false}]"#
        for (extra, names, revision) in [(listed, ["Team"], 1000), ("", [], nil)] as [(String, [String], Int64?)] {
            let (store, session, service, server) = try fixture()
            store.container.mainContext.insert(StoredOrganization(orgId: "o", accountProfileId: "p", name: "Team", wrappedKey: nil))
            try store.container.mainContext.save()
            let account = try XCTUnwrap(LockedAccount(stored: XCTUnwrap(store.account(profileId: "p"))))
            server.respondAutomatically("/identity/connect/token", data: tokenResponse)
            server.respondAutomatically("/api/accounts/profile", data: Data(#"{"id":"p","email":"p@test.invalid","key":"unused"\#(extra)}"#.utf8))
            server.respondAutomatically("/api/accounts/revision-date", data: Data("1000".utf8))
            let upgraded = await service.attemptOnlineUpgrade(account: account, session: session, isStillCurrent: { true })
            let result = try XCTUnwrap(upgraded)
            XCTAssertEqual(result.organizations.map(\.name), names)
            XCTAssertEqual(result.serverRevisionMs, revision, "unknown organizations must be pulled by the next check")
            XCTAssertFalse(server.requestedPaths.contains("/api/sync"))
        }
    }

    func testUnlockMetadataChangedDuringThePullCannotReplaceCache() async throws {
        let key = try SymmetricCryptoKey.generate()
        let master = try MasterKey.derive(masterPassword: "generated-password", salt: "initial unlock salt",
            kdf: .pbkdf2(iterations: 100000))
        let wrapped = try master.encryptUserKey(key).serialized
        let (store, session, service, server) = try fixture(wrapping: wrapped,
            kdf: .init(configuration: .pbkdf2(iterations: 100000), salt: "initial unlock salt"), userKey: key)
        let account = try XCTUnwrap(store.account(profileId: "p"))
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: responseData(key: session.userKey, name: "Stale")) as? [String: Any])
        object["userDecryption"] = ["masterPasswordUnlock": ["salt": "initial unlock salt",
            "kdf": ["kdfType": 0, "iterations": 100000], "masterKeyWrappedUserKey": wrapped]]
        let task = Task { try await service.resync(session: session, client: session.client!, accessToken: "access") }
        try await server.waitForRequest("/api/accounts/revision-date")
        server.reply("/api/accounts/revision-date", data: Data("1000".utf8))
        try await server.waitForRequest("/api/sync")
        account.masterPasswordSalt = "changed unlock salt"
        try store.container.mainContext.save()
        server.reply("/api/sync", data: try JSONSerialization.data(withJSONObject: object))
        if case .success = await task.result { XCTFail("Snapshot ownership must be rechecked after every suspension") }
        let cached = try XCTUnwrap(store.ciphers(profileId: "p").first?.name)
        XCTAssertEqual(try session.userKey.decryptUTF8(EncString(parsing: cached)), "Cached")
    }

    func testCancellationStopsTheActualNetworkRequest() async throws {
        let (store, session, service, server) = try fixture()
        server.respondAutomatically("/api/accounts/revision-date", data: Data("2000".utf8))
        let request = Task { try await service.resync(session: session, client: session.client!, accessToken: "access") }
        try await server.waitForRequest("/api/sync")
        request.cancel()
        if case .success = await request.result { XCTFail("cancelled sync must not succeed") }
        try await server.waitForStop("/api/sync")
        XCTAssertTrue(server.stoppedPaths.contains("/api/sync"))
        XCTAssertEqual(try store.ciphers(profileId: "p").count, 1)
    }

    func testRevokedDrainAcknowledgesSuccessButStartsNoFurtherMutation() async throws {
        let (store, session, service, server) = try fixture()
        let payload = String(decoding: try JSONEncoder().encode(CipherWriteRequest(type: 1,
            name: session.userKey.encrypt(Data("Queued".utf8)).serialized)), as: UTF8.self)
        for id in ["local-first", "local-second"] {
            _ = try store.appendPendingWrite(accountProfileId: "p", operation: .create,
                cipherId: id, payloadJSON: payload, baseRevisionDate: nil)
        }
        let drain = Task { try await service.drainPendingWrites(session: session, client: session.client!, accessToken: "access") }
        try await server.waitForRequest("/api/ciphers")
        session.authorization.revoke()
        server.reply("/api/ciphers", data: Data(#"{"id":"created","type":1}"#.utf8))
        let pushed = try await drain.value
        XCTAssertTrue(pushed)
        XCTAssertEqual(try store.pendingWrites(profileId: "p").map(\.cipherId), ["local-second"])
        XCTAssertEqual(server.requestCount, 1, "lock must stop subsequent queued mutations")
    }

    func testLostCreateResponseDoesNotBlindlyRepeatCreate() async throws {
        let (store, session, service, server) = try fixture()
        let payload = String(decoding: try JSONEncoder().encode(CipherWriteRequest(type: 1,
            name: session.userKey.encrypt(Data("Uncertain".utf8)).serialized)), as: UTF8.self)
        _ = try store.appendPendingWrite(accountProfileId: "p", operation: .create,
            cipherId: "local-uncertain", payloadJSON: payload, baseRevisionDate: nil)
        let drain = Task { try await service.drainPendingWrites(session: session, client: session.client!, accessToken: "access") }
        try await server.waitForRequest("/api/ciphers")
        // The transport cannot tell whether the peer committed before losing
        // its reply. This models that uncertainty, not a real server commit.
        server.fail("/api/ciphers", error: URLError(.networkConnectionLost))
        _ = try? await drain.value
        server.respondAutomatically("/api/ciphers", data: Data(#"{"id":"duplicate","type":1}"#.utf8))
        _ = try? await service.drainPendingWrites(session: session, client: session.client!, accessToken: "access")
        XCTAssertEqual(server.requestCount, 1, "An uncertain create must not be repeated automatically")
        XCTAssertEqual(try store.pendingWrites(profileId: "p").count, 1)
    }

    func testUnknownUpdateDeleteAndMalformedSuccessStayBlocked() async throws {
        for operation in [PendingWriteOperation.update, .softDelete, .create] {
            let (store, session, service, server) = try fixture()
            let payload = String(decoding: try JSONEncoder().encode(CipherWriteRequest(type: 1,
                name: session.userKey.encrypt(Data("Retained".utf8)).serialized)), as: UTF8.self)
            let target = operation == .create ? "local-unknown" : "item"
            _ = try store.appendPendingWrite(accountProfileId: "p", operation: operation,
                cipherId: target, payloadJSON: operation == .softDelete ? nil : payload, baseRevisionDate: nil)
            let path = operation == .create ? "/api/ciphers" : operation == .update ? "/api/ciphers/item" : "/api/ciphers/item/delete"
            let drain = Task { try await service.drainPendingWrites(session: session, client: session.client!, accessToken: "access") }
            try await server.waitForRequest(path)
            if operation == .update {
                XCTAssertNil(try store.pendingWriteAttempt(profileId: "p"), "Reading the item is not an attempt")
                server.reply(path, data: Data(#"{"id":"item","type":1}"#.utf8))
                try await server.waitForRequest(path)
            }
            XCTAssertNotNil(try store.pendingWriteAttempt(profileId: "p"), "Boundary must exist before sending")
            if operation == .create { server.reply(path, data: Data("malformed success".utf8)) }
            else { server.fail(path, error: URLError(.timedOut)) }
            _ = try? await drain.value
            do {
                _ = try await service.drainPendingWrites(session: session, client: session.client!, accessToken: "access")
                XCTFail("An unknown outcome must require recovery")
            } catch SyncService.PendingWriteFailure.uncertain {}
            XCTAssertEqual(server.requestCount, operation == .update ? 2 : 1, "never sent twice")
            XCTAssertEqual(try store.pendingWrites(profileId: "p").count, 1)
        }
    }

    func testDefiniteAuthenticationRejectionCanRetryWithFreshAuthorization() async throws {
        let (store, session, service, server) = try fixture()
        _ = try store.appendPendingWrite(accountProfileId: "p", operation: .create,
            cipherId: "local-auth", payloadJSON: String(decoding: try JSONEncoder().encode(CipherWriteRequest(type: 1, name: "encrypted")), as: UTF8.self), baseRevisionDate: nil)
        let drain = Task { try await service.drainPendingWrites(session: session, client: session.client!, accessToken: "expired") }
        try await server.waitForRequest("/api/ciphers")
        server.reply("/api/ciphers", data: Data("{}".utf8), status: 401)
        _ = try await drain.value
        XCTAssertNil(try store.pendingWriteAttempt(profileId: "p"))
        server.respondAutomatically("/api/ciphers", data: Data(#"{"id":"created","type":1}"#.utf8))
        _ = try await service.drainPendingWrites(session: session, client: session.client!, accessToken: "fresh")
        XCTAssertEqual(server.requestCount, 2)
        XCTAssertTrue(try store.pendingWrites(profileId: "p").isEmpty)
    }

    func testConflictCopyWithLostReplyIsNotCreatedTwice() async throws {
        let (store, session, service, server) = try fixture()
        let payload = String(decoding: try JSONEncoder().encode(CipherWriteRequest(type: 1,
            name: session.userKey.encrypt(Data("Conflict".utf8)).serialized)), as: UTF8.self)
        _ = try store.appendPendingWrite(accountProfileId: "p", operation: .update,
            cipherId: "item", payloadJSON: payload, baseRevisionDate: "old")
        let drain = Task { try await service.drainPendingWrites(session: session, client: session.client!, accessToken: "access") }
        try await server.waitForRequest("/api/ciphers/item")
        server.reply("/api/ciphers/item", data: Data(#"{"id":"item","type":1}"#.utf8))
        try await server.waitForRequest("/api/ciphers/item")
        server.reply("/api/ciphers/item", data: Data("{}".utf8), status: 409)
        try await server.waitForRequest("/api/ciphers")
        server.fail("/api/ciphers", error: URLError(.networkConnectionLost))
        _ = try? await drain.value
        let attempt = try XCTUnwrap(store.pendingWriteAttempt(profileId: "p"))
        XCTAssertEqual(attempt.operation, PendingWriteOperation.create.rawValue)
        let copy = try JSONDecoder().decode(CipherWriteRequest.self, from: Data(XCTUnwrap(attempt.payloadJSON).utf8))
        XCTAssertEqual(try session.userKey.decryptUTF8(EncString(parsing: copy.name)), "Conflict (offline edit)")
        _ = try? await service.drainPendingWrites(session: session, client: session.client!, accessToken: "access")
        XCTAssertEqual(server.requestCount, 3, "read, refused update, one copy")
        XCTAssertEqual(try store.pendingWrites(profileId: "p").count, 1)
    }

    func testCancellationLeavesTheAttemptForTheNextUnlock() async throws {
        let (store, session, service, server) = try fixture()
        _ = try store.appendPendingWrite(accountProfileId: "p", operation: .create,
            cipherId: "local-cancel", payloadJSON: String(decoding: try JSONEncoder().encode(CipherWriteRequest(type: 1, name: "encrypted")), as: UTF8.self), baseRevisionDate: nil)
        let drain = Task { try await service.drainPendingWrites(session: session, client: session.client!, accessToken: "access") }
        try await server.waitForRequest("/api/ciphers")
        drain.cancel()
        _ = try? await drain.value
        XCTAssertNotNil(try store.pendingWriteAttempt(profileId: "p"))
        XCTAssertEqual(try store.pendingWrites(profileId: "p").count, 1)
    }

    func testRevokedRefreshCannotRecreateRemovedCredentials() async throws {
        let (store, session, service, server) = try fixture()
        let account = try XCTUnwrap(LockedAccount(stored: XCTUnwrap(store.account(profileId: "p"))))
        let request = Task { await service.attemptOnlineUpgrade(account: account, session: session,
            isStillCurrent: { session.authorization.isActive }) }
        try await server.waitForRequest("/identity/connect/token")
        session.authorization.revoke()
        try store.deleteAccount(profileId: "p")
        try service.tokenVault.removeRefreshToken(profileId: "p")
        server.reply("/identity/connect/token", data: tokenResponse)
        let result = await request.value
        XCTAssertNil(result)
        XCTAssertNil(try service.tokenVault.refreshToken(profileId: "p"))
        XCTAssertNil(try store.account(profileId: "p"))
    }

    func testOnlineUpgradePreservesTheUnlockAuthorization() async throws {
        let (store, session, service, server) = try fixture()
        let account = try XCTUnwrap(LockedAccount(stored: XCTUnwrap(store.account(profileId: "p"))))
        let request = Task { await service.attemptOnlineUpgrade(account: account, session: session,
            isStillCurrent: { true }) }
        try await server.waitForRequest("/identity/connect/token")
        server.reply("/identity/connect/token", data: tokenResponse)
        try await server.waitForRequest("/api/accounts/profile")
        server.reply("/api/accounts/profile", data: Data(#"{"id":"p","email":"p@test.invalid","key":"unused"}"#.utf8))
        try await server.waitForRequest("/api/accounts/revision-date")
        server.reply("/api/accounts/revision-date", data: Data("1000".utf8))
        let upgraded = await request.value
        let result = try XCTUnwrap(upgraded)
        XCTAssertTrue(result.authorization === session.authorization)
        XCTAssertTrue(result.canSync)
        XCTAssertEqual(result.accessToken, "fresh")
        XCTAssertEqual(result.serverRevisionMs, 1000)
        XCTAssertEqual(try service.tokenVault.refreshToken(profileId: "p"), "rotated")
        XCTAssertEqual(server.requestCount, 3, "unchanged cache needs ownership proof but no full pull")
    }

    func testForeignRefreshCannotDrainAnyQueuedWrites() async throws {
        let (store, session, service, server) = try fixture()
        _ = try store.appendPendingWrite(accountProfileId: "p", operation: .create,
            cipherId: "local", payloadJSON: #"{"type":1,"name":"ciphertext"}"#, baseRevisionDate: nil)
        let account = try XCTUnwrap(LockedAccount(stored: XCTUnwrap(store.account(profileId: "p"))))
        let request = Task { await service.attemptOnlineUpgrade(account: account, session: session,
            isStillCurrent: { true }) }
        try await server.waitForRequest("/identity/connect/token")
        server.reply("/identity/connect/token", data: tokenResponse)
        try await server.waitForRequest("/api/accounts/profile")
        server.reply("/api/accounts/profile", data: Data(#"{"id":"foreign","email":"other@test.invalid"}"#.utf8))
        let result = await request.value
        XCTAssertNil(result)
        XCTAssertEqual(try store.pendingWrites(profileId: "p").count, 1)
        XCTAssertNil(try service.tokenVault.refreshToken(profileId: "p"))
        XCTAssertEqual(server.requestCount, 2, "no queued mutation may use a foreign token")
    }

    private var tokenResponse: Data {
        Data(#"{"access_token":"fresh","token_type":"Bearer","refresh_token":"rotated"}"#.utf8)
    }
}

final class MemoryKeychain: KeychainClient, @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String: Data] = [:]
    private var rejectRemoval = false
    private var setCheck: (@Sendable (KeychainKey) throws -> Void)?
    var checkSet: (@Sendable (KeychainKey) throws -> Void)? {
        get { lock.withLock { setCheck } }
        set { lock.withLock { setCheck = newValue } }
    }
    var failingRemovals: Bool {
        get { lock.withLock { rejectRemoval } }
        set { lock.withLock { rejectRemoval = newValue } }
    }
    func set(_ data: Data, for key: KeychainKey) throws {
        try checkSet?(key)
        lock.withLock { values[key.account] = data }
    }
    func data(for key: KeychainKey, context: LAContext?) throws -> Data? { lock.withLock { values[key.account] } }
    func containsItem(for key: KeychainKey) throws -> Bool { lock.withLock { values[key.account] != nil } }
    func removeItem(for key: KeychainKey) throws {
        try lock.withLock {
            if rejectRemoval { throw CocoaError(.fileWriteNoPermission) }
            values.removeValue(forKey: key.account)
        }
    }
}

final class ControlledHTTP: @unchecked Sendable {
    private let lock = NSLock()
    private var pending: [String: ControlledProtocol] = [:]
    private var count = 0
    private var stopped: Set<String> = []
    private var responses: [String: Data] = [:]
    private var paths: [String] = []
    private var requestBodies: [String: Data] = [:]
    let url = URL(string: "https://\(UUID().uuidString.lowercased()).test.invalid")!

    var requestCount: Int { lock.withLock { count } }
    var requestedPaths: [String] { lock.withLock { paths } }
    var stoppedPaths: Set<String> { lock.withLock { stopped } }
    func body(_ path: String) -> Data? { lock.withLock { requestBodies[path] } }

    func waitForStop(_ path: String) async throws {
        // URLSession can resume its cancelled task before delivering the
        // protocol's stopLoading callback on its delegate queue.
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while !stoppedPaths.contains(path) {
            if ContinuousClock.now >= deadline { throw URLError(.timedOut) }
            try await Task.sleep(for: .milliseconds(1))
        }
    }

    func session() -> URLSession {
        ControlledProtocol.registry.register(self)
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [ControlledProtocol.self]
        return URLSession(configuration: config)
    }

    func receive(_ request: ControlledProtocol) {
        var body = request.request.httpBody
        if body == nil, let stream = request.request.httpBodyStream {
            stream.open(); defer { stream.close() }
            var data = Data(); var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let count = stream.read(&buffer, maxLength: buffer.count)
                if count <= 0 { break }
                data.append(contentsOf: buffer.prefix(count))
            }
            body = data
        }
        let automatic = lock.withLock {
            count += 1
            paths.append(request.request.url!.path)
            requestBodies[request.request.url!.path] = body
            pending[request.request.url!.path] = request
            return responses[request.request.url!.path]
        }
        if let automatic { reply(request.request.url!.path, data: automatic) }
    }

    func respondAutomatically(_ path: String, data: Data) { lock.withLock { responses[path] = data } }
    func holdResponse(_ path: String) { _ = lock.withLock { responses.removeValue(forKey: path) } }

    func fail(_ path: String, error: Error) {
        let request = lock.withLock { pending.removeValue(forKey: path) }!
        request.client?.urlProtocol(request, didFailWithError: error)
    }

    func stop(_ path: String) { _ = lock.withLock { stopped.insert(path) } }

    func waitForRequest(_ path: String) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while !lock.withLock({ pending[path] != nil }) {
            if ContinuousClock.now >= deadline {
                throw NSError(domain: "iWardenTests.RequestTimeout", code: 1,
                    userInfo: [NSLocalizedDescriptionKey: "Waiting for \(path); received \(lock.withLock { paths })"])
            }
            await Task.yield()
        }
    }

    func reply(_ path: String, data: Data, status: Int = 200) {
        let request = lock.withLock { pending.removeValue(forKey: path) }!
        request.client?.urlProtocol(request, didReceive: HTTPURLResponse(url: request.request.url!,
            statusCode: status, httpVersion: "HTTP/1.1", headerFields: nil)!, cacheStoragePolicy: .notAllowed)
        request.client?.urlProtocol(request, didLoad: data)
        request.client?.urlProtocolDidFinishLoading(request)
    }
}

final class ControlledProtocol: URLProtocol, @unchecked Sendable {
    final class Registry: @unchecked Sendable {
        private let lock = NSLock()
        private final class WeakServer {
            weak var value: ControlledHTTP?
            init(_ value: ControlledHTTP) { self.value = value }
        }
        private var servers: [String: WeakServer] = [:]
        func register(_ server: ControlledHTTP) { lock.withLock { servers[server.url.host!] = WeakServer(server) } }
        func server(_ host: String) -> ControlledHTTP? { lock.withLock { servers[host]?.value } }
    }
    static let registry = Registry()
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        guard let server = Self.registry.server(request.url!.host!) else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL)); return
        }
        server.receive(self)
    }
    override func stopLoading() { Self.registry.server(request.url!.host!)?.stop(request.url!.path) }
}
