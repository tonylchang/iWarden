import Foundation
import WardenAPI
import WardenCrypto
import WardenPortability
import WardenSecurity
import WardenStore
import WardenVault
import XCTest
@testable import iWarden

@MainActor
final class ImportLifecycleTests: XCTestCase {
    func testImportExcludesRotationDuringBulkAndFallbackWrites() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: "import-rotation-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = try VaultStore(directURL: directory.appending(path: "vault.store"))
        let security = try XCTUnwrap(store.accountSecurityLockURL)
        let (server, session, vault, _) = try fixture(store: store)
        let path = "/api/ciphers/import"
        let work = Task { try await ImportCoordinator(store: store).run(vault, session: session, deduplicate: false) }
        defer { work.cancel() }
        try await server.waitForRequest(path)
        XCTAssertThrowsError(try ProcessFileLock.withLock(at: security, timeout: .zero) {})
        server.reply(path, data: Data(), status: 404)
        for index in 1...2 {
            try await server.waitForRequest("/api/ciphers")
            XCTAssertThrowsError(try ProcessFileLock.withLock(at: security, timeout: .zero) {})
            server.reply("/api/ciphers", data: Data(#"{"id":"created-\#(index)","type":1}"#.utf8))
        }
        let result = try await work.value
        XCTAssertEqual(result.imported, 2)
        XCTAssertNoThrow(try ProcessFileLock.withLock(at: security, timeout: .zero) {})
    }

    func testImportRechecksItsOriginalAccountAfterWaitingForSecurityAccess() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: "import-binding-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appending(path: "vault.store")
        let store = try VaultStore(directURL: url)
        let (server, session, vault, _) = try fixture(store: store)
        server.respondAutomatically("/api/ciphers/import", data: Data())
        let exclusive = try await ProcessFileLock.acquire(at: XCTUnwrap(store.accountSecurityLockURL))
        defer { exclusive.release() }
        var started = false
        let work = Task {
            started = true
            return try await ImportCoordinator(store: store).run(vault, session: session, deduplicate: false)
        }
        defer { work.cancel() }
        while !started { await Task.yield() }
        let competingStore = try VaultStore(directURL: url)
        _ = try server.boundVaultSession(store: competingStore, profileId: "account-a")
        exclusive.release()
        do {
            _ = try await work.value
            XCTFail("An old import must not send ciphertext for a replaced key")
        } catch ImportCoordinator.Failure.accountUnavailable {}
        XCTAssertEqual(server.requestCount, 0)
    }

    private func fixture(store: VaultStore? = nil) throws -> (ControlledHTTP, VaultSession, PortableVault, VaultStore) {
        let server = ControlledHTTP()
        let store = try store ?? VaultStore(inMemory: true)
        let session = try server.boundVaultSession(store: store, profileId: "account-a")
        let vault = PortableVault(items: [
            .init(type: .login, name: "One", login: .init(username: "alice", password: "secret")),
            .init(type: .login, name: "Two", login: .init(username: "bob", password: "secret"))
        ])
        return (server, session, vault, store)
    }

    func testRevokedBulk404NeverStartsFallback() async throws {
        let (server, session, vault, store) = try fixture()
        let work = Task { try await ImportCoordinator(store: store).run(vault, session: session, deduplicate: false) }
        try await server.waitForRequest("/api/ciphers/import")
        session.authorization.revoke()
        server.reply("/api/ciphers/import", data: Data(), status: 404)
        if case .success = await work.result { XCTFail("revoked import succeeded") }
        XCTAssertEqual(server.requestCount, 1)
    }

    func testLateBulkAcknowledgementIsInterruptedWithKnownProgress() async throws {
        let (server, session, vault, store) = try fixture()
        let work = Task { try await ImportCoordinator(store: store).run(vault, session: session, deduplicate: false) }
        try await server.waitForRequest("/api/ciphers/import")
        session.authorization.revoke()
        server.reply("/api/ciphers/import", data: Data())
        do { _ = try await work.value; XCTFail("must not report successful completion") }
        catch let stopped as ImportCoordinator.Interrupted {
            XCTAssertEqual(stopped.summary.imported, 2)
            XCTAssertFalse(stopped.mayHaveUnconfirmedChanges)
        }
    }

    func testRevocationDuringFallbackStopsBeforeNextItem() async throws {
        let (server, session, vault, store) = try fixture()
        let work = Task { try await ImportCoordinator(store: store).run(vault, session: session, deduplicate: false) }
        try await server.waitForRequest("/api/ciphers/import")
        server.reply("/api/ciphers/import", data: Data(), status: 404)
        try await server.waitForRequest("/api/ciphers")
        session.authorization.revoke()
        server.reply("/api/ciphers", data: Data(#"{"id":"created","type":1}"#.utf8))
        do { _ = try await work.value; XCTFail("must stop") }
        catch let stopped as ImportCoordinator.Interrupted { XCTAssertEqual(stopped.summary.imported, 1) }
        XCTAssertEqual(server.requestCount, 2)
    }

    func testCancellationStopsActualBulkRequestWithoutFallback() async throws {
        let (server, session, vault, store) = try fixture()
        let work = Task { try await ImportCoordinator(store: store).run(vault, session: session, deduplicate: false) }
        try await server.waitForRequest("/api/ciphers/import")
        work.cancel()
        if case .success = await work.result { XCTFail("cancelled import succeeded") }
        try await server.waitForStop("/api/ciphers/import")
        XCTAssertEqual(server.requestCount, 1)
    }

    func testFolderRejectionDoesNotSilentlyImportUnfiledItems() async throws {
        let (server, session, _, store) = try fixture()
        let vault = PortableVault(items: [.init(type: .login, name: "Filed", folderName: "Private",
            login: .init(username: "alice", password: "secret"))])
        let work = Task { try await ImportCoordinator(store: store).run(vault, session: session, deduplicate: false) }
        try await server.waitForRequest("/api/ciphers/import")
        server.reply("/api/ciphers/import", data: Data(), status: 404)
        try await server.waitForRequest("/api/folders")
        server.reply("/api/folders", data: Data(), status: 500)
        let result = try await work.value
        XCTAssertEqual(result.failedFolders, ["Private"])
        XCTAssertEqual(result.failed.count, 1)
        XCTAssertEqual(result.imported, 0)
        XCTAssertEqual(server.requestCount, 2)
    }

    func testRevokedSessionDoesNotEncodeOrSendAnything() async throws {
        let (server, session, vault, store) = try fixture()
        session.authorization.revoke()
        do { _ = try await ImportCoordinator(store: store).run(vault, session: session, deduplicate: false); XCTFail("must stop") }
        catch is CancellationError {}
        XCTAssertEqual(server.requestCount, 0)
    }
}

@MainActor
extension ControlledHTTP {
    func boundVaultSession(store: VaultStore, profileId: String) throws -> VaultSession {
        let environment = ServerEnvironment.selfHosted(url)
        let key = try SymmetricCryptoKey.generate()
        let email = "fixture@example.test"
        let account = try store.installGeneratedVaultBinding(profileId: profileId, email: email, environment: environment, key: key)
        return VaultSession(client: WardenClient(environment: environment, session: session()),
            accessToken: "fixture access", profileId: profileId, userKey: key, email: email, items: [], folders: [],
            accountContext: account)
    }
}

@MainActor
extension VaultStore {
    func installGeneratedVaultBinding(profileId: String, email: String, environment: ServerEnvironment,
                                      key: SymmetricCryptoKey) throws -> VaultAccountContext {
        let kdf = PreloginResponse(configuration: .pbkdf2(iterations: 5000))
        let master = try MasterKey.derive(masterPassword: "generated password", email: email, kdf: .pbkdf2(iterations: 5000))
        let wrapping = try master.encryptUserKey(key).serialized
        let snapshot = try JSONDecoder().decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject: [
            "profile": ["id": profileId, "email": email, "key": wrapping],
            "folders": [], "ciphers": [],
        ]))
        try saveSession(profileId: profileId, email: email, environment: environment, kdf: kdf,
            protectedUserKey: wrapping, encryptedPrivateKey: nil, sync: snapshot, syncDate: .now)
        return VaultAccountContext(profileId: profileId, email: email, environment: environment,
            protectedUserKey: wrapping, unlockParameters: kdf, authenticationParameters: kdf)
    }
}
