import Foundation
import LocalAuthentication
import WardenAPI
import WardenCrypto
import WardenSecurity
import WardenStore
import XCTest
@testable import iWarden

/// Phase D of offline editing: the drain's pure pieces and failure semantics.
/// The happy-path push is exercised end-to-end on the VM (offline edit →
/// reconnect → server state), since it needs a live server plus an offline
/// session transition; the create/update/delete primitives it composes are
/// already live-tested in WardenAPI.
@MainActor
final class OfflineDrainTests: XCTestCase {
    func testConflictCopyRenamesAndClearsRevision() throws {
        let userKey = try SymmetricCryptoKey.generate()
        var request = CipherWriteRequest(
            type: 1,
            name: try userKey.encrypt(Data("Bank".utf8)).serialized
        )
        request.lastKnownRevisionDate = "2026-07-19T00:00:00Z"

        let copy = SyncService.conflictCopy(of: request, userKey: userKey)

        XCTAssertNil(copy.lastKnownRevisionDate, "a copy is a fresh create")
        let name = try userKey.decryptUTF8(EncString(parsing: copy.name))
        XCTAssertEqual(name, "Bank (offline edit)")
        // The rename is ciphertext on the wire.
        XCTAssertFalse(copy.name.contains("Bank"))
    }

    func testConflictCopyKeepsUndecryptableNameVerbatim() throws {
        let userKey = try SymmetricCryptoKey.generate()
        let otherKey = try SymmetricCryptoKey.generate()
        let foreignName = try otherKey.encrypt(Data("Mystery".utf8)).serialized
        let request = CipherWriteRequest(type: 1, name: foreignName)

        let copy = SyncService.conflictCopy(of: request, userKey: userKey)
        XCTAssertEqual(copy.name, foreignName, "never drop data we can't rename")
    }

    /// Unreadable edits are still user data. Keep the original bytes and the
    /// following valid edit available for recovery instead of consuming either.
    func testUnreadablePendingEditIsRetainedForRecovery() async throws {
        let store = try VaultStore(inMemory: true)
        let userKey = try SymmetricCryptoKey.generate()
        // Port 9 (discard) — nothing listens there; connections fail fast.
        let deadClient = WardenClient(environment: .selfHosted(URL(string: "http://127.0.0.1:9")!))
        let binding = try store.installGeneratedVaultBinding(profileId: "p1", email: "t@x.test",
            environment: deadClient.environment, key: userKey)
        let session = VaultSession(
            client: deadClient, accessToken: "token", profileId: "p1",
            userKey: userKey, email: "t@x.test", items: [], folders: [], accountContext: binding
        )
        let sync = SyncService(store: store, tokenVault: TokenVault(keychain: FakeAppKeychain()))

        // A corrupt entry (undecodable payload) followed by a valid one.
        _ = try store.appendPendingWrite(
            accountProfileId: "p1", operation: .create, cipherId: "local-1",
            payloadJSON: "not json", baseRevisionDate: nil
        )
        let encryptedName = try userKey.encrypt(Data("Kept".utf8)).serialized
        _ = try store.appendPendingWrite(
            accountProfileId: "p1", operation: .create, cipherId: "local-2",
            payloadJSON: #"{"type":1,"name":"\#(encryptedName)","favorite":false,"reprompt":0}"#,
            baseRevisionDate: nil
        )

        do {
            _ = try await sync.drainPendingWrites(session: session, client: deadClient, accessToken: "token")
            XCTFail("Unreadable edits must stop sync with an actionable error")
        } catch SyncService.PendingWriteFailure.unreadable {}
        let remaining = try store.pendingWrites(profileId: "p1")
        XCTAssertEqual(remaining.map(\.cipherId), ["local-1", "local-2"])
        XCTAssertEqual(remaining.first?.payloadJSON, "not json", "Original bytes must remain recoverable")
    }

    func testCoalescingCannotHideAMissingUpdatePayload() async throws {
        let store = try VaultStore(inMemory: true)
        let userKey = try SymmetricCryptoKey.generate()
        let client = WardenClient(environment: .selfHosted(URL(string: "http://127.0.0.1:9")!))
        let binding = try store.installGeneratedVaultBinding(profileId: "p1", email: "t@x.test",
            environment: client.environment, key: userKey)
        let session = VaultSession(client: client, accessToken: "token", profileId: "p1",
            userKey: userKey, email: "t@x.test", items: [], folders: [], accountContext: binding)
        let sync = SyncService(store: store, tokenVault: TokenVault(keychain: FakeAppKeychain()))
        let request = CipherWriteRequest(type: 1, name: try userKey.encrypt(Data("Original".utf8)).serialized)
        let payload = String(decoding: try JSONEncoder().encode(request), as: UTF8.self)
        _ = try store.appendPendingWrite(accountProfileId: "p1", operation: .create,
            cipherId: "local-1", payloadJSON: payload, baseRevisionDate: nil)
        _ = try store.appendPendingWrite(accountProfileId: "p1", operation: .update,
            cipherId: "local-1", payloadJSON: nil, baseRevisionDate: nil)
        do {
            _ = try await sync.drainPendingWrites(session: session, client: client, accessToken: "token")
            XCTFail("A missing final payload must not fall back to the earlier create")
        } catch SyncService.PendingWriteFailure.unreadable {}
        XCTAssertEqual(try store.pendingWrites(profileId: "p1").count, 2)
    }
}

/// Minimal in-memory keychain for constructing a TokenVault in tests.
private final class FakeAppKeychain: KeychainClient, @unchecked Sendable {
    private var storage: [String: Data] = [:]
    func set(_ data: Data, for key: KeychainKey) throws { storage[key.account] = data }
    func data(for key: KeychainKey, context: LAContext?) throws -> Data? { storage[key.account] }
    func containsItem(for key: KeychainKey) throws -> Bool { storage[key.account] != nil }
    func removeItem(for key: KeychainKey) throws { storage[key.account] = nil }
}
