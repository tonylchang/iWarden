import Foundation
import LocalAuthentication
import WardenAPI
import WardenCrypto
import WardenSecurity
import WardenStore
import WardenVault
import XCTest
@testable import iWarden

@MainActor
final class UnlockSessionTests: XCTestCase {
    @MainActor
    private final class DerivationGate {
        private var pending: CheckedContinuation<Void, Never>?
        func wait() async {
            await withCheckedContinuation { continuation in
                pending = continuation
            }
        }
        func waitForStart() async throws {
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            while pending == nil {
                if ContinuousClock.now >= deadline { throw NSError(domain: "iWardenTests.BarrierTimeout", code: 1) }
                await Task.yield()
            }
        }
        func release() { pending?.resume(); pending = nil }
    }

    private final class Keychain: KeychainClient, @unchecked Sendable {
        func set(_ data: Data, for key: KeychainKey) throws {}
        func data(for key: KeychainKey, context: LAContext?) throws -> Data? { nil }
        func containsItem(for key: KeychainKey) throws -> Bool { false }
        func removeItem(for key: KeychainKey) throws {}
    }

    private func model(gate: DerivationGate) throws -> AppModel {
        let store = try VaultStore(inMemory: true)
        let keychain = Keychain()
        let master = try MasterKey(keyMaterial: Data(repeating: 1, count: 32))
        let user = try SymmetricCryptoKey.generate()
        let protected = try master.encryptUserKey(user).serialized
        let kdf = try JSONDecoder().decode(PreloginResponse.self, from: Data(#"{"kdf":0,"kdfIterations":1000}"#.utf8))
        for id in ["A", "B"] {
            let sync = try JSONDecoder().decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject: [
                "profile": ["id": id, "email": "\(id)@test.invalid", "key": protected], "folders": [], "ciphers": [],
            ]))
            try store.saveSession(profileId: id, email: "\(id)@test.invalid",
                environment: .selfHosted(URL(string: "http://127.0.0.1:9")!), kdf: kdf,
                protectedUserKey: protected, encryptedPrivateKey: nil, sync: sync, syncDate: .now)
        }
        let service = UnlockService(store: store, unlockStore: VaultKeyStore(keychain: keychain),
            deriveMasterKey: { _, _, _ in await gate.wait(); return master })
        let config = VaultConfiguration(appGroupIdentifier: "unused", keychainAccessGroup: "unused",
            keychainService: "iwarden-unlock-tests-\(UUID())", ephemeralStoreDirectory: FileManager.default.temporaryDirectory)
        config.setActiveProfileId("A")
        return AppModel(configuration: config, store: store, keychain: keychain, unlockService: service)
    }

    func testSuspendedUnlockCannotReplaceASubsequentState() async throws {
        for transition in ["lock", "switch", "signOut", "demo"] {
            let gate = DerivationGate()
            let model = try model(gate: gate)
            let unlock = Task { await model.unlock(masterPassword: "unused") }
            try await gate.waitForStart()
            switch transition {
            case "lock": model.lock()
            case "switch": model.switchTo(profileId: "B")
            case "signOut": model.signOut()
            default: model.enterDemoVault()
            }
            gate.release()
            await unlock.value
            if transition == "demo" { XCTAssertTrue(model.isDemoActive) }
            else { XCTAssertFalse(model.isUnlocked, "\(transition) must supersede a pending unlock") }
            if transition == "switch" { XCTAssertEqual(model.currentProfileId, "B") }
            if transition == "signOut" { XCTAssertNil(model.currentProfileId) }
        }
    }

    /// Search keeps folded names, notes, and field values for speed. They are
    /// vault plaintext, so they go when the session does.
    func testCachedSearchTextDoesNotOutliveTheSession() async throws {
        let item = VaultItem(id: "searched", type: .secureNote, name: "Note", username: nil, uri: nil, notes: "private note",
            encryptedPassword: nil, favorite: false, folderId: nil, revisionDate: nil, encryptedTotp: nil, firstURIMatch: nil,
            extraEncryptedURIs: [], passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil, card: nil,
            identity: nil, fido2Credentials: nil, attachments: nil, collectionIds: nil, tags: [], searchableFields: [])
        for transition in ["lock", "switch", "signOut"] {
            let gate = DerivationGate(), model = try model(gate: gate)
            let unlock = Task { await model.unlock(masterPassword: "unused") }
            try await gate.waitForStart(); gate.release(); await unlock.value
            XCTAssertTrue(model.isUnlocked)
            XCTAssertTrue(item.matchesSearch("private"))
            XCTAssertFalse(VaultItem.foldedCache.isEmpty)
            switch transition {
            case "lock": model.lock()
            case "switch": model.switchTo(profileId: "B")
            default: model.signOut()
            }
            XCTAssertFalse(model.isUnlocked)
            XCTAssertTrue(VaultItem.foldedCache.isEmpty, transition)
        }
    }

    func testCurrentUnlockStillSucceeds() async throws {
        let gate = DerivationGate()
        let model = try model(gate: gate)
        let unlock = Task { await model.unlock(masterPassword: "unused") }
        try await gate.waitForStart()
        gate.release()
        await unlock.value
        XCTAssertTrue(model.isUnlocked)
        XCTAssertEqual(model.currentProfileId, "A")
    }

    func testFreshUnlockDoesNotInheritPreAuthenticationIdleTime() async throws {
        let gate = DerivationGate(), model = try model(gate: gate)
        model.vaultTimeout = .fiveMinutes
        let unlock = Task { await model.unlock(masterPassword: "unused") }
        try await gate.waitForStart(); gate.release(); await unlock.value
        let now = ContinuousClock.now
        model.systemIdleTick(idleSeconds: 3_600, now: now)
        XCTAssertTrue(model.isUnlocked, "Authentication starts a fresh deadline even without a new HID event")
        model.systemIdleTick(idleSeconds: 3_600, now: now.advanced(by: .seconds(299)))
        XCTAssertTrue(model.isUnlocked)
        model.systemIdleTick(idleSeconds: 3_600, now: now.advanced(by: .seconds(301)))
        XCTAssertFalse(model.isUnlocked, "The new authenticated session must still expire")
    }

    func testRecentHardwareInputStillResetsIdleWithinAuthenticatedSession() async throws {
        let gate = DerivationGate(), model = try model(gate: gate)
        model.vaultTimeout = .fiveMinutes
        let unlock = Task { await model.unlock(masterPassword: "unused") }
        try await gate.waitForStart(); gate.release(); await unlock.value
        let now = ContinuousClock.now
        model.systemIdleTick(idleSeconds: 10, now: now.advanced(by: .seconds(600)))
        XCTAssertTrue(model.isUnlocked, "A session's age must not override recent real input")
        model.systemIdleTick(idleSeconds: 300, now: now.advanced(by: .seconds(890)))
        XCTAssertFalse(model.isUnlocked)
    }

    func testImmediateAwayPolicyStillLocksFreshAuthentication() async throws {
        let gate = DerivationGate(), model = try model(gate: gate)
        let unlock = Task { await model.unlock(masterPassword: "unused") }
        try await gate.waitForStart(); gate.release(); await unlock.value
        model.vaultTimeout = .immediately
        model.sceneDidEnterBackground()
        XCTAssertFalse(model.isUnlocked, "A fresh idle deadline must not bypass screen/sleep policy")
    }
}
