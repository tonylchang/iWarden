#if os(macOS)
import Foundation
import LocalAuthentication
import WardenAPI
import WardenCLIProtocol
import WardenCrypto
import WardenSecurity
import WardenStore
import WardenVault
import XCTest
@testable import iWarden

@MainActor
final class CommandSessionTests: XCTestCase {
    @MainActor
    private final class Authentication {
        private var pending: CheckedContinuation<Void, Error>?

        func confirm() async throws {
            try await withCheckedThrowingContinuation { continuation in
                pending = continuation
            }
        }

        func waitForPrompt() async throws {
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            while pending == nil {
                if ContinuousClock.now >= deadline { throw NSError(domain: "iWardenTests.BarrierTimeout", code: 1) }
                await Task.yield()
            }
        }

        func finish(approved: Bool = true) {
            if approved { pending?.resume() }
            else { pending?.resume(throwing: CLIError(.denied, "denied")) }
            pending = nil
        }
    }

    private final class Keychain: KeychainClient, @unchecked Sendable {
        func set(_ data: Data, for key: KeychainKey) throws {}
        func data(for key: KeychainKey, context: LAContext?) throws -> Data? { nil }
        func containsItem(for key: KeychainKey) throws -> Bool { false }
        func removeItem(for key: KeychainKey) throws {}
    }

    private func makeModel(authentication: Authentication, store suppliedStore: VaultStore? = nil, reprompt: Bool = false) async throws -> AppModel {
        let store = try suppliedStore ?? VaultStore(inMemory: true)
        let kdf = try JSONDecoder().decode(PreloginResponse.self, from: Data(#"{"kdf":0,"kdfIterations":1000}"#.utf8))
        for profile in ["command-test-A", "command-test-B"] {
            let userKey = try SymmetricCryptoKey.generate()
            let master = try MasterKey.derive(masterPassword: "test-password", email: "\(profile)@test.invalid", kdf: .pbkdf2(iterations: 1000))
            let protected = try master.encryptUserKey(userKey).serialized
            let sync = try JSONDecoder().decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject: [
                "profile": ["id": profile, "email": "\(profile)@test.invalid", "key": protected],
                "folders": [],
                "ciphers": [["id": "login", "type": 1,
                    "name": try userKey.encrypt(Data("Login".utf8)).serialized,
                    "reprompt": reprompt ? 1 : 0,
                    "login": ["username": try userKey.encrypt(Data("generated-user".utf8)).serialized,
                              "password": try userKey.encrypt(Data("expected-secret".utf8)).serialized,
                              "totp": try userKey.encrypt(Data("JBSWY3DPEHPK3PXP".utf8)).serialized]]],
            ]))
            try store.saveSession(profileId: profile, email: "\(profile)@test.invalid",
                environment: .selfHosted(URL(string: "http://127.0.0.1:9")!), kdf: kdf,
                protectedUserKey: protected, encryptedPrivateKey: nil, sync: sync, syncDate: .now)
        }
        let configuration = VaultConfiguration(appGroupIdentifier: "unused", keychainAccessGroup: "unused",
            keychainService: "iwarden-command-tests-\(UUID())", ephemeralStoreDirectory: FileManager.default.temporaryDirectory)
        configuration.setActiveProfileId("command-test-A")
        let keychain = Keychain()
        // Exercise cached unlock and approval without a concurrent online
        // upgrade attempting to take the same lease as the test.
        let sync = SyncService(store: nil, tokenVault: TokenVault(keychain: keychain))
        let model = AppModel(configuration: configuration, store: store, keychain: keychain, syncService: sync,
            commandAuthentication: { _ in try await authentication.confirm() })
        model.sceneDidEnterBackground()
        await model.unlock(masterPassword: "test-password")
        XCTAssertTrue(model.isUnlocked)
        return model
    }

    func testPendingSecretReadIsRevokedOnEverySessionTransition() async throws {
        for transition in ["lock", "reunlock", "switch", "signOut", "replace"] {
            let auth = Authentication()
            let model = try await makeModel(authentication: auth)
            let request = Task { try await model.commandReveal(itemId: "login", field: .password) }
            try await auth.waitForPrompt()
            switch transition {
            case "lock": model.lock()
            case "reunlock":
                model.lock()
                await model.unlock(masterPassword: "test-password")
            case "switch": model.switchTo(profileId: "command-test-B")
            case "signOut": model.signOutActiveAccount()
            default: model.enterDemoVault()
            }
            auth.finish()
            do {
                _ = try await request.value
                XCTFail("\(transition) must revoke the pending read")
            } catch let error as CLIError {
                XCTAssertEqual(error.code, .locked)
            }
        }
    }

    func testApprovedReadFromCurrentSessionSucceeds() async throws {
        let auth = Authentication()
        let model = try await makeModel(authentication: auth)
        let request = Task { try await model.commandReveal(itemId: "login", field: .password) }
        try await auth.waitForPrompt()
        auth.finish()
        let secret = try await request.value
        XCTAssertEqual(secret, "expected-secret")
    }

    func testApprovedReadCannotReleaseAfterSecurityAccessOrTheAccountKeyChanges() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: "cli-release-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        for replaceKey in [false, true] {
            let url = directory.appending(path: "vault-\(replaceKey).store")
            let store = try VaultStore(directURL: url)
            let auth = Authentication()
            let model = try await makeModel(authentication: auth, store: store)
            defer { model.lock() }
            let request = Task { try await model.commandReveal(itemId: "login", field: .password) }
            defer { request.cancel(); auth.finish(approved: false) }
            try await auth.waitForPrompt()
            // Acquiring the exclusive lease while approval is pending must
            // succeed. The authentication prompt must not hold shared access.
            let security = try await ProcessFileLock.acquire(at: XCTUnwrap(store.accountSecurityLockURL), timeout: .zero)
            defer { security.release() }
            if replaceKey {
                let replacement = try VaultStore(directURL: url)
                let account = try XCTUnwrap(replacement.account(profileId: "command-test-A"))
                account.protectedUserKey = "generated different key wrapping"
                try replacement.container.mainContext.save()
                security.release()
            }
            auth.finish()
            do {
                _ = try await request.value
                XCTFail("Approval must not release the old password. replaceKey = \(replaceKey)")
            } catch let error as CLIError {
                XCTAssertEqual(error.code, .locked)
                let reason = replaceKey ? "account changed" : "security change"
                XCTAssertTrue(error.message.lowercased().contains(reason), error.message)
            }
        }
    }

    func testDeniedAndCancelledReadsReleaseNoSecret() async throws {
        for cancelled in [false, true] {
            let auth = Authentication()
            let model = try await makeModel(authentication: auth)
            let request = Task { try await model.commandReveal(itemId: "login", field: .password) }
            try await auth.waitForPrompt()
            if cancelled { request.cancel() }
            auth.finish(approved: cancelled)
            do {
                _ = try await request.value
                XCTFail("a denied or cancelled read must not succeed")
            } catch { }
        }
    }

    func testClipboardHandoffRequiresSharedAccessAndItsOriginalAccount() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: "clipboard-release-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appending(path: "vault.store")
        let store = try VaultStore(directURL: url)
        let model = try await makeModel(authentication: Authentication(), store: store)
        defer { model.lock() }
        let row = try XCTUnwrap(model.menuBarItems(matching: "").first)
        let lock = try XCTUnwrap(store.accountSecurityLockURL)
        var copied: [String] = []
        let copy: @MainActor (String) -> Void = { value in
            do {
                try ProcessFileLock.withLock(at: lock, timeout: .zero) {}
                XCTFail("Clipboard delivery must still hold shared security access")
            } catch ProcessFileLock.Failure.timeout {
            } catch {
                XCTFail("Unexpected lease error: \(error)")
            }
            copied.append(value)
        }
        try ProcessFileLock.withLock(at: lock, timeout: .zero) {
            XCTAssertFalse(model.copyVaultField(.password, itemId: row.id, authorization: row.authorization, copy: copy))
            XCTAssertFalse(model.copyVaultField(.totp, itemId: row.id, authorization: row.authorization, copy: copy))
        }
        XCTAssertTrue(copied.isEmpty)
        XCTAssertTrue(model.copyVaultField(.username, itemId: row.id, authorization: row.authorization, copy: copy))
        XCTAssertTrue(model.copyVaultField(.password, itemId: row.id, authorization: row.authorization, copy: copy))
        XCTAssertTrue(model.copyVaultField(.totp, itemId: row.id, authorization: row.authorization, copy: copy))
        XCTAssertEqual(Array(copied.prefix(2)), ["generated-user", "expected-secret"])
        XCTAssertEqual(copied.last?.count, 6)
        let replacement = try VaultStore(directURL: url)
        let account = try XCTUnwrap(replacement.account(profileId: "command-test-A"))
        account.protectedUserKey = "generated different key wrapping"
        try replacement.container.mainContext.save()
        XCTAssertFalse(model.copyVaultField(.password, itemId: row.id, authorization: row.authorization, copy: copy))
        XCTAssertFalse(model.copyVaultField(.totp, itemId: row.id, authorization: row.authorization, copy: copy))
        XCTAssertEqual(copied.count, 3)
    }

    func testClipboardRejectsAStaleMenuRowAndItemsThatRequireReprompt() async throws {
        let model = try await makeModel(authentication: Authentication())
        let stale = try XCTUnwrap(model.menuBarItems(matching: "").first)
        model.lock()
        await model.unlock(masterPassword: "test-password")
        XCTAssertFalse(model.copyVaultField(.password, itemId: stale.id, authorization: stale.authorization) { _ in
            XCTFail("A previous unlock's selection cannot copy from the current vault")
        })

        let protected = try await makeModel(authentication: Authentication(), reprompt: true)
        let row = try XCTUnwrap(protected.menuBarItems(matching: "").first)
        XCTAssertTrue(row.needsReprompt)
        XCTAssertFalse(protected.copyVaultField(.password, itemId: row.id, authorization: row.authorization) { _ in
            XCTFail("A shortcut cannot bypass the item's re-prompt")
        })
    }

    func testWatchReplyChecksThePersistedAccountAndHoldsSharedAccessThroughDelivery() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: "watch-reply-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appending(path: "vault.store")
        let store = try VaultStore(directURL: url)
        let model = try await makeModel(authentication: Authentication(), store: store)
        defer { model.lock() }
        let lock = try XCTUnwrap(store.accountSecurityLockURL)
        try ProcessFileLock.withLock(at: lock, timeout: .zero) {
            model.respondToWatchTOTP(request: "code", itemId: "login") { response in
                XCTAssertEqual(response["error"] as? String, "locked")
                XCTAssertNil(response["code"])
            }
        }
        model.respondToWatchTOTP(request: "code", itemId: "login") { response in
            XCTAssertEqual((response["code"] as? String)?.count, 6)
            do {
                try ProcessFileLock.withLock(at: lock, timeout: .zero) {}
                XCTFail("The Watch reply must still hold shared security access")
            } catch ProcessFileLock.Failure.timeout {
            } catch {
                XCTFail("Unexpected lease error: \(error)")
            }
        }
        let replacement = try VaultStore(directURL: url)
        let account = try XCTUnwrap(replacement.account(profileId: "command-test-A"))
        account.protectedUserKey = "generated different key wrapping"
        try replacement.container.mainContext.save()
        model.respondToWatchTOTP(request: "code", itemId: "login") { response in
            XCTAssertEqual(response["error"] as? String, "locked")
            XCTAssertNil(response["code"])
        }
    }
}
#endif
