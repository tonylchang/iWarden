import AuthenticationServices
import Foundation
import SwiftData
import os
import WardenAPI
import WardenCrypto
import WardenSecurity
@testable import WardenStore
@testable import WardenVault
import XCTest
@testable import iWarden

@MainActor
final class SignInLifecycleTests: XCTestCase {
    private let email = "pending@test.invalid"
    private let password = "fixture password"

    private func fixture(sso: (@MainActor (URL) async throws -> URL)? = nil, salt: String? = nil,
                         unlockSalt: String? = nil, persistent: Bool = false,
                         keychain: MemoryKeychain = MemoryKeychain(),
                         suggestions: SuggestionIndex? = nil) throws -> (AppModel, VaultStore, TokenVault, ControlledHTTP, Data) {
        let directory = persistent ? FileManager.default.temporaryDirectory.appendingPathComponent("account-security-\(UUID())") : nil
        if let directory { try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true) }
        let store = try directory.map { try VaultStore(directURL: $0.appendingPathComponent("vault.store")) } ?? VaultStore(inMemory: true)
        let tokens = TokenVault(keychain: keychain)
        let server = ControlledHTTP()
        let key = try SymmetricCryptoKey.generate()
        let master = try MasterKey.derive(masterPassword: password, salt: salt ?? email,
            kdf: .pbkdf2(iterations: 100_000))
        let unlockMaster = try unlockSalt.map { try MasterKey.derive(masterPassword: password, salt: $0,
            kdf: .pbkdf2(iterations: 200000)) } ?? master
        let wrapped = try unlockMaster.encryptUserKey(key).serialized
        var parameters: [String: Any] = ["kdf": 0, "kdfIterations": 100000]
        if let salt { parameters["salt"] = salt }
        let prelogin = try JSONSerialization.data(withJSONObject: parameters)
        server.respondAutomatically("/identity/accounts/prelogin/password", data: prelogin)
        var grant: [String: Any] = [
            "access_token": "access", "token_type": "Bearer", "refresh_token": "refresh", "Key": wrapped,
            "TwoFactorToken": "remember",
        ]
        var response: [String: Any] = [
            "profile": ["id": "pending", "email": email, "key": wrapped], "folders": [], "ciphers": [],
        ]
        if let unlockSalt {
            let unlock: [String: Any] = ["salt": unlockSalt, "kdf": ["kdfType": 0, "iterations": 200000],
                "masterKeyWrappedUserKey": wrapped]
            grant["UserDecryptionOptions"] = ["HasMasterPassword": true, "MasterPasswordUnlock": unlock]
            grant["Key"] = try master.encryptUserKey(key).serialized
            response["profile"] = ["id": "pending", "email": email] // no deprecated key
            response["userDecryption"] = ["masterPasswordUnlock": unlock]
        }
        server.respondAutomatically("/identity/connect/token", data: try JSONSerialization.data(withJSONObject: grant))
        server.respondAutomatically("/api/accounts/revision-date", data: Data("1000".utf8))
        let sync = try JSONSerialization.data(withJSONObject: response)
        for id in ["A", "B"] {
            let cached = try JSONDecoder().decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject: [
                "profile": ["id": id, "email": "\(id)@test.invalid", "key": wrapped], "folders": [], "ciphers": [],
            ]))
            try store.saveSession(profileId: id, email: "\(id)@test.invalid", environment: .selfHosted(server.url),
                kdf: JSONDecoder().decode(PreloginResponse.self, from: prelogin), protectedUserKey: wrapped,
                encryptedPrivateKey: nil, sync: cached, syncDate: .now)
        }
        // Only the separate acceptance identity may publish suggestions from
        // isolated storage; here they go to `suggestions`, not the system.
        let config = suggestions != nil
            ? VaultConfiguration.systemAcceptanceConfiguration(runIdentifier: UUID().uuidString, groupDirectory: nil,
                temporaryDirectory: FileManager.default.temporaryDirectory,
                bundleIdentifier: VaultConfiguration.acceptanceBundleIdentifier)
            : VaultConfiguration(appGroupIdentifier: "unused", keychainAccessGroup: "unused",
                keychainService: "signin-tests-\(UUID())", ephemeralStoreDirectory: directory ?? FileManager.default.temporaryDirectory)
        config.setActiveProfileId("A")
        let service = SessionService(store: store, tokenVault: tokens,
            makeClient: { environment in WardenClient(environment: environment, session: server.session()) },
            recoveryUnlockStore: VaultKeyStore(keychain: keychain))
        let syncService = SyncService(store: store, tokenVault: tokens,
            makeClient: { environment in WardenClient(environment: environment, session: server.session()) })
        let model = AppModel(configuration: config, store: store, keychain: keychain,
            sessionService: service, syncService: syncService,
            identityPublisher: suggestions.map { CredentialIdentityPublisher(client: $0) }, ssoAuthentication: sso)
        // These tests own authentication, not foreground sockets or real DNS.
        model.sceneDidEnterBackground()
        addTeardownBlock {
            await model.lock()
            if let directory { try? FileManager.default.removeItem(at: directory) }
        }
        model.addAccount()
        return (model, store, tokens, server, sync)
    }

    func testSupersededSignInCannotPersistOrOpenAnAccount() async throws {
        for transition in ["lock", "signOut", "switch", "demo", "cancelAdd"] {
            let (model, store, tokens, server, sync) = try fixture()
            let work = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
                email: email, masterPassword: password) }
            try await server.waitForRequest("/api/sync")
            switch transition {
            case "lock": model.lock()
            case "signOut": model.signOut()
            case "switch": model.switchTo(profileId: "B")
            case "demo": model.enterDemoVault()
            default: model.cancelAddAccount()
            }
            server.reply("/api/sync", data: sync)
            await work.value
            XCTAssertNil(try store.account(profileId: "pending"), transition)
            XCTAssertNil(try tokens.refreshToken(profileId: "pending"), transition)
            XCTAssertNil(try tokens.twoFactorRememberToken(email: email), transition)
            XCTAssertNotEqual(model.currentProfileId, "pending", transition)
            XCTAssertNil(model.authError, "stale attempts must not publish errors")
        }
    }

    func testCurrentSignInStillPersistsAndOpensAccount() async throws {
        let (model, store, tokens, server, sync) = try fixture()
        let work = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync")
        server.reply("/api/sync", data: sync)
        await work.value
        XCTAssertTrue(model.isUnlocked)
        XCTAssertEqual(model.currentProfileId, "pending")
        XCTAssertNotNil(try store.account(profileId: "pending"))
        XCTAssertEqual(try tokens.refreshToken(profileId: "pending"), "refresh")
        XCTAssertEqual(try tokens.twoFactorRememberToken(email: email), "remember")
    }

    func testAutomaticSyncsPullOnlyWhenTheServerChanged() async throws {
        let (model, _, _, server, sync) = try fixture()
        let work = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync"); server.reply("/api/sync", data: sync)
        await work.value
        server.respondAutomatically("/api/sync", data: sync)
        func pulls(_ action: () async -> Void) async -> Int {
            let before = server.requestedPaths.filter { $0 == "/api/sync" }.count
            await action()
            XCTAssertNil(model.syncError)
            return server.requestedPaths.filter { $0 == "/api/sync" }.count - before
        }
        let first = await pulls { await model.refresh(onlyIfChanged: true) }
        XCTAssertEqual(first, 1, "nothing is known about this session's items until its first check")
        let unchanged = await pulls { await model.refresh(onlyIfChanged: true) }
        XCTAssertEqual(unchanged, 0)
        let asked = await pulls { await model.refresh() }
        XCTAssertEqual(asked, 1, "the Sync button always pulls")
        server.respondAutomatically("/api/accounts/revision-date", data: Data("2000".utf8))
        let changed = await pulls { await model.refresh(onlyIfChanged: true) }
        XCTAssertEqual(changed, 1)
        let settled = await pulls { await model.refresh(onlyIfChanged: true) }
        XCTAssertEqual(settled, 0)
    }

    /// Signed in and synced, with one login named "Server" and the server's
    /// revision date fixed: from here, only a pull can change what is shown.
    private func syncedFixture(suggestions: SuggestionIndex? = nil) async throws -> (AppModel, VaultStore, ControlledHTTP, Data) {
        let (model, store, _, server, sync) = try fixture(suggestions: suggestions)
        let work = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync"); server.reply("/api/sync", data: sync)
        await work.value
        guard case .unlocked(let session) = model.state else { throw CancellationError() }
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: sync) as? [String: Any])
        func encrypted(_ text: String) throws -> String { try session.userKey.encrypt(Data(text.utf8)).serialized }
        object["ciphers"] = [["id": "item", "type": 1, "revisionDate": "2026-01-01T00:00:00Z", "name": try encrypted("Server"),
                              "login": ["username": try encrypted("me"), "password": try encrypted("secret"),
                                        "uris": [["uri": try encrypted("https://example.test")]]]]]
        let withItem = try JSONSerialization.data(withJSONObject: object)
        server.respondAutomatically("/api/accounts/profile",
            data: try JSONSerialization.data(withJSONObject: XCTUnwrap(object["profile"])))
        server.respondAutomatically("/api/sync", data: withItem)
        await model.refresh()
        XCTAssertEqual(names(model), ["Server"])
        let before = pulls(server)
        await model.refresh(onlyIfChanged: true)
        XCTAssertEqual(pulls(server), before, "the fixture must start in a state that skips")
        return (model, store, server, withItem)
    }

    private func names(_ model: AppModel) -> [String] {
        guard case .unlocked(let session) = model.state else { return [] }
        return session.allItems.map(\.name)
    }

    private func pulls(_ server: ControlledHTTP) -> Int { server.requestedPaths.filter { $0 == "/api/sync" }.count }

    private func wait(for what: String, _ condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while !condition() {
            if ContinuousClock.now >= deadline {
                throw NSError(domain: "iWardenTests.Timeout", code: 1, userInfo: [NSLocalizedDescriptionKey: "Waiting for \(what)"])
            }
            try await Task.sleep(for: .milliseconds(5))
        }
    }

    private func lockAndUnlockOnline(_ model: AppModel) async throws {
        model.lock()
        await model.unlock(masterPassword: password)
        try await wait(for: "the session to come online") {
            guard case .unlocked(let session) = model.state else { return false }
            return session.canSync && !model.isWorking
        }
    }

    /// Creates an item while the connection is down, deletes it, and lets the
    /// next sync drop the pair unsent, with the pull after it failing too. The
    /// queue is then empty, but the item's row is still cached.
    private func dropAnUnsentItem(_ model: AppModel, _ store: VaultStore, _ server: ControlledHTTP, sync: Data) async throws {
        let offline = URLError(.notConnectedToInternet)
        var draft = ItemDraft(); draft.name = "Phantom"
        let create = Task { await model.createItem(draft) }
        try await server.waitForRequest("/api/ciphers"); server.fail("/api/ciphers", error: offline)
        _ = await create.value
        guard case .unlocked(let session) = model.state else { throw CancellationError() }
        await model.deleteItem(try XCTUnwrap(session.allItems.first { $0.name == "Phantom" }))
        server.holdResponse("/api/sync"); server.holdResponse("/api/accounts/revision-date")
        let retry = Task { await model.refresh() }
        try await server.waitForRequest("/api/accounts/revision-date")
        server.fail("/api/accounts/revision-date", error: offline)
        await retry.value
        XCTAssertTrue(try store.pendingWrites(profileId: "pending").isEmpty)
        XCTAssertTrue(try store.ciphers(profileId: "pending").contains { $0.cipherId.hasPrefix("local-") })
        server.respondAutomatically("/api/sync", data: sync)
        server.respondAutomatically("/api/accounts/revision-date", data: Data("1000".utf8))
    }

    func testADroppedUnsentItemIsGoneAfterTheNextUnlock() async throws {
        let (model, store, server, sync) = try await syncedFixture()
        try await dropAnUnsentItem(model, store, server, sync: sync)
        try await lockAndUnlockOnline(model)
        XCTAssertEqual(names(model), ["Server"], "the server never had the other item")
    }

    func testADroppedUnsentItemIsGoneAfterTheNextAutomaticSync() async throws {
        let (model, store, server, sync) = try await syncedFixture()
        try await dropAnUnsentItem(model, store, server, sync: sync)
        await model.refresh(onlyIfChanged: true)
        XCTAssertEqual(names(model), ["Server"], "a session rebuilt from the cache must pull")
    }

    func testARefusedSaveIsGoneAfterTheNextUnlock() async throws {
        let (model, store, server, _) = try await syncedFixture()
        guard case .unlocked(let session) = model.state, let item = session.allItems.first else { return XCTFail("no item") }
        var draft = ItemDraft.from(item, session: session); draft.name = "Refused"
        let save = Task { await model.updateItem(item, draft: draft) }
        try await server.waitForRequest("/api/ciphers/item")
        // Returning to the app mid-save caches the server's vault with the edit on top.
        await model.refresh(onlyIfChanged: true)
        XCTAssertEqual(names(model), ["Refused"])
        server.reply("/api/ciphers/item", data: Data(#"{"message":"No"}"#.utf8), status: 400)
        let saved = await save.value
        XCTAssertFalse(saved)
        XCTAssertTrue(try store.pendingWrites(profileId: "pending").isEmpty)
        try await lockAndUnlockOnline(model)
        XCTAssertEqual(names(model), ["Server"], "a refused edit must not look saved")
    }

    func testAutomaticSyncPullsWhileAnEditIsUnsent() async throws {
        let (model, store, server, _) = try await syncedFixture()
        // Queued behind the session's back, and unreadable so it stays queued.
        _ = try store.appendPendingWrite(accountProfileId: "pending", operation: .update, cipherId: "item",
            payloadJSON: "unreadable", baseRevisionDate: nil)
        let before = pulls(server)
        await model.refresh(onlyIfChanged: true)
        XCTAssertEqual(pulls(server) - before, 1)
    }

    func testAutomaticSyncPullsIntoACacheFromAnOlderSchema() async throws {
        let (model, _, server, _) = try await syncedFixture()
        model.preferences.set("older", forKey: "iWardenCacheSchemaVersion.pending")
        for expected in [1, 0] {
            let before = pulls(server)
            await model.refresh(onlyIfChanged: true)
            XCTAssertEqual(pulls(server) - before, expected)
        }
    }

    /// The whole path from the app's state to the system's list.
    func testSuggestionsFollowAutoFillBeingTurnedOnLockAndSignOut() async throws {
        let index = SuggestionIndex()
        let (model, _, _, _) = try await syncedFixture(suggestions: index)
        try await wait(for: "the provider check") { index.enabledChecks > 0 }
        XCTAssertEqual(index.users, [], "AutoFill is off")
        index.isEnabled = true
        model.retryCredentialIdentityPublishIfNeeded() // returning from system settings
        try await wait(for: "the suggestion") { index.users == ["me"] }
        let reads = index.reads
        model.lock()
        try await wait(for: "the check after locking") { index.reads > reads }
        XCTAssertEqual(index.users, ["me"], "kept, so AutoFill can offer it and unlock on demand")
        await model.unlock(masterPassword: password)
        model.signOutActiveAccount()
        try await wait(for: "removal") { index.users.isEmpty }
    }

    /// The revision date can't be trusted to show a change the server has just
    /// reported: some servers keep it in whole seconds.
    func testAReportedChangePullsEvenIfTheRevisionLooksTheSame() async throws {
        let (model, _, server, _) = try await syncedFixture()
        func checks() -> Int { server.requestedPaths.filter { $0 == "/api/accounts/revision-date" }.count }
        for (notes, expected) in [([PushNotification.connected], 0), ([.sync(type: 0)], 1),
                                  ([.connected, .sync(type: 0), .sync(type: 1)], 1), ([.connected], 0)] {
            let (pulled, checked) = (pulls(server), checks())
            for note in notes { model.handlePush(note) }
            try await wait(for: "the sync after \(notes)") { checks() > checked && !model.isWorking }
            XCTAssertEqual(checks() - checked, 1, "one sync for \(notes)")
            XCTAssertEqual(pulls(server) - pulled, expected, "\(notes)")
        }
    }

    func testExplicitSaltSurvivesLoginLockAndOfflineUnlock() async throws {
        let (model, store, _, server, sync) = try fixture(salt: "  Preserve+MySalt=  ")
        let work = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync")
        server.reply("/api/sync", data: sync)
        await work.value
        XCTAssertTrue(model.isUnlocked)
        XCTAssertEqual(try store.account(profileId: "pending")?.masterPasswordSalt, "  Preserve+MySalt=  ")
        model.lock()
        await model.unlock(masterPassword: password)
        XCTAssertTrue(model.isUnlocked)
        XCTAssertNil(model.unlockError)
    }

    func testStructuredUnlockCachesSeparateParametersAndReopensOffline() async throws {
        let (model, store, _, server, sync) = try fixture(salt: " Auth+Salt= ", unlockSalt: " Unlock+Salt= ")
        let work = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync"); server.reply("/api/sync", data: sync)
        await work.value
        XCTAssertTrue(model.isUnlocked)
        let account = try XCTUnwrap(store.account(profileId: "pending"))
        XCTAssertEqual(account.derivationSalt, " Unlock+Salt= ")
        XCTAssertEqual(try account.kdfConfiguration(), .pbkdf2(iterations: 200000))
        XCTAssertEqual(try account.authenticationParameters().masterPasswordSalt, " Auth+Salt= ")
        XCTAssertEqual(try account.authenticationParameters().kdfConfiguration(), .pbkdf2(iterations: 100000))
        model.lock(); await model.unlock(masterPassword: password)
        XCTAssertTrue(model.isUnlocked)
        XCTAssertNil(model.unlockError)
    }

    func testSplitDerivationAccountActionsUseAuthenticationHashAfterLocalVerification() async throws {
        for action in ["logout", "delete"] {
            let (model, _, _, server, sync) = try fixture(salt: " Auth= ", unlockSalt: " Unlock= ", persistent: true)
            let login = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
                email: email, masterPassword: password) }
            try await server.waitForRequest("/api/sync"); server.reply("/api/sync", data: sync)
            await login.value
            let path = action == "logout" ? "/api/accounts/security-stamp" : "/api/accounts"
            let request = try XCTUnwrap(model.accountSecurityRequest())
            let mutation = Task { action == "logout" ? await model.logOutAllSessions(masterPassword: password, request: request)
                : await model.deleteAccount(masterPassword: password, request: request) }
            try await server.waitForRequest(path)
            let body = try XCTUnwrap(server.body(path))
            let json = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
            let auth = try MasterKey.derive(masterPassword: password, salt: " Auth= ", kdf: .pbkdf2(iterations: 100000))
            XCTAssertEqual(json["masterPasswordHash"] as? String, try auth.serverAuthorizationHash(masterPassword: password))
            server.reply(path, data: Data())
            let error = await mutation.value
            XCTAssertNil(error)
        }
    }

    func testSplitDerivationRotationIsRefusedBeforeAnyMutation() async throws {
        let (model, store, _, server, sync) = try fixture(salt: " Auth= ", unlockSalt: " Unlock= ")
        let login = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync"); server.reply("/api/sync", data: sync)
        await login.value
        let account = try XCTUnwrap(store.account(profileId: "pending"))
        account.encryptedPrivateKey = "generated placeholder; must never be decrypted for an unsupported rotation"
        let requests = server.requestCount
        let request = try XCTUnwrap(model.accountSecurityRequest())
        let error = await model.rotateAccountKey(masterPassword: password, request: request)
        XCTAssertTrue(error?.contains("unlock settings isn't supported") == true)
        XCTAssertEqual(server.requestCount, requests)
    }

    private func accountActionFixture(persistent: Bool = true, keychain: MemoryKeychain = MemoryKeychain()) async throws -> (AppModel, VaultStore, TokenVault, ControlledHTTP, Data) {
        let (model, store, tokens, server, sync) = try fixture(persistent: persistent, keychain: keychain)
        let login = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync"); server.reply("/api/sync", data: sync)
        await login.value
        let account = try XCTUnwrap(store.account(profileId: "pending"))
        let master = try MasterKey.derive(masterPassword: password, salt: email, kdf: .pbkdf2(iterations: 100000))
        let user = try master.decryptUserKey(EncString(parsing: account.protectedUserKey))
        // A real generated RSA key lets rotation reach the actual write path;
        // a malformed placeholder would hide the lifecycle defect.
        var der = try RsaPrivateKey.generate().privateKeyPKCS8()
        defer { der.zeroize() }
        account.encryptedPrivateKey = try user.encrypt(der).serialized
        server.respondAutomatically("/identity/connect/token", data: try JSONSerialization.data(withJSONObject: [
            "access_token": "access", "token_type": "Bearer", "refresh_token": "refresh",
            "Key": account.protectedUserKey, "PrivateKey": try XCTUnwrap(account.encryptedPrivateKey),
            "TwoFactorToken": "remember",
        ]))
        try tokens.setRefreshToken("generated-B-refresh", profileId: "B")
        let payload = String(decoding: try JSONEncoder().encode(CipherWriteRequest(type: 1, name: "generated encrypted intent")), as: UTF8.self)
        _ = try store.appendPendingWrite(accountProfileId: "B", operation: .create,
            cipherId: "local-B", payloadJSON: payload, baseRevisionDate: nil)
        var root = try XCTUnwrap(JSONSerialization.jsonObject(with: sync) as? [String: Any])
        var profile = try XCTUnwrap(root["profile"] as? [String: Any])
        profile["privateKey"] = account.encryptedPrivateKey
        root["profile"] = profile
        return (model, store, tokens, server, try JSONSerialization.data(withJSONObject: root))
    }

    func testLockDuringEmergencyAccessPreparationPreventsPasswordReset() async throws {
        let (model, store, _, server, _) = try await accountActionFixture()
        guard case .unlocked(let session) = model.state else { return XCTFail("Expected the generated session") }
        let security = try XCTUnwrap(store.accountSecurityLockURL)
        let rsa = try XCTUnwrap(model.accountRsaPrivateKey())
        let publicKey = try RsaPublicKey(spki: rsa.publicKeySPKI())
        let grantor = try JSONDecoder().decode(EmergencyAccessGrantor.self, from: Data(
            #"{"id":"generated-grant","email":"grantor@test.invalid","status":4,"type":1,"waitTimeDays":7}"#.utf8))
        let grantorKey = try SymmetricCryptoKey.generate()
        let wrappedKey = try grantorKey.withKeyMaterial { try publicKey.encrypt($0, using: .sha1) }
        let preparation = "/api/emergency-access/generated-grant/takeover"
        let reset = "/api/emergency-access/generated-grant/password"
        server.respondAutomatically(reset, data: Data())
        let work = Task { try await model.resetEmergencyAccessPassword(
            grantor: grantor, newPassword: "generated replacement password", session: session) }
        defer { work.cancel() }
        try await server.waitForRequest(preparation)
        XCTAssertThrowsError(try ProcessFileLock.withLock(at: security, timeout: .zero) {})
        model.lock()
        server.reply(preparation, data: try JSONSerialization.data(withJSONObject: [
            "keyEncrypted": wrappedKey.serialized, "kdf": 0, "kdfIterations": 100_000,
        ]))
        do {
            try await work.value
            XCTFail("Lock must stop the password reset before sending it")
        } catch is CancellationError {}
        XCTAssertNil(server.body(reset))
        XCTAssertNoThrow(try ProcessFileLock.withLock(at: security, timeout: .zero) {})
    }

    private func performAccountAction(_ action: String, model: AppModel, request: AccountSecurityRequest? = nil) async -> String? {
        guard let request = request ?? model.accountSecurityRequest() else { XCTFail("missing request"); return "missing request" }
        switch action {
        case "rotate": return await model.rotateAccountKey(masterPassword: password, request: request)
        case "logout": return await model.logOutAllSessions(masterPassword: password, request: request)
        default: return await model.deleteAccount(masterPassword: password, request: request)
        }
    }

    private func accountActionPath(_ action: String) -> String {
        switch action {
        case "rotate": return "/api/accounts/key-management/rotate-user-account-keys"
        case "logout": return "/api/accounts/security-stamp"
        default: return "/api/accounts"
        }
    }

    private func awaitAccountMutation(_ action: String, server: ControlledHTTP, sync: Data) async throws {
        if action == "rotate" {
            try await server.waitForRequest("/api/sync"); server.reply("/api/sync", data: sync)
        }
        try await server.waitForRequest(accountActionPath(action))
    }

    func testAccountActionsPreserveOtherAccountsAndTheirPendingEdits() async throws {
        for action in ["rotate", "logout", "delete"] {
            let (model, store, tokens, server, sync) = try await accountActionFixture()
            let pendingIDs = try store.pendingWrites(profileId: "B").map(\.writeId)
            let work = Task { await self.performAccountAction(action, model: model) }
            try await awaitAccountMutation(action, server: server, sync: sync)
            server.reply(accountActionPath(action), data: Data())
            let error = await work.value
            XCTAssertNil(error, action)
            XCTAssertNotNil(try store.account(profileId: "A"), action)
            XCTAssertNotNil(try store.account(profileId: "B"), action)
            XCTAssertEqual(try store.account(profileId: "pending") != nil, action == "rotate", action)
            XCTAssertEqual(try store.keyRotationAttempt(profileId: "pending") != nil, action == "rotate", action)
            XCTAssertEqual(try store.pendingWrites(profileId: "B").map(\.writeId), pendingIDs, action)
            XCTAssertEqual(try tokens.refreshToken(profileId: "B"), "generated-B-refresh", action)
        }
    }

    func testLateAccountActionSuccessCannotRemoveTheNewActiveAccount() async throws {
        for action in ["rotate", "logout", "delete"] {
            let (model, store, tokens, server, sync) = try await accountActionFixture()
            let pendingIDs = try store.pendingWrites(profileId: "B").map(\.writeId)
            let work = Task { await self.performAccountAction(action, model: model) }
            try await awaitAccountMutation(action, server: server, sync: sync)
            model.switchTo(profileId: "B")
            server.reply(accountActionPath(action), data: Data())
            _ = await work.value
            XCTAssertEqual(model.currentProfileId, "B", action)
            XCTAssertFalse(model.isUnlocked, action)
            XCTAssertNotNil(try store.account(profileId: "B"), action)
            XCTAssertEqual(try store.pendingWrites(profileId: "B").map(\.writeId), pendingIDs, action)
            XCTAssertEqual(try tokens.refreshToken(profileId: "B"), "generated-B-refresh", action)
        }
    }

    func testRotationCannotPostAfterItsSyncOutlivesTheSession() async throws {
        for transition in ["lock", "switch"] {
            let (model, _, _, server, sync) = try await accountActionFixture()
            server.respondAutomatically(accountActionPath("rotate"), data: Data())
            let request = try XCTUnwrap(model.accountSecurityRequest())
            let work = Task { await model.rotateAccountKey(masterPassword: password, request: request) }
            try await server.waitForRequest("/api/sync")
            if transition == "lock" { model.lock() } else { model.switchTo(profileId: "B") }
            server.reply("/api/sync", data: sync)
            _ = await work.value
            XCTAssertNil(server.body(accountActionPath("rotate")), "revoked rotation must not be sent")
            XCTAssertEqual(model.currentProfileId, transition == "lock" ? "pending" : "B")
            XCTAssertFalse(model.isUnlocked)
        }
    }

    func testDeferredSecuritySubmissionCannotTargetAFreshSignIn() async throws {
        for action in ["rotate", "logout", "delete"] {
            let (model, store, _, server, sync) = try await accountActionFixture()
            // Matches the forms' unstructured Task: its body may start after
            // the originating view/session disappeared. Both sessions use the
            // same generated password, so password verification cannot bind it.
            let request = try XCTUnwrap(model.accountSecurityRequest())
            let submit = { await self.performAccountAction(action, model: model, request: request) }
            model.lock()
            model.addAccount()
            server.respondAutomatically("/api/sync", data: sync)
            server.respondAutomatically(accountActionPath(action), data: Data())
            await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
                email: email, masterPassword: password)
            XCTAssertTrue(model.isUnlocked)
            let requests = server.requestCount
            _ = await submit()
            XCTAssertEqual(server.requestCount, requests, "a deferred old confirmation must not transmit: \(action)")
            XCTAssertTrue(model.isUnlocked, action)
            XCTAssertNotNil(try store.account(profileId: "pending"), action)
        }
    }

    func testDismissedSecurityRequestCannotTransmitOrCancelItsReplacement() async throws {
        for action in ["rotate", "logout", "delete"] {
            let (model, store, _, server, sync) = try await accountActionFixture()
            let dismissed = try XCTUnwrap(model.accountSecurityRequest())
            let replacement = try XCTUnwrap(model.accountSecurityRequest())
            dismissed.cancel()
            let requests = server.requestCount
            let error = await performAccountAction(action, model: model, request: dismissed)
            XCTAssertEqual(error, AccountSecurityRequest.expiredMessage)
            XCTAssertEqual(server.requestCount, requests)
            XCTAssertTrue(model.isCurrentAccountSecurityRequest(replacement))
            XCTAssertNotNil(try store.account(profileId: "pending"))
            let work = Task { await self.performAccountAction(action, model: model, request: replacement) }
            try await awaitAccountMutation(action, server: server, sync: sync)
            server.reply(accountActionPath(action), data: Data())
            let result = await work.value
            XCTAssertNil(result)
            XCTAssertEqual(try store.account(profileId: "pending") != nil, action == "rotate")
        }
    }

    func testSecurityRequestCannotBindOtherAccountMetadataToTheActiveSession() async throws {
        let (model, store, _, server, _) = try await accountActionFixture()
        let origin = try XCTUnwrap(model.accountSecurityRequest())
        let other = try VaultAccountContext(XCTUnwrap(store.account(profileId: "B")))
        let wrong = AccountSecurityRequest(account: other, sessionAuthorization: origin.sessionAuthorization)
        let requests = server.requestCount
        for action in ["rotate", "logout", "delete"] {
            let error = await performAccountAction(action, model: model, request: wrong)
            XCTAssertNotNil(error)
            XCTAssertEqual(server.requestCount, requests)
        }
        XCTAssertTrue(model.isUnlocked)
        XCTAssertNotNil(try store.account(profileId: "pending"))
    }

    func testCancelledRotationDuringItsPullDoesNotPostOrRemoveLocalData() async throws {
        let (model, store, _, server, sync) = try await accountActionFixture()
        let request = try XCTUnwrap(model.accountSecurityRequest())
        server.respondAutomatically(accountActionPath("rotate"), data: Data())
        let work = Task { await model.rotateAccountKey(masterPassword: password, request: request) }
        try await server.waitForRequest("/api/sync")
        request.cancel()
        server.reply("/api/sync", data: sync)
        let error = await work.value
        XCTAssertNil(error, "dismissed forms receive no stale error")
        XCTAssertNil(server.body(accountActionPath("rotate")))
        XCTAssertTrue(model.isUnlocked)
        XCTAssertFalse(model.isWorking)
        XCTAssertNotNil(try store.account(profileId: "pending"))
    }

    func testAccountSecurityActionsKeepQueuedUncertainAndUnreadableIntents() async throws {
        for action in ["rotate", "logout", "delete"] {
            for state in ["queued", "uncertain", "unreadable"] {
                let (model, store, _, server, sync) = try await accountActionFixture()
                let payload = state == "unreadable" ? "original unreadable encrypted bytes"
                    : String(decoding: try JSONEncoder().encode(CipherWriteRequest(type: 1, name: "generated encrypted intent")), as: UTF8.self)
                let write = try store.appendPendingWrite(accountProfileId: "pending", operation: .create,
                    cipherId: "local-security-control", payloadJSON: payload, baseRevisionDate: nil)
                if state == "uncertain" {
                    _ = try store.beginPendingWriteAttempt(profileId: "pending", operation: .create,
                        cipherId: write.cipherId, payloadJSON: payload, writeIds: [write.writeId])
                }
                let id = write.writeId
                // Deliberately do not refresh the UI badge: the actual store,
                // including another process's writes, must decide this gate.
                XCTAssertEqual(model.pendingWriteCount, 0)
                server.respondAutomatically("/api/sync", data: sync)
                server.respondAutomatically(accountActionPath(action), data: Data())
                let requests = server.requestCount
                let error = await performAccountAction(action, model: model)
                XCTAssertNotNil(error, "\(action): \(state)")
                XCTAssertEqual(server.requestCount, requests, "must refuse before any account-security network request")
                XCTAssertTrue(model.isUnlocked)
                XCTAssertNotNil(try store.account(profileId: "pending"))
                let remaining = try store.pendingWrites(profileId: "pending")
                XCTAssertEqual(remaining.map(\.writeId), [id])
                XCTAssertEqual(remaining.first?.payloadJSON, payload)
                XCTAssertEqual(try store.pendingWriteAttempt(profileId: "pending") != nil, state == "uncertain")
            }
        }
    }

    func testAnotherStoreCannotAcceptAPersonalIntentDuringSecurityMutation() async throws {
        for action in ["rotate", "logout", "delete"] {
            let (model, store, _, server, sync) = try await accountActionFixture()
            let url = try XCTUnwrap(store.container.configurations.first?.url)
            let second = try VaultStore(directURL: url)
            let work = Task { await self.performAccountAction(action, model: model) }
            try await awaitAccountMutation(action, server: server, sync: sync)
            XCTAssertThrowsError(try second.appendPendingWrite(accountProfileId: "pending", operation: .create,
                cipherId: "local-concurrent-control", payloadJSON: "generated encrypted bytes", baseRevisionDate: nil),
                "an edit cannot be accepted between the empty-queue check and destructive cleanup")
            XCTAssertTrue(try second.pendingWrites(profileId: "pending").isEmpty)
            server.reply(accountActionPath(action), data: Data())
            let error = await work.value
            XCTAssertNil(error)
            XCTAssertEqual(try store.account(profileId: "pending") != nil, action == "rotate")
        }
    }

    func testSecurityActionChecksForNewEditsAfterWaitingForExclusiveAccess() async throws {
        let (model, store, _, server, sync) = try await accountActionFixture()
        let shared = try await ProcessFileLock.acquire(at: XCTUnwrap(store.accountSecurityLockURL), mode: .shared)
        defer { shared.release() }
        let second = try VaultStore(directURL: XCTUnwrap(store.container.configurations.first?.url))
        server.respondAutomatically("/api/sync", data: sync)
        server.respondAutomatically(accountActionPath("logout"), data: Data())
        let requests = server.requestCount
        let request = try XCTUnwrap(model.accountSecurityRequest())
        let work = Task { await model.logOutAllSessions(masterPassword: password, request: request) }
        try await waitForSecurityWork(model)
        let id = try second.appendPendingWrite(accountProfileId: "pending", operation: .create,
            cipherId: "local-arrived-while-waiting", payloadJSON: "original encrypted bytes", baseRevisionDate: nil).writeId
        shared.release()
        let error = await work.value
        XCTAssertTrue(error?.contains("pending vault changes") == true)
        XCTAssertEqual(server.requestCount, requests)
        XCTAssertTrue(model.isUnlocked)
        XCTAssertEqual(try store.pendingWrites(profileId: "pending").map(\.writeId), [id])
    }

    func testCancelledSecurityWaiterCannotStartAfterItsLeaseBecomesAvailable() async throws {
        let (model, store, _, server, _) = try await accountActionFixture()
        let shared = try await ProcessFileLock.acquire(at: XCTUnwrap(store.accountSecurityLockURL), mode: .shared)
        defer { shared.release() }
        server.respondAutomatically(accountActionPath("logout"), data: Data())
        let requests = server.requestCount
        let request = try XCTUnwrap(model.accountSecurityRequest())
        let work = Task { await model.logOutAllSessions(masterPassword: password, request: request) }
        try await waitForSecurityWork(model)
        request.cancel(); shared.release()
        _ = await work.value
        XCTAssertEqual(server.requestCount, requests)
        XCTAssertTrue(model.isUnlocked)
        XCTAssertNotNil(try store.account(profileId: "pending"))
    }

    func testSecurityActionsCannotFallBackToUncoordinatedMemoryStorage() async throws {
        for action in ["rotate", "logout", "delete"] {
            let (model, store, _, server, sync) = try await accountActionFixture(persistent: false)
            server.respondAutomatically("/api/sync", data: sync)
            server.respondAutomatically(accountActionPath(action), data: Data())
            let requests = server.requestCount
            let error = await performAccountAction(action, model: model)
            XCTAssertTrue(error?.contains("saved vault is unavailable") == true)
            XCTAssertEqual(server.requestCount, requests)
            XCTAssertTrue(model.isUnlocked)
            XCTAssertNotNil(try store.account(profileId: "pending"))
        }
    }

    private func waitForSecurityWork(_ model: AppModel) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(3))
        while !model.isWorking {
            guard ContinuousClock.now < deadline else { throw URLError(.timedOut) }
            await Task.yield()
        }
    }

    func testUncertainRotationMustQuarantineCachedUseAcrossStoreReopen() async throws {
        let (model, store, _, server, sync) = try await accountActionFixture()
        let work = Task { await self.performAccountAction("rotate", model: model) }
        try await awaitAccountMutation("rotate", server: server, sync: sync)
        server.fail(accountActionPath("rotate"), error: URLError(.networkConnectionLost))
        let error = await work.value
        XCTAssertNotNil(error)
        XCTAssertNotNil(try store.account(profileId: "pending"), "Keep recovery material")
        XCTAssertFalse(model.isUnlocked, "An uncertain rotation must quarantine the old session")
        let reopened = try VaultStore(directURL: XCTUnwrap(store.container.configurations.first?.url))
        let account = try VaultAccountContext(XCTUnwrap(reopened.account(profileId: "pending")))
        let unlocker = VaultUnlocker(store: reopened, keychain: MemoryKeychain())
        XCTAssertThrowsError(try unlocker.unlockContext(account: account), "Require authoritative recovery before offline key use")
        XCTAssertThrowsError(try reopened.appendPendingWrite(accountProfileId: "pending", operation: .create,
            cipherId: "local-after-uncertain-rotation", payloadJSON: "generated old-key ciphertext", baseRevisionDate: nil),
            "Do not accept old-key edits until account/key reconciliation")
    }

    func testRotationPersistenceFailureCannotTransmitAndKeepsOriginalSession() async throws {
        let (model, store, _, server, sync) = try await accountActionFixture()
        store.checkKeyRotationPersistence = { throw CocoaError(.fileWriteOutOfSpace) }
        let work = Task { await self.performAccountAction("rotate", model: model) }
        try await server.waitForRequest("/api/sync")
        server.reply("/api/sync", data: sync)
        let error = await work.value
        XCTAssertNotNil(error)
        XCTAssertNil(server.body(accountActionPath("rotate")))
        XCTAssertNil(try store.keyRotationAttempt(profileId: "pending"))
        XCTAssertTrue(model.isUnlocked)
        XCTAssertNotNil(try store.account(profileId: "pending"))
    }

    func testLocalAccountRemovalCannotDiscardCustodyDuringExclusiveSecurityAccess() async throws {
        for removeAll in [false, true] {
            let (model, store, tokens, _, _) = try await accountActionFixture()
            let security = try XCTUnwrap(store.accountSecurityLockURL)
            try ProcessFileLock.withLock(at: security, timeout: .zero) {
                if removeAll {
                    model.signOut()
                } else {
                    model.removeAccount(profileId: "pending")
                }
            }
            XCTAssertNotNil(try store.account(profileId: "pending"), "removeAll = \(removeAll)")
            XCTAssertEqual(try tokens.refreshToken(profileId: "pending"), "refresh", "removeAll = \(removeAll)")
            XCTAssertNotNil(try store.account(profileId: "B"))
            XCTAssertEqual(try store.pendingWrites(profileId: "B").count, 1)
            if removeAll {
                model.signOut()
                XCTAssertTrue(try store.accounts().isEmpty)
                XCTAssertNil(try tokens.refreshToken(profileId: "B"))
            } else {
                model.removeAccount(profileId: "pending")
                XCTAssertNotNil(try store.account(profileId: "B"))
                XCTAssertEqual(try store.pendingWrites(profileId: "B").count, 1)
                XCTAssertEqual(try tokens.refreshToken(profileId: "B"), "generated-B-refresh")
            }
            XCTAssertNil(try store.account(profileId: "pending"))
            XCTAssertNil(try tokens.refreshToken(profileId: "pending"))
            XCTAssertNil(try tokens.twoFactorRememberToken(email: email))
        }
    }

    func testFailedAccountRemovalRollsBackCacheAndKeepsCredentials() async throws {
        for removeAll in [false, true] {
            let (model, store, tokens, _, _) = try await accountActionFixture()
            let security = try XCTUnwrap(store.accountSecurityLockURL)
            let delivery = try XCTUnwrap(store.pendingDeliveryLockURL)
            store.checkAccountRemovalPersistence = {
                XCTAssertThrowsError(try ProcessFileLock.withLock(at: security, timeout: .zero) {})
                XCTAssertThrowsError(try ProcessFileLock.withLock(at: delivery, timeout: .zero) {})
                throw CocoaError(.fileWriteOutOfSpace)
            }
            if removeAll { model.signOut() }
            else { model.removeAccount(profileId: "pending") }
            XCTAssertFalse(model.isUnlocked)
            XCTAssertNotNil(model.unlockError)
            XCTAssertNotNil(try store.account(profileId: "pending"))
            XCTAssertEqual(try tokens.refreshToken(profileId: "pending"), "refresh")
            XCTAssertEqual(try tokens.twoFactorRememberToken(email: email), "remember")
            XCTAssertNotNil(try store.account(profileId: "B"))
            XCTAssertEqual(try store.pendingWrites(profileId: "B").count, 1)
        }
    }

    func testLastAccountRemovalFinishesSignOutWithoutReacquiringAccess() async throws {
        let (model, store, tokens, _, _) = try await accountActionFixture()
        model.removeAccount(profileId: "A")
        model.removeAccount(profileId: "B")
        model.signOutActiveAccount()
        guard case .signedOut = model.state else { return XCTFail("Expected final sign-out") }
        XCTAssertNil(model.unlockError)
        XCTAssertTrue(try store.accounts().isEmpty)
        XCTAssertNil(try tokens.refreshToken(profileId: "pending"))
        XCTAssertNil(try tokens.twoFactorRememberToken(email: email))
    }

    func testServerDeletionReportsLocalCleanupFailureAndKeepsCustody() async throws {
        let (model, store, tokens, server, sync) = try await accountActionFixture()
        store.checkAccountRemovalPersistence = { throw CocoaError(.fileWriteOutOfSpace) }
        let work = Task { await self.performAccountAction("delete", model: model) }
        defer { work.cancel() }
        try await awaitAccountMutation("delete", server: server, sync: sync)
        server.reply(accountActionPath("delete"), data: Data())
        let error = await work.value
        XCTAssertTrue(error?.contains("server completed") == true)
        XCTAssertEqual(model.unlockError, error)
        XCTAssertFalse(model.isUnlocked)
        XCTAssertNotNil(try store.account(profileId: "pending"))
        XCTAssertEqual(try tokens.refreshToken(profileId: "pending"), "refresh")
    }

    func testLostRotationRetainsEncryptedOriginalSnapshotAndCannotBeRemovedOrReplaced() async throws {
        let (model, store, tokens, server, sync) = try await accountActionFixture()
        guard case .unlocked(let original) = model.state else { return XCTFail("not unlocked") }
        let work = Task { await self.performAccountAction("rotate", model: model) }
        try await awaitAccountMutation("rotate", server: server, sync: sync)
        let during = try XCTUnwrap(store.keyRotationAttempt(profileId: "pending"))
        XCTAssertTrue(try original.userKey.decrypt(EncString(parsing: during.encryptedRecoverySnapshot)) == sync)
        XCTAssertEqual(during.account.protectedUserKey, try store.account(profileId: "pending")?.protectedUserKey)
        XCTAssertNotEqual(during.candidateProtectedUserKey, during.account.protectedUserKey)
        server.fail(accountActionPath("rotate"), error: URLError(.networkConnectionLost))
        _ = await work.value
        model.removeAccount(profileId: "pending")
        XCTAssertNotNil(try store.account(profileId: "pending"))
        model.signOut()
        XCTAssertNotNil(try store.account(profileId: "pending"))
        XCTAssertThrowsError(try store.clear())
        XCTAssertEqual(try store.keyRotationAttempt(profileId: "pending")?.attemptId, during.attemptId)
        let before = try tokens.refreshToken(profileId: "pending")
        model.addAccount()
        let login = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync"); server.reply("/api/sync", data: sync)
        await login.value
        XCTAssertFalse(model.isUnlocked, "a fresh old-key login cannot clear uncertainty")
        XCTAssertEqual(try tokens.refreshToken(profileId: "pending"), before)
        XCTAssertEqual(try store.keyRotationAttempt(profileId: "pending")?.attemptId, during.attemptId)
    }

    private func lostRotationWithCandidate(keychain: MemoryKeychain = MemoryKeychain()) async throws -> (AppModel, VaultStore, TokenVault, ControlledHTTP, Data, LockedAccount) {
        let (model, store, tokens, server, sync) = try await accountActionFixture(keychain: keychain)
        let locked = try XCTUnwrap(LockedAccount(stored: XCTUnwrap(store.account(profileId: "pending"))))
        XCTAssertTrue(model.setPin("271828")) // generated fake Keychain only
        let work = Task { await self.performAccountAction("rotate", model: model) }
        try await awaitAccountMutation("rotate", server: server, sync: sync)
        let payload = try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(server.body(accountActionPath("rotate")))) as? [String: Any])
        let keys = try XCTUnwrap(payload["accountKeys"] as? [String: Any])
        let privateKey = try XCTUnwrap(keys["userKeyEncryptedAccountPrivateKey"] as? String)
        let attempt = try XCTUnwrap(store.keyRotationAttempt(profileId: "pending"))
        var root = try XCTUnwrap(JSONSerialization.jsonObject(with: sync) as? [String: Any])
        var profile = try XCTUnwrap(root["profile"] as? [String: Any])
        profile["key"] = attempt.candidateProtectedUserKey; profile["privateKey"] = privateKey
        root["profile"] = profile
        server.fail(accountActionPath("rotate"), error: URLError(.networkConnectionLost))
        _ = await work.value
        server.respondAutomatically("/identity/connect/token", data: try JSONSerialization.data(withJSONObject: [
            "access_token": "new-access", "token_type": "Bearer", "refresh_token": "new-refresh",
            "Key": attempt.candidateProtectedUserKey, "PrivateKey": privateKey,
        ]))
        return (model, store, tokens, server, try JSONSerialization.data(withJSONObject: root), locked)
    }

    private struct SentRotation {
        let model: AppModel, store: VaultStore, server: ControlledHTTP, work: Task<String?, Never>
        /// The vault as it was when the rotation was sent.
        let original: [String: Any]
        let oldKey: SymmetricCryptoKey
        let attempt: KeyRotationAttempt
    }

    /// A rotation of a vault with one item and one folder, sent but not answered.
    private func sentRotation() async throws -> SentRotation {
        let (model, store, _, server, sync) = try await accountActionFixture()
        guard case .unlocked(let session) = model.state else { throw XCTSkip("not unlocked") }
        XCTAssertTrue(model.setPin("271828")) // generated fake Keychain only
        func encrypt(_ text: String) throws -> String { try session.userKey.encrypt(Data(text.utf8)).serialized }
        var original = try XCTUnwrap(JSONSerialization.jsonObject(with: sync) as? [String: Any])
        original["ciphers"] = [["id": "item", "type": 1, "name": try encrypt("Generated item"),
                                "login": ["password": try encrypt("generated password")]]]
        original["folders"] = [["id": "folder", "name": try encrypt("Generated folder")]]
        let work = Task { await self.performAccountAction("rotate", model: model) }
        try await awaitAccountMutation("rotate", server: server, sync: JSONSerialization.data(withJSONObject: original))
        return SentRotation(model: model, store: store, server: server, work: work, original: original,
            oldKey: session.userKey, attempt: try XCTUnwrap(store.keyRotationAttempt(profileId: "pending")))
    }

    private let rotationRefusal = Data(
        #"{"message":"All existing trusted device keys must be included in the rotation","object":"error"}"#.utf8)

    func testVerifiedRotationRefusalKeepsTheVaultUsable() async throws {
        for status in [400, 413, 422] {
            let sent = try await sentRotation()
            let (model, store, server) = (sent.model, sent.store, sent.server)
            server.reply(accountActionPath("rotate"), data: rotationRefusal, status: status)
            try await server.waitForRequest("/api/sync")
            XCTAssertThrowsError(try store.requireNoKeyRotation(profileId: "pending"), "still fenced until verified")
            server.reply("/api/sync", data: try JSONSerialization.data(withJSONObject: sent.original))
            let message = await sent.work.value
            XCTAssertEqual(message, "The server refused to rotate the key, and nothing was changed. The server said: "
                + "\"All existing trusted device keys must be included in the rotation\"")
            XCTAssertTrue(model.isUnlocked)
            XCTAssertNoThrow(try store.requireNoKeyRotation(profileId: "pending"))
            XCTAssertEqual(try store.account(profileId: "pending")?.protectedUserKey, sent.attempt.account.protectedUserKey)
            model.lock()
            XCTAssertFalse(model.keyRotationNeedsRecovery)
            XCTAssertTrue(model.isPinUnlockEnabled)
            await model.unlock(masterPassword: password)
            XCTAssertTrue(model.isUnlocked, model.unlockError ?? "")
        }
    }

    func testLockingWhileARefusalIsVerifiedDoesNotStrandTheAccount() async throws {
        let sent = try await sentRotation()
        sent.server.reply(accountActionPath("rotate"), data: Data("not JSON".utf8), status: 422)
        try await sent.server.waitForRequest("/api/sync")
        sent.model.lock()
        XCTAssertTrue(sent.model.keyRotationNeedsRecovery)
        sent.server.reply("/api/sync", data: try JSONSerialization.data(withJSONObject: sent.original))
        _ = await sent.work.value
        XCTAssertFalse(sent.model.isUnlocked)
        XCTAssertFalse(sent.model.keyRotationNeedsRecovery)
        XCTAssertEqual(sent.model.unlockError, "The server refused to rotate the key, and nothing was changed.")
        await sent.model.unlock(masterPassword: password)
        XCTAssertTrue(sent.model.isUnlocked, sent.model.unlockError ?? "")
    }

    /// A server that saves in steps can refuse after changing part of the vault.
    func testUnverifiedRotationRefusalKeepsTheFence() async throws {
        for change in ["item under another key", "missing item", "new account key", "new private key", "other account", "no answer"] {
            let sent = try await sentRotation()
            sent.server.reply(accountActionPath("rotate"), data: rotationRefusal, status: 400)
            try await sent.server.waitForRequest("/api/sync")
            var current = sent.original
            var profile = try XCTUnwrap(current["profile"] as? [String: Any])
            switch change {
            case "item under another key":
                current["folders"] = [["id": "folder",
                    "name": try SymmetricCryptoKey.generate().encrypt(Data("Generated folder".utf8)).serialized]]
            case "missing item": current["ciphers"] = [[String: Any]]()
            case "new account key": profile["key"] = sent.attempt.candidateProtectedUserKey
            case "new private key": profile["privateKey"] = try sent.oldKey.encrypt(Data("changed".utf8)).serialized
            case "other account": profile["id"] = "B"
            default: break
            }
            current["profile"] = profile
            if change == "no answer" {
                sent.server.fail("/api/sync", error: URLError(.networkConnectionLost))
            } else {
                sent.server.reply("/api/sync", data: try JSONSerialization.data(withJSONObject: current))
            }
            let message = await sent.work.value
            XCTAssertEqual(message, KeyRotationRecoveryError.required.localizedDescription, change)
            XCTAssertFalse(sent.model.isUnlocked, change)
            XCTAssertTrue(sent.model.keyRotationNeedsRecovery, change)
            XCTAssertEqual(try sent.store.keyRotationAttempt(profileId: "pending")?.attemptId, sent.attempt.attemptId, change)
        }
    }

    /// None of these says the server is finished with the request.
    func testUncertainRotationAnswersAreNeverTreatedAsRefusals() async throws {
        for status in [408, 500, 502, 504] {
            let sent = try await sentRotation()
            let requests = sent.server.requestCount
            sent.server.reply(accountActionPath("rotate"), data: rotationRefusal, status: status)
            _ = await sent.work.value
            XCTAssertEqual(sent.server.requestCount, requests, "\(status)")
            XCTAssertTrue(sent.model.keyRotationNeedsRecovery, "\(status)")
        }
    }

    func testOnlyTheRecoveryScreenCanSignOutOfAnUnconfirmedRotation() async throws {
        let (model, store, tokens, server, sync) = try await accountActionFixture()
        model.signOutDiscardingKeyRotation()
        XCTAssertTrue(model.isUnlocked, "does nothing without an unconfirmed rotation")
        let work = Task { await self.performAccountAction("rotate", model: model) }
        try await awaitAccountMutation("rotate", server: server, sync: sync)
        server.fail(accountActionPath("rotate"), error: URLError(.networkConnectionLost))
        _ = await work.value
        model.signOutActiveAccount()
        XCTAssertNotNil(try store.keyRotationAttempt(profileId: "pending"), "an ordinary sign-out keeps the recovery data")
        XCTAssertTrue(model.signOutWarning.contains("recovery copy"))
        let bWrites = try store.pendingWrites(profileId: "B").map(\.writeId)

        model.signOutDiscardingKeyRotation()
        XCTAssertNil(try store.account(profileId: "pending"))
        XCTAssertNoThrow(try store.requireNoKeyRotation(profileId: "pending"))
        XCTAssertNil(try tokens.refreshToken(profileId: "pending"))
        XCTAssertNotNil(try store.account(profileId: "A"))
        XCTAssertEqual(try store.pendingWrites(profileId: "B").map(\.writeId), bWrites)

        model.addAccount()
        let login = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync"); server.reply("/api/sync", data: sync)
        await login.value
        XCTAssertTrue(model.isUnlocked, model.authError ?? "signing in again must work")
    }

    func testCandidateRecoveryDurablyReconcilesKeepsCopyAndDropsOldQuickUnlock() async throws {
        let (model, store, tokens, server, candidate, oldLocked) = try await lostRotationWithCandidate()
        let old = try XCTUnwrap(store.keyRotationAttempt(profileId: "pending"))
        let copy = try model.encryptedKeyRotationRecoveryCopy()
        XCTAssertNil(copy.range(of: Data(password.utf8)))
        let bWrites = try store.pendingWrites(profileId: "B").map(\.writeId)
        model.beginKeyRotationRecovery()
        XCTAssertEqual(model.rotationRecoveryAttempt?.attemptId, old.attemptId)
        let login = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync"); server.reply("/api/sync", data: candidate)
        await login.value
        XCTAssertTrue(model.isUnlocked, model.authError ?? "not unlocked")
        XCTAssertNil(try store.keyRotationAttempt(profileId: "pending"))
        XCTAssertEqual(try store.account(profileId: "pending")?.protectedUserKey, old.candidateProtectedUserKey)
        XCTAssertEqual(try tokens.refreshToken(profileId: "pending"), "new-refresh")
        XCTAssertFalse(model.isPinUnlockEnabled)
        XCTAssertEqual(try store.pendingWrites(profileId: "B").map(\.writeId), bWrites)
        XCTAssertEqual(try tokens.refreshToken(profileId: "B"), "generated-B-refresh")
        let receipt = try XCTUnwrap(store.keyRotationRecoveryCopies(profileId: "pending").first)
        XCTAssertEqual(try JSONDecoder().decode(KeyRotationAttempt.self, from: receipt).attemptId, old.attemptId)
        let unlock = UnlockService(store: store, unlockStore: VaultKeyStore(keychain: MemoryKeychain()))
        do { _ = try await unlock.unlock(masterPassword: password, account: oldLocked); XCTFail("stale cached key cannot unlock a reconciled account") }
        catch VaultUnlockError.accountChanged {}
    }

    func testRecoveryKeepsTheFenceWhenEitherReportedKeyHasAMixedSnapshot() async throws {
        for candidateReported in [false, true] {
            let keychain = MemoryKeychain()
            let (model, store, tokens, server, candidate, oldLocked) = try await lostRotationWithCandidate(keychain: keychain)
            let attempt = try XCTUnwrap(store.keyRotationAttempt(profileId: "pending"))
            let master = try MasterKey.derive(masterPassword: password, salt: oldLocked.derivationSalt, kdf: oldLocked.kdf)
            let oldKey = try master.decryptUserKey(EncString(parsing: attempt.account.protectedUserKey))
            let newKey = try master.decryptUserKey(EncString(parsing: attempt.candidateProtectedUserKey))
            let reported = candidateReported ? newKey : oldKey
            let other = candidateReported ? oldKey : newKey
            var response = try XCTUnwrap(JSONSerialization.jsonObject(with: candidate) as? [String: Any])
            if !candidateReported {
                var profile = try XCTUnwrap(response["profile"] as? [String: Any])
                let originalPrivateKey = try XCTUnwrap(attempt.account.encryptedPrivateKey)
                profile["key"] = attempt.account.protectedUserKey
                profile["privateKey"] = originalPrivateKey
                response["profile"] = profile
                server.respondAutomatically("/identity/connect/token", data: try JSONSerialization.data(withJSONObject: [
                    "access_token": "reported-old-access", "token_type": "Bearer", "refresh_token": "reported-old-refresh",
                    "Key": attempt.account.protectedUserKey, "PrivateKey": originalPrivateKey,
                ]))
            }
            response["ciphers"] = [["id": "mixed-item", "type": 1,
                "name": try reported.encrypt(Data("Generated item".utf8)).serialized,
                "login": ["password": try other.encrypt(Data("generated mixed password".utf8)).serialized],
            ]]
            let snapshot = try JSONSerialization.data(withJSONObject: response)
            let originalRefresh = try tokens.refreshToken(profileId: "pending")
            model.beginKeyRotationRecovery()
            let login = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
                email: email, masterPassword: password) }
            try await server.waitForRequest("/api/sync")
            server.reply("/api/sync", data: snapshot)
            await login.value
            XCTAssertFalse(model.isUnlocked)
            XCTAssertEqual(model.authError, KeyRotationRecoveryError.incompleteSnapshot.localizedDescription)
            XCTAssertEqual(try store.keyRotationAttempt(profileId: "pending")?.attemptId, attempt.attemptId)
            XCTAssertEqual(try store.account(profileId: "pending")?.protectedUserKey, attempt.account.protectedUserKey)
            XCTAssertEqual(try tokens.refreshToken(profileId: "pending"), originalRefresh)
            XCTAssertTrue(VaultKeyStore(keychain: keychain).isPinUnlockEnabled(profileId: "pending"))
            XCTAssertTrue(try store.keyRotationRecoveryCopies(profileId: "pending").isEmpty)
        }
    }

    func testCancelledRecoveryCannotClearJournalAfterFreshSnapshotReturns() async throws {
        let (model, store, _, server, candidate, _) = try await lostRotationWithCandidate()
        let attempt = try XCTUnwrap(store.keyRotationAttempt(profileId: "pending"))
        model.beginKeyRotationRecovery()
        let login = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync")
        model.cancelAddAccount()
        server.reply("/api/sync", data: candidate)
        await login.value
        XCTAssertFalse(model.isUnlocked)
        XCTAssertEqual(try store.keyRotationAttempt(profileId: "pending")?.attemptId, attempt.attemptId)
        XCTAssertEqual(try store.account(profileId: "pending")?.protectedUserKey, attempt.account.protectedUserKey)
        XCTAssertTrue(try store.keyRotationRecoveryCopies(profileId: "pending").isEmpty)
    }

    func testRecoverySaveFailureCannotReleaseANewSessionOrClearItsFence() async throws {
        let (model, store, _, server, candidate, _) = try await lostRotationWithCandidate()
        let attempt = try XCTUnwrap(store.keyRotationAttempt(profileId: "pending"))
        store.checkKeyRotationPersistence = { throw CocoaError(.fileWriteOutOfSpace) }
        model.beginKeyRotationRecovery()
        let login = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync"); server.reply("/api/sync", data: candidate)
        await login.value
        XCTAssertFalse(model.isUnlocked)
        XCTAssertEqual(try store.keyRotationAttempt(profileId: "pending")?.attemptId, attempt.attemptId)
        XCTAssertEqual(try store.account(profileId: "pending")?.protectedUserKey, attempt.account.protectedUserKey)
        XCTAssertTrue(try store.keyRotationRecoveryCopies(profileId: "pending").isEmpty)
    }

    func testFailedOldCustodyRemovalCannotClearFenceOrReleaseCandidateSession() async throws {
        let keychain = MemoryKeychain()
        let (model, store, _, server, candidate, _) = try await lostRotationWithCandidate(keychain: keychain)
        let attempt = try XCTUnwrap(store.keyRotationAttempt(profileId: "pending"))
        keychain.failingRemovals = true
        model.beginKeyRotationRecovery()
        let login = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync"); server.reply("/api/sync", data: candidate)
        await login.value
        keychain.failingRemovals = false
        XCTAssertFalse(model.isUnlocked)
        XCTAssertEqual(try store.keyRotationAttempt(profileId: "pending")?.attemptId, attempt.attemptId)
        XCTAssertEqual(try store.account(profileId: "pending")?.protectedUserKey, attempt.account.protectedUserKey)
    }

    func testRecoveryCannotRetargetAForeignSnapshotOrReplaceANewerAttempt() async throws {
        for change in ["foreign", "newer-attempt", "revision"] {
            let (model, store, _, server, candidate, _) = try await lostRotationWithCandidate()
            let attempt = try XCTUnwrap(store.keyRotationAttempt(profileId: "pending"))
            model.beginKeyRotationRecovery()
            if change == "revision" { server.holdResponse("/api/accounts/revision-date") }
            let login = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
                email: email, masterPassword: password) }
            if change == "revision" {
                try await server.waitForRequest("/api/accounts/revision-date")
                let row = try XCTUnwrap(store.container.mainContext.fetch(FetchDescriptor<StoredKeyRotationAttempt>()).first)
                row.attemptId = UUID().uuidString
                try store.container.mainContext.save()
                server.reply("/api/accounts/revision-date", data: Data("1000".utf8))
            }
            try await server.waitForRequest("/api/sync")
            var snapshot = try XCTUnwrap(JSONSerialization.jsonObject(with: candidate) as? [String: Any])
            if change == "foreign" {
                var profile = try XCTUnwrap(snapshot["profile"] as? [String: Any])
                profile["id"] = "foreign-account"; snapshot["profile"] = profile
            } else if change == "newer-attempt" {
                let row = try XCTUnwrap(store.container.mainContext.fetch(SwiftData.FetchDescriptor<StoredKeyRotationAttempt>()).first)
                row.attemptId = UUID().uuidString
                try store.container.mainContext.save()
            }
            server.reply("/api/sync", data: try JSONSerialization.data(withJSONObject: snapshot))
            await login.value
            XCTAssertFalse(model.isUnlocked)
            XCTAssertNotNil(try store.keyRotationAttempt(profileId: "pending"))
            XCTAssertEqual(try store.account(profileId: "pending")?.protectedUserKey, attempt.account.protectedUserKey)
            XCTAssertTrue(try store.keyRotationRecoveryCopies(profileId: "pending").isEmpty)
            XCTAssertNil(try store.account(profileId: "foreign-account"))
        }
    }

    func testNormalLoginHoldsSharedSecurityAccessWhilePersistingCredentials() async throws {
        let keychain = MemoryKeychain()
        let (model, store, _, server, sync) = try await accountActionFixture(keychain: keychain)
        // The device identifier is public routing metadata created before
        // authentication. Observe the subsequent credential/cache tail only.
        model.lock(); model.addAccount()
        let url = try XCTUnwrap(store.accountSecurityLockURL)
        let checks = OSAllocatedUnfairLock(initialState: 0)
        keychain.checkSet = { _ in
            do {
                try ProcessFileLock.withLock(at: url, timeout: .zero) { }
                XCTFail("Rotation cannot obtain exclusive access during the normal credential/cache tail")
            } catch ProcessFileLock.Failure.timeout { }
            checks.withLock { $0 += 1 }
        }
        let login = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync"); server.reply("/api/sync", data: sync)
        await login.value
        XCTAssertTrue(model.isUnlocked)
        XCTAssertGreaterThan(checks.withLock { $0 }, 0)
    }

    func testRotationRejectsForeignSyncAndChangedCachedOwnership() async throws {
        for change in ["foreign", "cache"] {
            let (model, store, _, server, sync) = try await accountActionFixture()
            server.respondAutomatically(accountActionPath("rotate"), data: Data())
            let request = try XCTUnwrap(model.accountSecurityRequest())
            let work = Task { await model.rotateAccountKey(masterPassword: password, request: request) }
            try await server.waitForRequest("/api/sync")
            var response = sync
            if change == "foreign" {
                var root = try XCTUnwrap(JSONSerialization.jsonObject(with: sync) as? [String: Any])
                var profile = try XCTUnwrap(root["profile"] as? [String: Any])
                profile["id"] = "other-generated-account"; root["profile"] = profile
                response = try JSONSerialization.data(withJSONObject: root)
            } else {
                let account = try XCTUnwrap(store.account(profileId: "pending"))
                account.protectedUserKey = "replacement generated encrypted key"
                try store.container.mainContext.save()
            }
            server.reply("/api/sync", data: response)
            let error = await work.value
            XCTAssertNotNil(error)
            XCTAssertNil(server.body(accountActionPath("rotate")))
            XCTAssertNotNil(try store.account(profileId: "pending"))
            XCTAssertNotNil(try store.account(profileId: "B"))
        }
    }

    func testLateAccountActionCannotClearANewSignInProgressOrReportItsOldError() async throws {
        for fail in [false, true] {
            let (model, _, _, server, _) = try await accountActionFixture()
            let request = try XCTUnwrap(model.accountSecurityRequest())
            let old = Task { await model.logOutAllSessions(masterPassword: password, request: request) }
            try await server.waitForRequest(accountActionPath("logout"))
            model.switchTo(profileId: "B")
            model.addAccount()
            let login = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
                email: email, masterPassword: password) }
            // The new sign-in can authenticate while the old action waits,
            // but its snapshot needs shared access after the old one releases.
            try await waitForSecurityWork(model)
            XCTAssertTrue(model.isWorking)
            if fail { server.fail(accountActionPath("logout"), error: URLError(.networkConnectionLost)) }
            else { server.reply(accountActionPath("logout"), data: Data()) }
            let oldError = await old.value
            XCTAssertNil(oldError)
            try await server.waitForRequest("/api/sync")
            XCTAssertTrue(model.isWorking, "old completion must not clear the new authentication indicator")
            XCTAssertEqual(model.currentProfileId, "B")
            model.cancelAddAccount()
            await login.value
            XCTAssertFalse(model.isWorking)
        }
    }

    func testPendingIndicatorsFollowTheAccountAndSafePullDoesNotRaiseAnotherModalError() async throws {
        let (model, store, _, server, data) = try fixture()
        let login = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync")
        server.reply("/api/sync", data: data)
        await login.value
        let payload = String(decoding: try JSONEncoder().encode(CipherWriteRequest(type: 1, name: "encrypted")), as: UTF8.self)
        let id = try store.appendPendingWrite(accountProfileId: "pending", operation: .create,
            cipherId: "local-review", payloadJSON: payload, baseRevisionDate: nil).writeId
        _ = try store.beginPendingWriteAttempt(profileId: "pending", operation: .create,
            cipherId: "local-review", payloadJSON: payload, writeIds: [id])
        model.refreshPendingWriteCount()
        XCTAssertEqual(model.pendingCipherIDs, ["local-review"])
        XCTAssertTrue(model.pendingWriteNeedsReview)
        let before = server.requestCount
        let pull = Task { await model.refresh() }
        try await server.waitForRequest("/api/sync")
        server.reply("/api/sync", data: data)
        await pull.value
        XCTAssertNil(model.syncError, "A safe pull uses persistent review status instead of another modal error")
        XCTAssertEqual(server.requestCount - before, 2, "Only sync and revision reads are allowed")
        XCTAssertEqual(try store.pendingWrites(profileId: "pending").count, 1)
        model.switchTo(profileId: "A")
        XCTAssertTrue(model.pendingCipherIDs.isEmpty)
        XCTAssertEqual(model.pendingWriteCount, 0)
        XCTAssertFalse(model.pendingWriteNeedsReview)
        model.switchTo(profileId: "pending")
        XCTAssertEqual(model.pendingCipherIDs, ["local-review"])
        XCTAssertTrue(model.pendingWriteNeedsReview)
    }

    func testChangedSyncUnlockSettingsCannotPersistLoginCredentials() async throws {
        let (model, store, tokens, server, sync) = try fixture(salt: " Auth= ", unlockSalt: " Unlock= ")
        let login = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync")
        var root = try XCTUnwrap(JSONSerialization.jsonObject(with: sync) as? [String: Any])
        var decryption = try XCTUnwrap(root["userDecryption"] as? [String: Any])
        var unlock = try XCTUnwrap(decryption["masterPasswordUnlock"] as? [String: Any])
        unlock["salt"] = "changed fixture salt"
        decryption["masterPasswordUnlock"] = unlock; root["userDecryption"] = decryption
        server.reply("/api/sync", data: try JSONSerialization.data(withJSONObject: root))
        await login.value
        XCTAssertFalse(model.isUnlocked)
        XCTAssertNil(try store.account(profileId: "pending"))
        XCTAssertNil(try tokens.refreshToken(profileId: "pending"))
        XCTAssertNil(try tokens.twoFactorRememberToken(email: email))
    }

    func testStructuredSsoUnlockPersistsBothDerivations() async throws {
        let (model, store, _, server, sync) = try fixture(sso: { url in
            let query = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
            var redirect = try XCTUnwrap(URLComponents(string: XCTUnwrap(query.first { $0.name == "redirect_uri" }?.value)))
            redirect.queryItems = [URLQueryItem(name: "code", value: "fixture"),
                URLQueryItem(name: "state", value: query.first { $0.name == "state" }?.value)]
            return try XCTUnwrap(redirect.url)
        }, salt: " Auth= ", unlockSalt: " Unlock= ")
        let login = Task { await model.signInWithSSO(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync"); server.reply("/api/sync", data: sync)
        await login.value
        XCTAssertTrue(model.isUnlocked)
        let account = try XCTUnwrap(store.account(profileId: "pending"))
        XCTAssertEqual(account.derivationSalt, " Unlock= ")
        XCTAssertEqual(try account.authenticationParameters().masterPasswordSalt, " Auth= ")
    }

    func testDerivationPinsDoNotComeFromAnotherServerWithTheSameEmail() async throws {
        let (model, store, _, server, sync) = try fixture()
        let other = StoredAccount(profileId: "other-server", email: email,
            apiBaseURL: "https://different.example.test/api", identityBaseURL: "https://different.example.test/identity",
            kdfType: 0, kdfIterations: 600000, kdfMemory: nil, kdfParallelism: nil,
            protectedUserKey: "unrelated generated ciphertext", encryptedPrivateKey: nil, lastSyncDate: nil)
        store.container.mainContext.insert(other)
        try store.container.mainContext.save()
        server.respondAutomatically("/api/sync", data: sync)
        await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password)
        XCTAssertTrue(model.isUnlocked, "A different server must not supply this account's KDF pins")
        XCTAssertNil(model.authError)
    }

    @MainActor
    private final class BrowserGate {
        private var pending: CheckedContinuation<URL, Error>?
        func wait(_ url: URL) async throws -> URL { try await withCheckedThrowingContinuation { pending = $0 } }
        func waitForStart() async throws {
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            while pending == nil {
                if ContinuousClock.now >= deadline { throw URLError(.timedOut) }
                await Task.yield()
            }
        }
        func complete() {
            pending?.resume(returning: URL(string: "bitwarden://sso-callback?code=late&state=late")!)
            pending = nil
        }
    }

    func testSupersededSSOBrowserCannotStartATokenExchange() async throws {
        for transition in ["switch", "signOut", "cancelAdd"] {
            let gate = BrowserGate()
            let (model, store, tokens, server, _) = try fixture(sso: gate.wait)
            let work = Task { await model.signInWithSSO(server: .selfHosted,
                selfHostedURL: server.url.absoluteString, email: email, masterPassword: password) }
            try await gate.waitForStart()
            switch transition {
            case "switch": model.switchTo(profileId: "B")
            case "signOut": model.signOut()
            default: model.cancelAddAccount()
            }
            // The fake browser deliberately ignores task cancellation. A late
            // callback must still be rejected before state/code validation.
            gate.complete()
            await work.value
            XCTAssertEqual(server.requestCount, 0)
            XCTAssertNil(try store.account(profileId: "pending"))
            XCTAssertNil(try tokens.refreshToken(profileId: "pending"))
            XCTAssertNil(model.authError)
            XCTAssertFalse(model.isWorking)
        }
    }

    func testOldAuthenticationCleanupCannotClearANewerAttempt() async throws {
        let gate = BrowserGate()
        let (model, _, _, server, sync) = try fixture(sso: gate.wait)
        let old = Task { await model.signInWithSSO(server: .selfHosted,
            selfHostedURL: server.url.absoluteString, email: email, masterPassword: password) }
        try await gate.waitForStart()
        let fresh = Task { await model.signIn(server: .selfHosted,
            selfHostedURL: server.url.absoluteString, email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync")
        gate.complete()
        await old.value
        XCTAssertTrue(model.isWorking)
        XCTAssertNil(model.authError)
        server.reply("/api/sync", data: sync)
        await fresh.value
        XCTAssertEqual(model.currentProfileId, "pending")
        XCTAssertFalse(model.isWorking)
    }

    func testCallerCancellationStopsActualLoginAndPersistsNothing() async throws {
        let (model, store, tokens, server, _) = try fixture()
        let work = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync")
        work.cancel()
        await work.value
        try await server.waitForStop("/api/sync")
        XCTAssertTrue(server.stoppedPaths.contains("/api/sync"))
        XCTAssertNil(try store.account(profileId: "pending"))
        XCTAssertNil(try tokens.refreshToken(profileId: "pending"))
        XCTAssertNil(try tokens.twoFactorRememberToken(email: email))
        XCTAssertNil(model.authError)
    }

    // MARK: Post-migration backfill

    /// Each account's cache is filled by its own pull, so one account
    /// finishing must not excuse another whose server revision is unchanged.
    func testEveryAccountBackfillsOnceAfterAMigration() async throws {
        let (model, _, server, snapshot) = try await secondAccountFixture()
        for expected in [1, 0] {
            let before = server.requestedPaths.filter { $0 == "/api/sync" }.count
            if expected == 1 { server.holdResponse("/api/sync") }
            await model.unlock(masterPassword: password)
            if expected == 1 {
                // An online edit replaces the whole item, so none may be sent
                // from a cache that is still missing the new columns.
                try await server.waitForRequest("/api/sync")
                guard case .unlocked(let session) = model.state else { return XCTFail("must stay unlocked") }
                XCTAssertFalse(session.canSync, "not online until the backfill has finished")
                server.reply("/api/sync", data: snapshot)
            }
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            func online() -> Bool {
                guard case .unlocked(let session) = model.state else { return false }
                return session.canSync && !model.isWorking
            }
            while !online() {
                if ContinuousClock.now >= deadline { return XCTFail("never came online: \(model.unlockError ?? "")") }
                await Task.yield()
            }
            XCTAssertNil(model.syncError)
            XCTAssertEqual(server.requestedPaths.filter { $0 == "/api/sync" }.count - before, expected)
            model.lock()
        }
    }

    /// Once a queued create is sent, the item goes by the server's ID. A pull
    /// that then fails must not leave the temporary one on screen: anything
    /// done to that item would target an ID the server never had.
    func testAFailedPullAfterSendingShowsTheServersItem() async throws {
        for backfilled in [false, true] {
            let (model, store, server, snapshot) = try await secondAccountFixture()
            func items() -> [String] {
                guard case .unlocked(let session) = model.state else { return [] }
                return session.allItems.map(\.id)
            }
            func until(_ condition: () -> Bool) async throws {
                let deadline = ContinuousClock.now.advanced(by: .seconds(5))
                while !condition() {
                    if ContinuousClock.now >= deadline { return XCTFail("timed out with \(items()), backfilled: \(backfilled)") }
                    await Task.yield()
                }
            }
            func queueCreate() throws {
                _ = try store.appendPendingWrite(accountProfileId: "A", operation: .create, cipherId: "local-1",
                    payloadJSON: #"{"type":1,"name":"2.a|a|a","favorite":false,"reprompt":0}"#, baseRevisionDate: nil)
                try store.reapplyPendingWrites(profileId: "A")
            }
            server.respondAutomatically("/api/ciphers", data: Data(#"{"id":"srv1","type":1,"name":"2.a|a|a"}"#.utf8))
            var refresh: Task<Void, Never>?
            if backfilled {
                await model.unlock(masterPassword: password)
                try await until { if case .unlocked(let session) = model.state { session.canSync && !model.isWorking } else { false } }
                try queueCreate()
                server.holdResponse("/api/sync")
                refresh = Task { await model.refresh() }
            } else {
                try queueCreate()
                server.holdResponse("/api/sync")
                await model.unlock(masterPassword: password)
                XCTAssertEqual(items(), ["local-1"])
            }
            try await server.waitForRequest("/api/sync")
            server.reply("/api/sync", data: snapshot, status: 500)
            await refresh?.value
            try await until { items() == ["srv1"] }
            XCTAssertEqual(model.pendingWriteCount, 0)
            model.lock()
        }
    }

    /// A second account, unlocked for the first time since its cache was
    /// written, at the revision the server still reports.
    private func secondAccountFixture() async throws -> (AppModel, VaultStore, ControlledHTTP, Data) {
        let (model, store, tokens, server, sync) = try fixture()
        let login = Task { await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password) }
        try await server.waitForRequest("/api/sync"); server.reply("/api/sync", data: sync)
        await login.value
        server.respondAutomatically("/api/sync", data: sync)
        await model.refresh()
        XCTAssertNil(model.syncError)

        let wrapped = try XCTUnwrap(store.account(profileId: "pending")).protectedUserKey
        let snapshot = try JSONSerialization.data(withJSONObject: [
            "profile": ["id": "A", "email": "A@test.invalid", "key": wrapped], "folders": [], "ciphers": [],
        ])
        try store.saveSession(profileId: "A", email: "A@test.invalid", environment: .selfHosted(server.url),
            kdf: JSONDecoder().decode(PreloginResponse.self, from: JSONSerialization.data(withJSONObject:
                ["kdf": 0, "kdfIterations": 100000, "salt": email])),
            protectedUserKey: wrapped, encryptedPrivateKey: nil,
            sync: JSONDecoder().decode(SyncResponse.self, from: snapshot), syncDate: .now, serverRevisionMs: 1000)
        try tokens.setRefreshToken("refresh", profileId: "A")
        server.respondAutomatically("/api/sync", data: snapshot)
        server.respondAutomatically("/api/accounts/profile", data: try JSONSerialization.data(withJSONObject:
            ["id": "A", "email": "A@test.invalid", "key": wrapped]))
        model.switchTo(profileId: "A")
        return (model, store, server, snapshot)
    }

    // MARK: Trashing an original

    /// Signs in to a vault holding a personal and an organization copy of one
    /// login, with an unrelated edit waiting, so personal writes are queued.
    private func sharedItemFixture() async throws -> (AppModel, VaultStore, ControlledHTTP, VaultSession) {
        let (model, store, _, server, sync) = try fixture()
        var root = try XCTUnwrap(JSONSerialization.jsonObject(with: sync) as? [String: Any])
        var profile = try XCTUnwrap(root["profile"] as? [String: Any])
        let wrapped = try XCTUnwrap(profile["key"] as? String)
        let user = try MasterKey.derive(masterPassword: password, salt: email, kdf: .pbkdf2(iterations: 100_000))
            .decryptUserKey(EncString(parsing: wrapped))
        let org = try SymmetricCryptoKey.generate(), rsa = try RsaPrivateKey.generate()
        let privateKey = try user.encrypt(rsa.privateKeyPKCS8()).serialized
        profile["privateKey"] = privateKey
        profile["organizations"] = [["id": "org", "name": "Org", "enabled": true, "status": 2,
            "key": try org.withKeyMaterial { try RsaPublicKey(spki: rsa.publicKeySPKI()).encrypt($0).serialized }]]
        root["profile"] = profile
        root["collections"] = [["id": "col", "organizationId": "org", "name": try org.encrypt(Data("Team".utf8)).serialized,
            "readOnly": false]]
        func login(_ id: String, _ key: SymmetricCryptoKey, revision: String) throws -> [String: Any] {
            ["id": id, "type": 1, "name": try key.encrypt(Data("Bank".utf8)).serialized, "revisionDate": revision,
             "login": ["password": try key.encrypt(Data("pw".utf8)).serialized]]
        }
        var shared = try login("shared", org, revision: "2026-01-01T00:00:00.000Z")
        shared["organizationId"] = "org"; shared["collectionIds"] = ["col"]
        root["ciphers"] = [try login("mine", user, revision: "2026-02-01T00:00:00.000Z"), shared]
        server.respondAutomatically("/identity/connect/token", data: try JSONSerialization.data(withJSONObject: [
            "access_token": "access", "token_type": "Bearer", "refresh_token": "refresh", "Key": wrapped,
            "PrivateKey": privateKey,
        ]))
        server.respondAutomatically("/api/sync", data: try JSONSerialization.data(withJSONObject: root))
        await model.signIn(server: .selfHosted, selfHostedURL: server.url.absoluteString,
            email: email, masterPassword: password)
        guard case .unlocked(let session) = model.state else { throw XCTSkip("sign-in failed: \(model.authError ?? "")") }
        let payload = String(decoding: try JSONEncoder().encode(CipherWriteRequest(type: 1, name: "waiting")), as: UTF8.self)
        _ = try store.appendPendingWrite(accountProfileId: "pending", operation: .update,
            cipherId: "unrelated", payloadJSON: payload, baseRevisionDate: nil)
        server.respondAutomatically("/api/ciphers/unrelated", data: Data(#"{"id":"unrelated","type":1}"#.utf8))
        server.respondAutomatically("/api/ciphers/shared/delete", data: Data())
        return (model, store, server, session)
    }

    func testMoveToPersonalVaultTrashesTheOriginalOnlyAfterTheCopyExists() async throws {
        for accepted in [false, true] {
            let (model, store, server, session) = try await sharedItemFixture()
            let item = try XCTUnwrap(session.items.first { $0.id == "shared" })
            let move = Task { await model.moveToPersonalVault(item) }
            try await server.waitForRequest("/api/ciphers")
            XCTAssertFalse(server.requestedPaths.contains("/api/ciphers/shared/delete"), "the copy is not confirmed yet")
            server.reply("/api/ciphers", data: accepted ? Data(#"{"id":"new","type":1}"#.utf8) : Data(), status: accepted ? 200 : 400)
            let moved = await move.value
            XCTAssertEqual(moved, accepted)
            XCTAssertEqual(server.requestedPaths.contains("/api/ciphers/shared/delete"), accepted)
            XCTAssertEqual(model.syncError == nil, accepted)
            XCTAssertFalse(try store.pendingWrites(profileId: "pending").contains { $0.operation == PendingWriteOperation.create.rawValue },
                           "a failed move leaves no copy to arrive later")
        }
    }

    func testMergeKeepsOrganizationDuplicatesWhileTheMergedLoginIsQueued() async throws {
        let (model, store, server, _) = try await sharedItemFixture()
        server.respondAutomatically("/api/ciphers/mine", data: Data(#"{"id":"mine","type":1}"#.utf8))
        let merged = await model.mergeDuplicates(["mine", "shared"])
        XCTAssertFalse(merged)
        XCTAssertNotNil(model.syncError)
        XCTAssertFalse(server.requestedPaths.contains("/api/ciphers/shared/delete"))
        XCTAssertTrue(try store.pendingWrites(profileId: "pending").contains { $0.cipherId == "mine" }, "the merged login is saved")
    }
}

/// Stands in for the system's AutoFill suggestion list.
@MainActor
private final class SuggestionIndex: CredentialIdentityStoreClient {
    var isEnabled = false
    private(set) var enabledChecks = 0
    private(set) var reads = 0
    private var values: [any ASCredentialIdentity] = []
    var users: [String] { values.map(\.user) }

    func enabled() async -> Bool { enabledChecks += 1; return isEnabled }
    func entries() async throws -> [any ASCredentialIdentity] { reads += 1; return values }
    func save(_ entries: [any ASCredentialIdentity]) async throws { values += entries }
    func remove(_ entries: [any ASCredentialIdentity]) async throws {
        let ids = Set(entries.map(\.recordIdentifier))
        values.removeAll { ids.contains($0.recordIdentifier) }
    }
}
