import Foundation
import WardenAPI
import WardenCrypto
import WardenPasskey
import WardenSecurity
import WardenStore
import XCTest
@testable import WardenVault

/// Controlled transport: each request is held until the test releases it.
final class ExtensionHTTP: @unchecked Sendable {
    private let lock = NSLock()
    private var pending: [String: ExtensionHTTPProtocol] = [:]
    private var bodies: [String: Data] = [:]
    private var paths: [String] = []
    let url = URL(string: "https://\(UUID().uuidString.lowercased()).test.invalid")!
    var seen: [String] { lock.withLock { paths } }
    func session() -> URLSession {
        ExtensionHTTPProtocol.lock.withLock { ExtensionHTTPProtocol.servers = ExtensionHTTPProtocol.servers.filter { $0.value.value != nil }; ExtensionHTTPProtocol.servers[url.host!] = ExtensionHTTPProtocol.Weak(self) }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [ExtensionHTTPProtocol.self]
        return URLSession(configuration: configuration)
    }
    func receive(_ request: ExtensionHTTPProtocol) {
        let path = request.request.url!.path
        var body = request.request.httpBody ?? Data()
        if let stream = request.request.httpBodyStream {
            stream.open()
            defer { stream.close() }
            var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let count = stream.read(&buffer, maxLength: buffer.count)
                if count <= 0 { break }
                body.append(contentsOf: buffer.prefix(count))
            }
        }
        lock.withLock { pending[path] = request; paths.append(path); bodies[path] = body }
    }
    func wait(_ path: String) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while !lock.withLock({ pending[path] != nil }) {
            if ContinuousClock.now >= deadline { throw URLError(.timedOut) }
            try await Task.sleep(for: .milliseconds(1))
        }
    }
    func rawBody(_ path: String) -> Data { lock.withLock { bodies[path]! } }
    func fail(_ path: String, error: Error) {
        let request = lock.withLock { pending.removeValue(forKey: path)! }
        request.client?.urlProtocol(request, didFailWithError: error)
    }
    func body(_ path: String) throws -> [String: Any] {
        try JSONSerialization.jsonObject(with: lock.withLock { bodies[path]! }) as! [String: Any]
    }
    func reply(_ path: String, json: [String: Any], status: Int = 200) throws {
        let request = lock.withLock { pending.removeValue(forKey: path)! }
        request.client?.urlProtocol(request, didReceive: HTTPURLResponse(url: request.request.url!, statusCode: status,
            httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
        request.client?.urlProtocol(request, didLoad: try JSONSerialization.data(withJSONObject: json))
        request.client?.urlProtocolDidFinishLoading(request)
    }
}
final class ExtensionHTTPProtocol: URLProtocol, @unchecked Sendable {
    static let lock = NSLock()
    final class Weak { weak var value: ExtensionHTTP?; init(_ value: ExtensionHTTP) { self.value = value } }
    nonisolated(unsafe) static var servers: [String: Weak] = [:]
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() { Self.lock.withLock { Self.servers[request.url!.host!]?.value }?.receive(self) }
    override func stopLoading() {}
}

@MainActor
final class ExtensionRequestTests: XCTestCase {
    private func fixture(at url: URL? = nil) throws -> (ExtensionFixture, VaultAccountContext, ExtensionHTTP, TokenVault) {
        let fixture = try ExtensionFixture.make(at: url)
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let http = ExtensionHTTP()
        let tokens = TokenVault(keychain: fixture.keychain)
        try tokens.setRefreshToken("original", profileId: account.profileId)
        return (fixture, account, http, tokens)
    }

    func testRegistrationExcludesRotationUntilSaveAndPublicationComplete() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: "passkey-rotation-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let (fixture, account, http, _) = try fixture(at: directory.appending(path: "vault.store"))
        let security = try XCTUnwrap(fixture.store.accountSecurityLockURL)
        let publication = DerivationGate()
        let registrar = PasskeyRegistrar(store: fixture.store, keychain: fixture.keychain,
            makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) },
            publishSuggestions: { _, _ in await publication.wait() })
        let task = Task { try await registrar.register(Self.registration, userKey: fixture.userKey, account: account) }
        defer { task.cancel() }
        try await completeAuthentication(http, account: account)
        try await http.wait("/api/ciphers")
        XCTAssertThrowsError(try ProcessFileLock.withLock(at: security, timeout: .zero) {})
        var saved = try http.body("/api/ciphers")
        saved["id"] = "generated-passkey"
        try http.reply("/api/ciphers", json: saved)
        try await publication.started()
        XCTAssertThrowsError(try ProcessFileLock.withLock(at: security, timeout: .zero) {})
        await publication.release()
        _ = try await task.value
        XCTAssertNoThrow(try ProcessFileLock.withLock(at: security, timeout: .zero) {})
    }

    func testRegistrationRechecksOriginalAccountAfterWaitingForSecurityAccess() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: "passkey-binding-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appending(path: "vault.store")
        let (fixture, account, http, tokens) = try fixture(at: url)
        let security = try await ProcessFileLock.acquire(at: XCTUnwrap(fixture.store.accountSecurityLockURL))
        defer { security.release() }
        let registrar = PasskeyRegistrar(store: fixture.store, keychain: fixture.keychain,
            makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) })
        var started = false
        let task = Task {
            started = true
            return try await registrar.register(Self.registration, userKey: fixture.userKey, account: account)
        }
        defer { task.cancel() }
        while !started { await Task.yield() }
        let competingStore = try VaultStore(directURL: url)
        let changed = try XCTUnwrap(competingStore.account(profileId: account.profileId))
        changed.protectedUserKey = "replaced wrapped key"
        try competingStore.container.mainContext.save()
        security.release()
        do {
            _ = try await task.value
            XCTFail("An old passkey registration must not refresh or write under a replaced key")
        } catch VaultUnlockError.accountChanged {}
        XCTAssertTrue(http.seen.isEmpty)
        XCTAssertEqual(try tokens.refreshToken(profileId: account.profileId), "original")
    }

    func testWrongRefreshedIdentityCannotWriteOrReplaceToken() async throws {
        for registration in [false, true] {
            let (fixture, account, http, tokens) = try fixture()
            let makeClient: @Sendable (ServerEnvironment) -> WardenClient = { _ in
                WardenClient(environment: .selfHosted(http.url), session: http.session())
            }
            let task = Task {
                if registration {
                    _ = try await PasskeyRegistrar(store: fixture.store, keychain: fixture.keychain, makeClient: makeClient)
                        .register(Self.registration, userKey: fixture.userKey, account: account)
                } else {
                    try await LoginSaver(store: fixture.store, keychain: fixture.keychain, makeClient: makeClient)
                        .save(name: "New", username: "alice", password: "secret", uri: nil, userKey: fixture.userKey, account: account)
                }
            }
            try await http.wait("/identity/connect/token")
            try http.reply("/identity/connect/token", json: ["access_token": "access", "token_type": "Bearer", "refresh_token": "rotated"])
            try await http.wait("/api/accounts/profile")
            try http.reply("/api/accounts/profile", json: ["id": "foreign", "email": account.email, "key": account.protectedUserKey])
            if case .success = await task.result { XCTFail("foreign refresh must fail") }
            XCTAssertFalse(http.seen.contains("/api/ciphers"))
            XCTAssertNil(try tokens.refreshToken(profileId: account.profileId))
        }
    }

    func testRevokedRefreshStartsNoProfileOrCipherRequest() async throws {
        let (fixture, account, http, tokens) = try fixture()
        let lease = SessionAuthorization()
        let saver = LoginSaver(store: fixture.store, keychain: fixture.keychain,
            makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) })
        let task = Task { try await saver.save(name: "New", username: nil, password: nil, uri: nil,
            userKey: fixture.userKey, account: account, authorization: lease) }
        try await http.wait("/identity/connect/token")
        lease.revoke()
        try http.reply("/identity/connect/token", json: ["access_token": "access", "token_type": "Bearer", "refresh_token": "rotated"])
        if case .success = await task.result { XCTFail("revoked request must fail") }
        XCTAssertEqual(http.seen, ["/identity/connect/token"])
        XCTAssertEqual(try tokens.refreshToken(profileId: account.profileId), "original")
    }

    func testRemovedAccountCannotContinueAfterRefresh() async throws {
        let (fixture, account, http, _) = try fixture()
        let saver = LoginSaver(store: fixture.store, keychain: fixture.keychain,
            makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) })
        let task = Task { try await saver.save(name: "New", username: nil, password: nil, uri: nil,
            userKey: fixture.userKey, account: account) }
        try await http.wait("/identity/connect/token")
        try fixture.store.deleteAccount(profileId: account.profileId)
        try http.reply("/identity/connect/token", json: ["access_token": "access", "token_type": "Bearer"])
        if case .success = await task.result { XCTFail("removed account must fail") }
        XCTAssertEqual(http.seen, ["/identity/connect/token"])
    }

    func testBoundLoginSavePersistsDecryptableCipherBeforeSuccess() async throws {
        let (fixture, account, http, _) = try fixture()
        let saver = LoginSaver(store: fixture.store, keychain: fixture.keychain,
            makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) })
        let task = Task { try await saver.save(name: "New", username: " alice ", password: " secret with spaces ", uri: nil,
            userKey: fixture.userKey, account: account) }
        try await completeAuthentication(http, account: account)
        try await http.wait("/api/ciphers")
        var body = try http.body("/api/ciphers")
        body["id"] = "new-item"
        try http.reply("/api/ciphers", json: body)
        try await task.value
        let saved = try XCTUnwrap(fixture.store.ciphers(profileId: account.profileId).first { $0.cipherId == "new-item" })
        XCTAssertEqual(try fixture.userKey.decryptUTF8(EncString(parsing: XCTUnwrap(saved.name))), "New")
        XCTAssertEqual(try fixture.userKey.decryptUTF8(EncString(parsing: XCTUnwrap(saved.password))), " secret with spaces ")
        XCTAssertEqual(try fixture.userKey.decryptUTF8(EncString(parsing: XCTUnwrap(saved.username))), " alice ")
    }

    func testLateCreateResponseAfterRevocationDoesNotCacheOrPublish() async throws {
        let (fixture, account, http, _) = try fixture()
        let lease = SessionAuthorization()
        let saver = LoginSaver(store: fixture.store, keychain: fixture.keychain,
            makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) },
            publishSuggestions: { _, _ in XCTFail("cancelled save published") })
        let task = Task { try await saver.save(name: "New", username: "alice", password: "secret", uri: nil,
            userKey: fixture.userKey, account: account, authorization: lease) }
        try await completeAuthentication(http, account: account)
        try await http.wait("/api/ciphers")
        lease.revoke()
        var response = try http.body("/api/ciphers")
        response["id"] = "cancelled-item"
        try http.reply("/api/ciphers", json: response)
        if case .success = await task.result { XCTFail("cancelled save reported success") }
        XCTAssertFalse(try fixture.store.ciphers(profileId: account.profileId).contains { $0.cipherId == "cancelled-item" })
    }

    func testUnknownLoginSaveRequiresReviewAndCannotFillOrBlindlyResend() async throws {
        let (fixture, account, http, _) = try fixture()
        let saver = LoginSaver(store: fixture.store, keychain: fixture.keychain,
            makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) })
        let model = ExtensionModel(unlocker: VaultUnlocker(store: fixture.store, keychain: fixture.keychain),
            serviceIdentifiers: ["https://unmatched.test"], targetRecordIdentifier: nil,
            onFill: { _, _ in XCTFail("An uncertain save must not complete a fill") }, onCancel: {}, saver: saver)
        model.start()
        await model.unlockWithMasterPassword(ExtensionFixture.password)
        model.beginCreateLogin()
        let first = Task { await model.saveNewLogin(name: "Generated", username: "user", password: "secret", uri: "https://unmatched.test") }
        try await completeAuthentication(http, account: account)
        try await http.wait("/api/ciphers")
        http.fail("/api/ciphers", error: URLError(.networkConnectionLost))
        await first.value
        XCTAssertTrue(model.errorMessage?.contains("review pending changes") == true)
        let retry = Task { await model.saveNewLogin(name: "Generated", username: "user", password: "secret", uri: "https://unmatched.test") }
        try await completeAuthentication(http, account: account)
        await retry.value
        XCTAssertEqual(http.seen.filter { $0 == "/api/ciphers" }.count, 1)
        XCTAssertEqual(try fixture.store.pendingWrites(profileId: account.profileId).count, 1)
        XCTAssertTrue(model.errorMessage?.contains("review its pending changes") == true)
    }

    func testOpenCredentialPickerWaitsForExclusiveAccountSecurityAccessToEnd() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: "fill-security-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let fixture = try ExtensionFixture.make(at: directory.appending(path: "vault.store"))
        let security = try XCTUnwrap(fixture.store.accountSecurityLockURL)
        var passwords: [String] = []
        var heldDuringFill = false
        let model = ExtensionModel(unlocker: VaultUnlocker(store: fixture.store, keychain: fixture.keychain),
            serviceIdentifiers: ["https://example.com"], targetRecordIdentifier: nil,
            onFill: { _, password in
                passwords.append(password)
                do { try ProcessFileLock.withLock(at: security, timeout: .zero) {} }
                catch ProcessFileLock.Failure.timeout { heldDuringFill = true }
                catch { XCTFail("Unexpected lock failure: \(error)") }
            }, onCancel: {})
        model.start()
        await model.unlockWithMasterPassword(ExtensionFixture.password)
        guard case .list(let credentials) = model.phase else { return XCTFail("Expected a credential picker") }
        let credential = try XCTUnwrap(credentials.first(where: { $0.id == "c1" }))
        try ProcessFileLock.withLock(at: security, timeout: .zero) { model.fill(credential) }
        XCTAssertTrue(passwords.isEmpty)
        XCTAssertNotNil(model.errorMessage)
        heldDuringFill = false
        model.fill(credential)
        XCTAssertEqual(passwords, ["s3cret"])
        XCTAssertTrue(heldDuringFill)
        XCTAssertNoThrow(try ProcessFileLock.withLock(at: security, timeout: .zero) {})
    }

    func testCancelDuringPasswordDerivationCannotFillOrUnlock() async throws {
        let fixture = try ExtensionFixture.make()
        let gate = DerivationGate()
        var cancellations = 0
        let model = ExtensionModel(unlocker: VaultUnlocker(store: fixture.store, keychain: fixture.keychain),
            serviceIdentifiers: [], targetRecordIdentifier: "c1", onFill: { _, _ in XCTFail("late fill") },
            onCancel: { cancellations += 1 })
        model.deriveUserKey = { _, _ in await gate.wait(); return fixture.userKey }
        model.start()
        let task = Task { await model.unlockWithMasterPassword("fixture") }
        try await gate.started()
        model.cancel()
        await gate.release()
        await task.value
        model.cancel()
        XCTAssertEqual(cancellations, 1)
        XCTAssertFalse(model.isWorking)
        guard case .unlock = model.phase else { return XCTFail("cancelled unlock published a result") }
    }

    func testActiveAccountChangeDuringUnlockDoesNotRedirectRequest() async throws {
        let fixture = try ExtensionFixture.make()
        try Self.addSecondAccount(to: fixture.store)
        let active = ActiveProfile("p1")
        let gate = DerivationGate()
        let key = fixture.userKey
        var filled: String?
        let model = ExtensionModel(unlocker: VaultUnlocker(store: fixture.store, keychain: fixture.keychain,
            activeProfileId: { active.value }), serviceIdentifiers: ["https://example.com"], targetRecordIdentifier: CredentialRecordIdentifier(account: try VaultAccountContext(XCTUnwrap(fixture.store.account(profileId: "p1"))), cipherId: "c1").serialized,
            onFill: { filled = $1 }, onCancel: {})
        model.deriveUserKey = { _, _ in await gate.wait(); return key }
        model.start()
        let task = Task { await model.unlockWithMasterPassword("fixture") }
        try await gate.started()
        active.value = "p2"
        await gate.release()
        await task.value
        XCTAssertEqual(filled, "s3cret")
        XCTAssertEqual(model.selectedAccount?.id, "p1")
    }

    func testCancellingPasskeyRegistrationStopsNetworkAndCompletion() async throws {
        let (fixture, _, http, _) = try fixture()
        let registrar = PasskeyRegistrar(store: fixture.store, keychain: fixture.keychain,
            makeClient: { _ in WardenClient(environment: .selfHosted(http.url), session: http.session()) })
        let model = ExtensionModel(unlocker: VaultUnlocker(store: fixture.store, keychain: fixture.keychain),
            serviceIdentifiers: [], targetRecordIdentifier: nil, onFill: { _, _ in XCTFail("unexpected fill") },
            onCancel: {}, registrationRequest: Self.registration, registrar: registrar,
            onRegister: { _ in XCTFail("cancelled registration completed") })
        model.start()
        await model.unlockWithMasterPassword(ExtensionFixture.password)
        let task = Task { await model.createPasskey() }
        try await http.wait("/identity/connect/token")
        model.cancel()
        await task.value
        XCTAssertEqual(http.seen, ["/identity/connect/token"])
        XCTAssertNil(model.errorMessage)
        XCTAssertFalse(model.isWorking)
    }

    static func addSecondAccount(to store: VaultStore) throws {
        let key = try SymmetricCryptoKey.generate()
        let master = try MasterKey.derive(masterPassword: "second password", email: "second@example.com", kdf: .pbkdf2(iterations: 5000))
        let protected = try master.encryptUserKey(key).serialized
        let enc: (String) throws -> String = { try key.encrypt(Data($0.utf8)).serialized }
        let json: [String: Any] = ["profile": ["id": "p2", "email": "second@example.com", "key": protected],
            "folders": [], "ciphers": [["id": "c1", "type": 1, "name": try enc("Second account"),
                "login": ["username": try enc("second"), "password": try enc("second secret"), "uris": [["uri": try enc("https://example.com")]]]]]]
        let sync = try JSONDecoder().decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject: json))
        let kdf = try JSONDecoder().decode(PreloginResponse.self, from: Data(#"{"kdf":0,"kdfIterations":5000}"#.utf8))
        try store.saveSession(profileId: "p2", email: "second@example.com", environment: .bitwardenEU,
            kdf: kdf, protectedUserKey: protected, encryptedPrivateKey: nil, sync: sync, syncDate: .now)
    }

    func testAccountSnapshotSeesReplacementAndRemovalFromAnotherStore() throws {
        let fixture = try ExtensionFixture.make()
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("autofill-account-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("vault.store")
        let first = try WardenStore.VaultStore(directURL: url)
        let source = try XCTUnwrap(fixture.store.account())
        let sync = try JSONDecoder().decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject:
            ["profile": ["id": source.profileId, "email": source.email, "key": source.protectedUserKey], "folders": [], "ciphers": []]))
        let kdf = try JSONDecoder().decode(PreloginResponse.self, from: Data(#"{"kdf":0,"kdfIterations":5000}"#.utf8))
        try first.saveSession(profileId: source.profileId, email: source.email, environment: source.serverEnvironment!,
            kdf: kdf, protectedUserKey: source.protectedUserKey, encryptedPrivateKey: nil, sync: sync, syncDate: .now)
        let snapshot = try VaultAccountContext(XCTUnwrap(first.account()))
        let second = try WardenStore.VaultStore(directURL: url)
        let changed = try XCTUnwrap(second.account())
        changed.protectedUserKey = "replacement"
        try second.container.mainContext.save()
        XCTAssertThrowsError(try snapshot.validate(in: first))
        try second.deleteAccount(profileId: snapshot.profileId)
        XCTAssertThrowsError(try snapshot.validate(in: first))
    }

    func testRegistrationWarnsOnlyWhenEd25519WasNotChosen() {
        func warns(using algorithm: PasskeyAlgorithm, preferring preferred: PasskeyAlgorithm) -> Bool {
            ExtensionModel(unlocker: nil, serviceIdentifiers: [], targetRecordIdentifier: nil, onFill: { _, _ in },
                onCancel: {}, registrationRequest: Self.registration, registrationAlgorithm: algorithm,
                preferredAlgorithm: preferred).registrationFallsBackToEd25519
        }
        XCTAssertTrue(warns(using: .edDSA, preferring: .es256))
        XCTAssertFalse(warns(using: .edDSA, preferring: .edDSA))
        XCTAssertFalse(warns(using: .es256, preferring: .es256))
        XCTAssertFalse(warns(using: .es256, preferring: .edDSA))
    }

    static let registration = PasskeyRegistrar.Request(relyingPartyIdentifier: "example.com", relyingPartyName: "Example",
        userName: "alice", userHandle: Data([1]), clientDataHash: Data(repeating: 7, count: 32), userVerified: true)

    private func completeAuthentication(_ http: ExtensionHTTP, account: VaultAccountContext) async throws {
        try await http.wait("/identity/connect/token")
        try http.reply("/identity/connect/token", json: ["access_token": "access", "token_type": "Bearer", "refresh_token": "rotated"])
        try await http.wait("/api/accounts/profile")
        try http.reply("/api/accounts/profile", json: ["id": account.profileId, "email": account.email, "key": account.protectedUserKey])
    }
}

actor DerivationGate {
    private var continuation: CheckedContinuation<Void, Never>?
    func wait() async { await withCheckedContinuation { continuation = $0 } }
    func started() async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while continuation == nil {
            if ContinuousClock.now >= deadline { throw URLError(.timedOut) }
            try await Task.sleep(for: .milliseconds(1))
        }
    }
    func release() { continuation?.resume(); continuation = nil }
}

final class ActiveProfile: @unchecked Sendable {
    private let lock = NSLock()
    private var profile: String?
    init(_ profile: String?) { self.profile = profile }
    var value: String? {
        get { lock.withLock { profile } }
        set { lock.withLock { profile = newValue } }
    }
}
