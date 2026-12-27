import Foundation
import XCTest
import WardenAPI
import WardenCrypto
import WardenSecurity
@testable import WardenStore
@testable import WardenVault

@MainActor
final class PersonalWriteDeliveryTests: XCTestCase {
    private func request(_ key: SymmetricCryptoKey) throws -> CipherWriteRequest {
        CipherWriteRequest(type: 1, name: try key.encrypt(Data("Generated private title".utf8)).serialized)
    }
    private func send(_ fixture: ExtensionFixture, account: VaultAccountContext, http: ExtensionHTTP,
                      authorization: SessionAuthorization = SessionAuthorization()) async throws {
        try await PersonalWriteDelivery.deliver(store: fixture.store, profileId: account.profileId,
            authorization: authorization, client: WardenClient(environment: .selfHosted(http.url), session: http.session()),
            accessToken: "token", operation: .create, cipherId: "local-generated", request: request(fixture.userKey),
            account: account, discardRejectedWrite: true, retainSafeOfflineFailures: false, mirrorWhileRevoked: false)
    }
    private func respond(_ http: ExtensionHTTP) throws {
        var reply = try http.body("/api/ciphers"); reply["id"] = "server-created"
        try http.reply("/api/ciphers", json: reply)
    }

    func testUnknownOutcomeBlocksAnotherCreateWithoutAddingAnotherIntent() async throws {
        let fixture = try ExtensionFixture.make(), http = ExtensionHTTP()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let work = Task { try await send(fixture, account: account, http: http) }
        try await http.wait("/api/ciphers")
        XCTAssertEqual(try fixture.store.pendingWrites(profileId: account.profileId).count, 1)
        http.fail("/api/ciphers", error: URLError(.networkConnectionLost))
        do { try await work.value; XCTFail("Unknown outcome") } catch PersonalWriteDelivery.Failure.unconfirmed {}
        do { try await send(fixture, account: account, http: http); XCTFail("Blind retry") }
        catch PersonalWriteDelivery.Failure.pendingChanges {}
        XCTAssertEqual(http.seen, ["/api/ciphers"])
        XCTAssertEqual(try fixture.store.pendingWrites(profileId: account.profileId).count, 1)
        let payload = try XCTUnwrap(fixture.store.pendingWriteAttempt(profileId: account.profileId)?.payloadJSON)
        XCTAssertFalse(payload.contains("Generated private title"))
    }

    func testDefiniteRejectionAndPreTransmissionFailureLeaveNoDeferredMutation() async throws {
        // Definite rejections (401, 422, 429) and pre-transmission failures
        // (offline, certificate) consume the intent when discardRejectedWrite
        // is set and retainSafeOfflineFailures is false.
        for scenario in ["401", "422", "429", "offline", "certificate"] {
            let fixture = try ExtensionFixture.make(), http = ExtensionHTTP()
            let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
            let work = Task { try await send(fixture, account: account, http: http) }
            try await http.wait("/api/ciphers")
            if let status = Int(scenario) { try http.reply("/api/ciphers", json: [:], status: status) }
            else { http.fail("/api/ciphers", error: URLError(scenario == "offline" ? .notConnectedToInternet : .serverCertificateUntrusted)) }
            if case .success = await work.result { XCTFail("Failed extension saves cannot complete") }
            XCTAssertNil(try fixture.store.pendingWriteAttempt(profileId: account.profileId))
            XCTAssertTrue(try fixture.store.pendingWrites(profileId: account.profileId).isEmpty)
        }
    }

    func testDrainAuthAndRateLimitRejectionsKeepTheIntentRetryable() async throws {
        // A queued drain (discardRejectedWrite == false) that hits 401 or 429
        // must clear the attempt, keep the queued intent, and rethrow the HTTP
        // error, so AppModel can refresh the token and retry. Reporting it as
        // unconfirmed would strand the edit as "confirmation lost".
        for status in [401, 429] {
            let fixture = try ExtensionFixture.make(), http = ExtensionHTTP()
            let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
            let work = Task {
                try await PersonalWriteDelivery.deliver(store: fixture.store, profileId: account.profileId,
                    authorization: SessionAuthorization(),
                    client: WardenClient(environment: .selfHosted(http.url), session: http.session()),
                    accessToken: "token", operation: .create, cipherId: "local-generated",
                    request: request(fixture.userKey), account: account, discardRejectedWrite: false,
                    retainSafeOfflineFailures: true, mirrorWhileRevoked: true)
            }
            try await http.wait("/api/ciphers")
            try http.reply("/api/ciphers", json: [:], status: status)
            do {
                try await work.value
                XCTFail("HTTP \(status) must not complete the save")
            } catch WardenAPIError.httpFailure(let thrown, _) {
                XCTAssertEqual(thrown, status, "The HTTP error must reach the caller's retry path")
            }
            XCTAssertNil(try fixture.store.pendingWriteAttempt(profileId: account.profileId),
                "HTTP \(status) must not leave an uncertain attempt behind")
            XCTAssertEqual(try fixture.store.pendingWrites(profileId: account.profileId).count, 1,
                "HTTP \(status) must keep the queued intent for retry")
        }
    }

    func testFailedAtomicBoundarySavesNeitherIntentNorAttemptAndSendsNothing() async throws {
        let fixture = try ExtensionFixture.make(), http = ExtensionHTTP()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        fixture.store.checkPendingWritePersistence = { _ in throw CocoaError(.fileWriteOutOfSpace) }
        do { try await send(fixture, account: account, http: http); XCTFail("Persistence failure") } catch {}
        XCTAssertTrue(http.seen.isEmpty)
        XCTAssertNil(try fixture.store.pendingWriteAttempt(profileId: account.profileId))
        XCTAssertTrue(try fixture.store.pendingWrites(profileId: account.profileId).isEmpty)
    }

    func testConfirmedSuccessAfterRevocationAcknowledgesWithoutMirroring() async throws {
        let fixture = try ExtensionFixture.make(), http = ExtensionHTTP()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let authorization = SessionAuthorization()
        let work = Task { try await send(fixture, account: account, http: http, authorization: authorization) }
        try await http.wait("/api/ciphers")
        authorization.revoke()
        try respond(http); try await work.value
        XCTAssertNil(try fixture.store.pendingWriteAttempt(profileId: account.profileId))
        XCTAssertTrue(try fixture.store.pendingWrites(profileId: account.profileId).isEmpty)
        XCTAssertFalse(try fixture.store.ciphers(profileId: account.profileId).contains { $0.cipherId == "server-created" })
    }

    func testChangedAccountCannotReceiveTheOldSuccessfulCipher() async throws {
        let fixture = try ExtensionFixture.make(), http = ExtensionHTTP()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let work = Task { try await send(fixture, account: account, http: http) }
        try await http.wait("/api/ciphers")
        try XCTUnwrap(fixture.store.account()).protectedUserKey = "newer-account-settings"
        try fixture.store.container.mainContext.save()
        try respond(http)
        do { try await work.value; XCTFail("New owner accepted stale response") } catch VaultUnlockError.accountChanged {}
        XCTAssertTrue(try fixture.store.pendingWrites(profileId: account.profileId).isEmpty, "Confirmed batch is acknowledged")
        XCTAssertFalse(try fixture.store.ciphers(profileId: account.profileId).contains { $0.cipherId == "server-created" })
    }

    func testTwoStoreContextsSerializeBeforeInspectingTheUnknownOutcome() async throws {
        let fixture = try ExtensionFixture.make(), http = ExtensionHTTP()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let directory = FileManager.default.temporaryDirectory.appending(path: "delivery-lease-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appending(path: "vault.store")
        let first = try VaultStore(directURL: url)
        let snapshot = try JSONDecoder().decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject: [
            "profile": ["id": account.profileId, "email": account.email], "folders": [], "ciphers": []]))
        try first.saveSession(profileId: account.profileId, email: account.email, environment: account.environment,
            kdf: account.unlockParameters, protectedUserKey: account.protectedUserKey, encryptedPrivateKey: nil,
            sync: snapshot, syncDate: .now)
        let second = try VaultStore(directURL: url)
        let client = WardenClient(environment: .selfHosted(http.url), session: http.session())
        let payload = try request(fixture.userKey)
        let one = Task { try await PersonalWriteDelivery.deliver(store: first, profileId: account.profileId,
            authorization: SessionAuthorization(), client: client, accessToken: "token", operation: .create,
            cipherId: "local-first", request: payload, account: account, discardRejectedWrite: true,
            retainSafeOfflineFailures: false, mirrorWhileRevoked: false) }
        try await http.wait("/api/ciphers")
        var started = false
        let two = Task {
            started = true
            return try await PersonalWriteDelivery.deliver(store: second, profileId: account.profileId,
                authorization: SessionAuthorization(), client: client, accessToken: "token", operation: .create,
                cipherId: "local-second", request: payload, account: account, discardRejectedWrite: true,
                retainSafeOfflineFailures: false, mirrorWhileRevoked: false)
        }
        while !started { await Task.yield() }
        http.fail("/api/ciphers", error: URLError(.networkConnectionLost))
        _ = try? await one.value
        do { _ = try await two.value; XCTFail("Second context repeated the mutation") }
        catch PersonalWriteDelivery.Failure.pendingChanges {}
        XCTAssertEqual(http.seen, ["/api/ciphers"])
        XCTAssertEqual(try second.pendingWrites(profileId: account.profileId).count, 1)
    }
}
