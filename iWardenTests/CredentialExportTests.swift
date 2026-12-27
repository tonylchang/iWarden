import AuthenticationServices
import Foundation
import WardenAPI
import WardenCrypto
import WardenPortability
import WardenSecurity
import WardenStore
import XCTest
@testable import iWarden

@MainActor
final class CredentialExportTests: XCTestCase {
    private func fixture(store suppliedStore: VaultStore? = nil) throws -> (VaultSession, CredentialExchangeAdapter.Exported, VaultStore) {
        let key = try SymmetricCryptoKey.generate()
        let store = try suppliedStore ?? VaultStore(inMemory: true)
        let environment = ServerEnvironment.selfHosted(URL(string: "http://127.0.0.1:9")!)
        let account = try store.installGeneratedVaultBinding(profileId: "profile", email: "fixture@example.test",
            environment: environment, key: key)
        let vault = PortableVault(items: [.init(type: .login, name: "Generated", login: .init(password: "fixture password"))])
        let request = try CipherEncoder(userKey: key).encode(vault.items[0])
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(request)) as? [String: Any])
        object["id"] = "selected"
        let cipher = try JSONDecoder().decode(Cipher.self, from: JSONSerialization.data(withJSONObject: object))
        let session = VaultSession(client: WardenClient(environment: environment),
            accessToken: "fixture token", profileId: "profile", userKey: key, email: "fixture@example.test",
            items: VaultItem.items(from: [cipher], userKey: key), folders: [], accountContext: account)
        return (session, try CredentialExchangeAdapter.write(vault, accountID: "profile", email: session.email), store)
    }
    private func eventually(_ predicate: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(3)
        while !predicate(), ContinuousClock.now < deadline { await Task.yield() }
        XCTAssertTrue(predicate())
        if !predicate() { throw CancellationError() }
    }

    func testSelectionAuthenticatesBeforeDecryptingAndHandsOffOnlyOnce() async throws {
        let (session, exported, store) = try fixture()
        var events: [String] = []
        let model = CredentialExportModel(store: store, authenticate: { events.append("authenticate") }, prepare: { captured, ids in
            XCTAssertEqual(captured.profileId, "profile"); XCTAssertEqual(ids, ["selected"])
            events.append("prepare"); return exported
        })
        model.selectedIDs = ["selected"]; model.prepareSelection(session: session)
        try await eventually { model.phase == .preview }
        XCTAssertEqual(events, ["authenticate", "prepare"])
        XCTAssertTrue(model.hasPendingPayload)
        model.handoff(request: { events.append("request"); return .v1 }, send: { data in
            XCTAssertEqual(data, exported.data); events.append("send")
        })
        model.handoff(request: { XCTFail("duplicate request"); return .v1 }, send: { _ in XCTFail("duplicate send") })
        try await eventually { model.phase == .finished }
        XCTAssertEqual(events, ["authenticate", "prepare", "request", "send"])
        XCTAssertFalse(model.hasPendingPayload)
    }

    func testRevocationDuringAuthenticationNeverPreparesSecrets() async throws {
        let (session, _, store) = try fixture()
        var reply: CheckedContinuation<Void, Never>?
        let model = CredentialExportModel(store: store, authenticate: { await withCheckedContinuation { reply = $0 } },
            prepare: { _, _ in XCTFail("revoked session prepared"); throw CancellationError() })
        model.selectedIDs = ["selected"]; model.prepareSelection(session: session)
        try await eventually { reply != nil }
        session.authorization.revoke(); model.sessionChanged(nil)
        reply?.resume(); reply = nil
        for _ in 0..<100 { await Task.yield() }
        XCTAssertEqual(model.phase, .selection); XCTAssertFalse(model.hasPendingPayload)
    }

    func testDelayedPreparationAfterAccountSwitchIsDiscarded() async throws {
        let (session, exported, store) = try fixture()
        var reply: CheckedContinuation<CredentialExchangeAdapter.Exported, Never>?
        let model = CredentialExportModel(store: store, authenticate: {}, prepare: { _, _ in await withCheckedContinuation { reply = $0 } })
        model.selectedIDs = ["selected"]; model.prepareSelection(session: session)
        try await eventually { reply != nil }
        model.sessionChanged(nil); reply?.resume(returning: exported); reply = nil
        for _ in 0..<100 { await Task.yield() }
        XCTAssertEqual(model.phase, .selection); XCTAssertFalse(model.hasPendingPayload)
    }

    func testCancelledDestinationPickerNeverStartsHandoff() async throws {
        let (session, exported, store) = try fixture()
        var reply: CheckedContinuation<ASExportedCredentialData.FormatVersion, Never>?
        let model = CredentialExportModel(store: store, authenticate: {}, prepare: { _, _ in exported })
        model.selectedIDs = ["selected"]; model.prepareSelection(session: session)
        try await eventually { model.phase == .preview }
        model.handoff(request: { await withCheckedContinuation { reply = $0 } }, send: { _ in XCTFail("cancelled picker sent data") })
        try await eventually { reply != nil }
        model.cancel(); reply?.resume(returning: .v1); reply = nil
        for _ in 0..<100 { await Task.yield() }
        XCTAssertEqual(model.phase, .cancelled); XCTAssertFalse(model.hasPendingPayload)
    }

    func testRevokedDestinationPickerNeverStartsHandoff() async throws {
        let (session, exported, store) = try fixture()
        var reply: CheckedContinuation<ASExportedCredentialData.FormatVersion, Never>?
        let model = CredentialExportModel(store: store, authenticate: {}, prepare: { _, _ in exported })
        model.selectedIDs = ["selected"]; model.prepareSelection(session: session)
        try await eventually { model.phase == .preview }
        model.handoff(request: { await withCheckedContinuation { reply = $0 } }, send: { _ in XCTFail("locked session sent data") })
        try await eventually { reply != nil }
        session.authorization.revoke(); model.sessionChanged(nil)
        reply?.resume(returning: .v1); reply = nil
        for _ in 0..<100 { await Task.yield() }
        XCTAssertEqual(model.phase, .selection)
        XCTAssertTrue(model.selectedIDs.isEmpty)
        XCTAssertNil(model.message)
        XCTAssertFalse(model.hasPendingPayload)
    }

    func testDestinationWaitRefusesToSendDuringExclusiveAccessOrAfterAKeyChange() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: "credential-export-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        for replaceKey in [false, true] {
            let url = directory.appending(path: "vault-\(replaceKey).store")
            let (session, exported, store) = try fixture(store: VaultStore(directURL: url))
            let model = CredentialExportModel(store: store, authenticate: {}, prepare: { _, _ in exported })
            model.selectedIDs = ["selected"]
            model.prepareSelection(session: session)
            try await eventually { model.phase == .preview }
            var reply: CheckedContinuation<ASExportedCredentialData.FormatVersion, Never>?
            model.handoff(request: { await withCheckedContinuation { reply = $0 } }, send: { _ in
                XCTFail("The old transfer must not start handoff")
            })
            defer { model.cancel(); reply?.resume(returning: .v1) }
            try await eventually { reply != nil }
            let security = try await ProcessFileLock.acquire(at: XCTUnwrap(store.accountSecurityLockURL), timeout: .zero)
            defer { security.release() }
            if replaceKey {
                let replacement = try VaultStore(directURL: url)
                let account = try XCTUnwrap(session.accountContext)
                _ = try replacement.installGeneratedVaultBinding(profileId: account.profileId, email: session.email,
                    environment: account.environment, key: SymmetricCryptoKey.generate())
                security.release()
            }
            reply?.resume(returning: .v1)
            reply = nil
            try await eventually { model.phase == .failed }
            XCTAssertFalse(model.hasPendingPayload)
        }
    }

    func testHandoffRetainsSharedAccessThroughItsSend() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: "credential-send-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let (session, exported, store) = try fixture(store: VaultStore(directURL: directory.appending(path: "vault.store")))
        let model = CredentialExportModel(store: store, authenticate: {}, prepare: { _, _ in exported })
        model.selectedIDs = ["selected"]
        model.prepareSelection(session: session)
        try await eventually { model.phase == .preview }
        var reply: CheckedContinuation<Void, Never>?
        defer { model.cancel(); reply?.resume() }
        model.handoff(request: { .v1 }, send: { _ in await withCheckedContinuation { reply = $0 } })
        try await eventually { reply != nil }
        let security = try XCTUnwrap(store.accountSecurityLockURL)
        XCTAssertThrowsError(try ProcessFileLock.withLock(at: security, timeout: .zero) {})
        reply?.resume()
        reply = nil
        try await eventually { model.phase == .finished }
        XCTAssertNoThrow(try ProcessFileLock.withLock(at: security, timeout: .zero) {})
    }

    func testLateHandoffCannotReportSuccessAfterLock() async throws {
        let (session, exported, store) = try fixture()
        var reply: CheckedContinuation<Void, Never>?
        let model = CredentialExportModel(store: store, authenticate: {}, prepare: { _, _ in exported })
        model.selectedIDs = ["selected"]; model.prepareSelection(session: session)
        try await eventually { model.phase == .preview }
        model.handoff(request: { .v1 }, send: { _ in await withCheckedContinuation { reply = $0 } })
        try await eventually { reply != nil }
        session.authorization.revoke(); model.sessionChanged(nil)
        reply?.resume(); reply = nil
        for _ in 0..<100 { await Task.yield() }
        XCTAssertEqual(model.phase, .cancelled)
        XCTAssertTrue(model.message?.contains("handoff began") == true)
        XCTAssertFalse(model.hasPendingPayload)
    }

    func testFailuresNeverDisplayForeignErrorTextOrRetainPayload() async throws {
        let (session, exported, store) = try fixture()
        let model = CredentialExportModel(store: store, authenticate: {}, prepare: { _, _ in exported })
        model.selectedIDs = ["selected"]; model.prepareSelection(session: session)
        try await eventually { model.phase == .preview }
        model.handoff(request: { throw NSError(domain: "fixture-secret", code: 1, userInfo: [NSLocalizedDescriptionKey: "fixture-secret"]) },
            send: { _ in XCTFail("failed picker sent data") })
        try await eventually { model.phase == .failed }
        XCTAssertFalse(model.message?.contains("fixture-secret") == true)
        XCTAssertFalse(model.hasPendingPayload)
    }

    func testForeignSelectionIsRejectedBeforeAuthentication() throws {
        let (session, _, store) = try fixture()
        let model = CredentialExportModel(store: store, authenticate: { XCTFail("foreign selection authenticated") },
            prepare: { _, _ in XCTFail("foreign selection prepared"); throw CancellationError() })
        model.selectedIDs = ["unselected"]; model.prepareSelection(session: session)
        XCTAssertEqual(model.phase, .selection); XCTAssertFalse(model.hasPendingPayload)
    }

    func testSystemCancellationIsPresentedAsCancelledAndClearsPayload() async throws {
        let (session, exported, store) = try fixture()
        let model = CredentialExportModel(store: store, authenticate: {}, prepare: { _, _ in exported })
        model.selectedIDs = ["selected"]; model.prepareSelection(session: session)
        try await eventually { model.phase == .preview }
        model.handoff(request: { throw ASAuthorizationError(.canceled) }, send: { _ in XCTFail("cancelled export sent data") })
        try await eventually { model.phase == .cancelled }
        XCTAssertEqual(model.message, "Transfer cancelled.")
        XCTAssertFalse(model.hasPendingPayload)
    }

    func testSystemCancellationAfterHandoffWarnsToCheckDestination() async throws {
        let cancellations: [any Error] = [CancellationError(), ASAuthorizationError(.canceled)]
        for error in cancellations {
            let (session, exported, store) = try fixture()
            let model = CredentialExportModel(store: store, authenticate: {}, prepare: { _, _ in exported })
            model.selectedIDs = ["selected"]; model.prepareSelection(session: session)
            try await eventually { model.phase == .preview }
            var handedOff = false
            model.handoff(request: { .v1 }, send: { data in
                XCTAssertEqual(data, exported.data)
                handedOff = true
                throw error
            })
            try await eventually { model.phase == .cancelled }
            XCTAssertTrue(handedOff)
            XCTAssertTrue(model.message?.contains("Check the destination app") == true)
            XCTAssertFalse(model.hasPendingPayload)
        }
    }

    func testEmptySupportedTransferKeepsOmissionsAndCannotOpenDestinationPicker() async throws {
        let (session, exported, store) = try fixture()
        var data = exported.data; data.accounts[0].items = []
        let empty = CredentialExchangeAdapter.Exported(data: data, omissions: ["1 unsupported passkey"])
        let model = CredentialExportModel(store: store, authenticate: {}, prepare: { _, _ in empty })
        model.selectedIDs = ["selected"]; model.prepareSelection(session: session)
        try await eventually { model.phase == .failed }
        XCTAssertEqual(model.omissions, empty.omissions)
        XCTAssertFalse(model.hasPendingPayload)
        model.handoff(request: { XCTFail("empty transfer opened picker"); return .v1 }, send: { _ in XCTFail() })
        XCTAssertEqual(model.phase, .failed)
    }
}
