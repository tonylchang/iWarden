import WardenAPI
import WardenCrypto
import WardenPortability
import WardenSecurity
import WardenStore
import XCTest
@testable import iWarden

@MainActor
final class FileImportTests: XCTestCase {
    private var vault: PortableVault {
        .init(items: [.init(type: .login, name: "Generated Login",
                           login: .init(username: "generated", password: "PUBLIC FIXTURE"))])
    }

    func testLockDuringMutationRetainsNoticeAndCancelsTransport() async throws {
        let server = ControlledHTTP(), store = try VaultStore(inMemory: true), authorization = SessionAuthorization()
        let model = FileImportModel(store: store)
        let session = try server.boundVaultSession(store: store, profileId: "generated-account")
        let work = Task { try await model.run(vault, session: session, deduplicate: false, authorization: authorization) }
        try await server.waitForRequest("/api/ciphers/import")
        session.authorization.revoke()
        model.sessionChanged(nil)
        XCTAssertNotNil(model.interruptionNotice, "Notice must survive removal of the unlocked import sheet")
        try await server.waitForStop("/api/ciphers/import")
        do { _ = try await work.value; XCTFail("Locked import reported completion") } catch {}
        model.cancel(authorization: authorization)
        XCTAssertNotNil(model.interruptionNotice)
        XCTAssertEqual(server.requestCount, 1)
    }

    func testReplacementLoginForSameProfileCancelsOldMutation() async throws {
        let server = ControlledHTTP(), store = try VaultStore(inMemory: true), authorization = SessionAuthorization()
        let model = FileImportModel(store: store)
        let original = try server.boundVaultSession(store: store, profileId: "generated-account")
        let work = Task { try await model.run(vault, session: original, deduplicate: false, authorization: authorization) }
        try await server.waitForRequest("/api/ciphers/import")
        let replacement = try server.boundVaultSession(store: store, profileId: "generated-account")
        model.sessionChanged(replacement.authorization)
        try await server.waitForStop("/api/ciphers/import")
        do { _ = try await work.value; XCTFail("Replacement login inherited import completion") } catch {}
        XCTAssertFalse(authorization.isActive)
        XCTAssertTrue(replacement.authorization.isActive)
        XCTAssertNotNil(model.interruptionNotice)
    }

    func testSheetDismissalDuringMutationRetainsNotice() async throws {
        let server = ControlledHTTP(), store = try VaultStore(inMemory: true), authorization = SessionAuthorization()
        let model = FileImportModel(store: store)
        let session = try server.boundVaultSession(store: store, profileId: "generated-account")
        let work = Task { try await model.run(vault, session: session, deduplicate: false, authorization: authorization) }
        try await server.waitForRequest("/api/ciphers/import")
        model.cancel(authorization: authorization)
        try await server.waitForStop("/api/ciphers/import")
        do { _ = try await work.value; XCTFail("Dismissed import reported completion") } catch {}
        XCTAssertNotNil(model.interruptionNotice)
        XCTAssertTrue(session.authorization.isActive, "Closing import must not revoke the vault session")
    }

    func testSuccessfulImportThenDismissalDoesNotWarn() async throws {
        let server = ControlledHTTP(), store = try VaultStore(inMemory: true), authorization = SessionAuthorization()
        let model = FileImportModel(store: store)
        let session = try server.boundVaultSession(store: store, profileId: "generated-account")
        let work = Task { try await model.run(vault, session: session, deduplicate: false, authorization: authorization) }
        try await server.waitForRequest("/api/ciphers/import")
        server.reply("/api/ciphers/import", data: Data())
        let summary = try await work.value
        XCTAssertEqual(summary.imported, 1)
        model.cancel(authorization: authorization)
        model.sessionChanged(nil)
        XCTAssertNil(model.interruptionNotice)
    }

    func testOldSheetCannotCancelNewRequestAndSameSessionUpgradeKeepsOwnership() async throws {
        let server = ControlledHTTP(), store = try VaultStore(inMemory: true), authorization = SessionAuthorization()
        let model = FileImportModel(store: store)
        let session = try server.boundVaultSession(store: store, profileId: "generated-account")
        let work = Task { try await model.run(vault, session: session, deduplicate: false, authorization: authorization) }
        try await server.waitForRequest("/api/ciphers/import")
        model.cancel(authorization: SessionAuthorization())
        model.sessionChanged(session.authorization)
        XCTAssertTrue(authorization.isActive)
        XCTAssertNil(model.interruptionNotice)
        server.reply("/api/ciphers/import", data: Data())
        let summary = try await work.value
        XCTAssertEqual(summary.imported, 1)
    }

    func testClosingBeforeMutationDoesNotWarnOrSendRequests() {
        let model = FileImportModel()
        model.cancel(authorization: SessionAuthorization())
        model.sessionChanged(nil)
        XCTAssertNil(model.interruptionNotice)
    }
}
