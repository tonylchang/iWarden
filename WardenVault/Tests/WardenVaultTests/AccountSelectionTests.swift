import Foundation
import XCTest
@testable import WardenVault

@MainActor
final class AccountSelectionTests: XCTestCase {
    func testScopedSuggestionUnlocksItsOwningAccountDespiteActiveAccount() async throws {
        let fixture = try ExtensionFixture.make()
        try ExtensionRequestTests.addSecondAccount(to: fixture.store)
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account(profileId: "p1")))
        var password: String?
        let model = ExtensionModel(unlocker: VaultUnlocker(store: fixture.store, keychain: fixture.keychain,
            activeProfileId: { "p2" }), serviceIdentifiers: ["https://example.com"],
            targetRecordIdentifier: CredentialRecordIdentifier(account: account, cipherId: "c1").serialized,
            onFill: { password = $1 }, onCancel: {})
        model.start()
        XCTAssertEqual(model.selectedAccount?.id, "p1")
        await model.unlockWithMasterPassword(ExtensionFixture.password)
        XCTAssertEqual(password, "s3cret")
    }

    func testLegacySuggestionWithDuplicateIdsRequiresExplicitAccountChoice() async throws {
        let fixture = try ExtensionFixture.make()
        try ExtensionRequestTests.addSecondAccount(to: fixture.store)
        var password: String?
        let model = ExtensionModel(unlocker: VaultUnlocker(store: fixture.store, keychain: fixture.keychain),
            serviceIdentifiers: ["https://example.com"], targetRecordIdentifier: "c1", onFill: { password = $1 }, onCancel: {})
        model.start()
        guard case .accounts = model.phase else { return XCTFail("ambiguous hint must require a choice") }
        await model.unlockWithMasterPassword(ExtensionFixture.password)
        XCTAssertNil(password)
        model.selectAccount(profileId: "p2")
        await model.unlockWithMasterPassword("second password")
        XCTAssertEqual(password, "second secret")
        XCTAssertEqual(model.selectedAccount?.server, "https://api.bitwarden.eu")
    }

    func testSelectingAnotherAccountRevokesAnInFlightUnlock() async throws {
        let fixture = try ExtensionFixture.make()
        try ExtensionRequestTests.addSecondAccount(to: fixture.store)
        let gate = DerivationGate()
        let key = fixture.userKey
        let model = ExtensionModel(unlocker: VaultUnlocker(store: fixture.store, keychain: fixture.keychain,
            activeProfileId: { "p1" }), serviceIdentifiers: ["https://example.com"], targetRecordIdentifier: nil,
            onFill: { _, _ in XCTFail("stale fill") }, onCancel: {})
        model.deriveUserKey = { _, _ in await gate.wait(); return key }
        model.start()
        let task = Task { await model.unlockWithMasterPassword("fixture") }
        try await gate.started()
        model.selectAccount(profileId: "p2")
        await gate.release()
        await task.value
        guard case .unlock(let info) = model.phase else { return XCTFail("stale unlock replaced selection") }
        XCTAssertEqual(info.id, "p2")
        XCTAssertFalse(model.isWorking)
        XCTAssertNil(model.errorMessage)
    }

    func testRemovedAndMalformedScopedSuggestionsNeverFallBackToAnotherVault() throws {
        let fixture = try ExtensionFixture.make()
        let owner = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let record = CredentialRecordIdentifier(account: owner, cipherId: "c1").serialized
        try ExtensionRequestTests.addSecondAccount(to: fixture.store)
        try fixture.store.deleteAccount(profileId: "p1")
        for value in [record, "iwarden:1:malformed", "iwarden:2:unknown"] {
            let model = ExtensionModel(unlocker: VaultUnlocker(store: fixture.store, keychain: fixture.keychain),
                serviceIdentifiers: ["https://example.com"], targetRecordIdentifier: value, onFill: { _, _ in XCTFail("foreign fill") }, onCancel: {})
            model.start()
            guard case .failed = model.phase else { return XCTFail("invalid suggestion must fail closed") }
            XCTAssertNil(model.selectedAccount)
        }
    }
}
