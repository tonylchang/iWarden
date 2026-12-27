import AuthenticationServices
import Foundation
import WardenStore
import XCTest
@testable import WardenVault

@MainActor
private final class IdentityStoreFixture: CredentialIdentityStoreClient {
    var values: [any ASCredentialIdentity] = []
    var isEnabled = true
    var saves = 0
    var removals = 0
    var enabledReads = 0
    var entryReads = 0
    var onSave: (() throws -> Void)?
    func enabled() async -> Bool { enabledReads += 1; return isEnabled }
    func entries() async throws -> [any ASCredentialIdentity] { entryReads += 1; return values }
    func save(_ entries: [any ASCredentialIdentity]) async throws {
        saves += 1
        values += entries
        try onSave?()
    }
    func remove(_ entries: [any ASCredentialIdentity]) async throws {
        removals += 1
        let ids = Set(entries.compactMap(\.recordIdentifier))
        values.removeAll { ids.contains($0.recordIdentifier ?? "") }
    }
}

@MainActor
final class CredentialIdentityPublisherTests: XCTestCase {
    private var isolated: VaultConfiguration {
        VaultConfiguration(appGroupIdentifier: "unused", keychainAccessGroup: "unused",
            ephemeralStoreDirectory: URL(fileURLWithPath: "/tmp/generated-identity-fixture-\(UUID().uuidString)"))
    }

    private func identity(_ account: VaultAccountContext, cipherId: String = "c1") -> ASPasswordCredentialIdentity {
        ASPasswordCredentialIdentity(serviceIdentifier: .init(identifier: "https://example.com", type: .URL), user: account.email,
            recordIdentifier: CredentialRecordIdentifier(account: account, cipherId: cipherId).serialized)
    }

    func testIsolatedAccountPublishingAndCleanupNeverReadOrMutateSystemSuggestions() async throws {
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let system = IdentityStoreFixture()
        let installed = identity(account, cipherId: "installed-suggestion")
        system.values = [installed]
        let publisher = CredentialIdentityPublisher(client: system)
        let configuration = isolated
        let published = try await publisher.update([identity(account)], account: account,
            store: fixture.store, configuration: configuration)
        XCTAssertFalse(published)
        try fixture.store.deleteAccount(profileId: account.profileId)
        let cleaned = try await publisher.update(store: fixture.store, configuration: configuration)
        XCTAssertFalse(cleaned)
        XCTAssertEqual(system.enabledReads, 0)
        XCTAssertEqual(system.entryReads, 0)
        XCTAssertEqual(system.saves, 0)
        XCTAssertEqual(system.removals, 0)
        XCTAssertEqual(system.values.compactMap(\.recordIdentifier), [installed.recordIdentifier!])
    }

    func testExtensionPublicationFromIsolatedVaultCannotTouchSuggestionStore() async throws {
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let system = IdentityStoreFixture()
        system.values = [identity(account, cipherId: "installed-suggestion")]
        let publisher = CredentialIdentityPublisher(client: system)
        await publisher.publish(account: account, store: fixture.store, keychain: fixture.keychain,
            userKey: fixture.userKey, configuration: isolated)
        XCTAssertEqual(system.enabledReads, 0)
        XCTAssertEqual(system.entryReads, 0)
        XCTAssertEqual(system.saves, 0)
        XCTAssertEqual(system.removals, 0)
        XCTAssertEqual(system.values.count, 1)
    }

    func testConfiguredProductionExtensionPublicationStillPublishesGeneratedSuggestions() async throws {
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let system = IdentityStoreFixture()
        let publisher = CredentialIdentityPublisher(client: system)
        await publisher.publish(account: account, store: fixture.store, keychain: fixture.keychain,
            userKey: fixture.userKey,
            configuration: VaultConfiguration(appGroupIdentifier: "unused", keychainAccessGroup: "unused"))
        XCTAssertEqual(system.enabledReads, 1)
        XCTAssertEqual(system.entryReads, 1)
        XCTAssertEqual(system.saves, 1)
        XCTAssertEqual(system.values.count, 2)
    }

    func testPublishingSecondAccountRetainsFirstAndSignOutRemovesOnlyItsEntries() async throws {
        let fixture = try ExtensionFixture.make()
        try ExtensionRequestTests.addSecondAccount(to: fixture.store)
        let first = try VaultAccountContext(XCTUnwrap(fixture.store.account(profileId: "p1")))
        let second = try VaultAccountContext(XCTUnwrap(fixture.store.account(profileId: "p2")))
        let system = IdentityStoreFixture()
        let publisher = CredentialIdentityPublisher(client: system)
        try await publisher.update([identity(first)], account: first, store: fixture.store)
        try await publisher.update([identity(second)], account: second, store: fixture.store)
        XCTAssertEqual(Set(system.values.compactMap(\.recordIdentifier)), Set([identity(first).recordIdentifier!, identity(second).recordIdentifier!]))
        try fixture.store.deleteAccount(profileId: "p1")
        try await publisher.update(store: fixture.store)
        XCTAssertEqual(system.values.compactMap(\.recordIdentifier), [identity(second).recordIdentifier!])
    }

    func testPublishingUnchangedSuggestionsDoesNotRewriteStore() async throws {
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let system = IdentityStoreFixture()
        let publisher = CredentialIdentityPublisher(client: system)
        try await publisher.update([identity(account)], account: account, store: fixture.store)
        try await publisher.update([identity(account)], account: account, store: fixture.store)
        XCTAssertEqual(system.saves, 1)
        XCTAssertEqual(system.removals, 0)
    }

    func testChangingUsernameRetainsReplacementWithSameRecordId() async throws {
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let system = IdentityStoreFixture()
        let publisher = CredentialIdentityPublisher(client: system)
        let original = identity(account)
        try await publisher.update([original], account: account, store: fixture.store)
        let changed = ASPasswordCredentialIdentity(serviceIdentifier: original.serviceIdentifier,
            user: "new username", recordIdentifier: original.recordIdentifier)
        try await publisher.update([changed], account: account, store: fixture.store)
        XCTAssertEqual(system.values.count, 1)
        XCTAssertEqual(system.values.first?.user, "new username")
    }

    func testDisabledStoreCanRetryAfterEnable() async throws {
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let system = IdentityStoreFixture()
        let publisher = CredentialIdentityPublisher(client: system)
        system.isEnabled = false
        let disabled = try await publisher.update([identity(account)], account: account, store: fixture.store)
        XCTAssertFalse(disabled)
        XCTAssertEqual(system.saves, 0)
        system.isEnabled = true
        let enabled = try await publisher.update([identity(account)], account: account, store: fixture.store)
        XCTAssertTrue(enabled)
        XCTAssertEqual(system.saves, 1)
    }

    func testAccountRemovedWhilePublishingRetractsJustAddedSuggestions() async throws {
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let system = IdentityStoreFixture()
        system.onSave = { try fixture.store.deleteAccount(profileId: "p1") }
        do {
            try await CredentialIdentityPublisher(client: system).update([identity(account)], account: account, store: fixture.store)
            XCTFail("removed account should invalidate publication")
        } catch VaultUnlockError.accountChanged {}
        XCTAssertTrue(system.values.isEmpty)
    }

    func testScopedRecordsDistinguishServersAndCredentialsWithinOneCipher() throws {
        let fixture = try ExtensionFixture.make()
        let account = try VaultAccountContext(XCTUnwrap(fixture.store.account()))
        let first = CredentialRecordIdentifier(account: account, cipherId: "c1", passkeyId: Data([1]))
        let second = CredentialRecordIdentifier(account: account, cipherId: "c1", passkeyId: Data([2]))
        XCTAssertNotEqual(first.serialized, second.serialized)
        XCTAssertEqual(CredentialRecordIdentifier.parse(first.serialized), first)
    }
}
