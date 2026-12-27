import Foundation
import WardenSecurity
import XCTest
@testable import WardenVault

#if DEBUG
final class UITestIsolationTests: XCTestCase {
    private let directory = URL(fileURLWithPath: "/tmp/fixture-ui-test-root", isDirectory: true)

    func testResetWithoutEnvironmentAlwaysUsesDedicatedStoreAndKeychain() throws {
        let configuration = try XCTUnwrap(VaultConfiguration.isolatedUITestConfiguration(
            arguments: ["iWarden", "IWARDEN_UITEST_RESET"], environment: [:], temporaryDirectory: directory))
        let store = try XCTUnwrap(configuration.ephemeralStoreDirectory)
        XCTAssertEqual(store.deletingLastPathComponent().path, directory.path)
        XCTAssertTrue(store.lastPathComponent.hasPrefix("iWarden-ui-tests-"))
        XCTAssertTrue(configuration.keychainService.hasPrefix("net.1x0.iWarden.ui-tests."))
        XCTAssertNotEqual(configuration.keychainService, "net.1x0.iWarden")
        XCTAssertEqual(try configuration.sessionLockDirectory().deletingLastPathComponent(), store)
        XCTAssertNil(configuration.localAgentAppGroupIdentifier)
    }

    func testExplicitRunIDKeepsRelaunchesInOneTestNamespace() throws {
        let run = UUID().uuidString
        func configuration() throws -> VaultConfiguration {
            try XCTUnwrap(VaultConfiguration.isolatedUITestConfiguration(arguments: ["IWARDEN_UITEST_RESET"],
                environment: ["IWARDEN_UI_TEST_RUN_ID": run, "IWARDEN_DEBUG_STORE_DIR": "/not-the-test-root"],
                temporaryDirectory: directory))
        }
        let first = try configuration(), second = try configuration()
        XCTAssertEqual(first.ephemeralStoreDirectory, second.ephemeralStoreDirectory)
        XCTAssertEqual(first.keychainService, second.keychainService)
        XCTAssertTrue(first.ephemeralStoreDirectory?.path.hasPrefix(directory.path + "/") == true)
        first.setActiveProfileId("generated-account")
        defer { second.setActiveProfileId(nil) }
        XCTAssertEqual(second.activeProfileId, "generated-account")
    }

    func testMalformedRunIdentifierCannotEscapeTestNamespace() throws {
        let configuration = try XCTUnwrap(VaultConfiguration.isolatedUITestConfiguration(
            arguments: ["IWARDEN_UITEST_RESET"], environment: ["IWARDEN_UI_TEST_RUN_ID": "../../real-vault"],
            temporaryDirectory: directory))
        XCTAssertEqual(configuration.ephemeralStoreDirectory?.deletingLastPathComponent().path, directory.path)
        XCTAssertFalse(configuration.keychainService.contains("real-vault"))
    }

    func testUnrequestedUITestIsolationDoesNotChangeNormalConfiguration() {
        XCTAssertNil(VaultConfiguration.isolatedUITestConfiguration(arguments: ["iWarden"],
            environment: ["IWARDEN_UI_TEST_RUN_ID": UUID().uuidString], temporaryDirectory: directory))
    }

    func testEvenDefaultServiceCannotAliasInstalledVaultWhenStoreIsIsolated() {
        let first = VaultConfiguration(appGroupIdentifier: "unused", keychainAccessGroup: "unused",
            ephemeralStoreDirectory: directory.appendingPathComponent("first"))
        let second = VaultConfiguration(appGroupIdentifier: "unused", keychainAccessGroup: "unused",
            ephemeralStoreDirectory: directory.appendingPathComponent("second"))
        XCTAssertNotEqual(first.keychainService, "net.1x0.iWarden")
        XCTAssertNotEqual(first.keychainService, second.keychainService)
        let preferences = first.makePreferences()
        preferences.set(42, forKey: "generated-setting")
        defer { preferences.removeObject(forKey: "generated-setting") }
        XCTAssertNil(second.makePreferences().object(forKey: "generated-setting"))
        XCTAssertEqual(preferences.integer(forKey: "generated-setting"), 42)
    }

    func testAcceptanceAppAndExtensionResolveOneGeneratedNamespaceOnColdLaunch() {
        let run = UUID().uuidString
        let app = VaultConfiguration.systemAcceptanceConfiguration(runIdentifier: run,
            groupDirectory: directory, temporaryDirectory: directory.appendingPathComponent("app-tmp"))
        let extensionConfiguration = VaultConfiguration.systemAcceptanceConfiguration(runIdentifier: run,
            groupDirectory: directory, temporaryDirectory: directory.appendingPathComponent("extension-tmp"))
        XCTAssertEqual(app.ephemeralStoreDirectory, extensionConfiguration.ephemeralStoreDirectory)
        XCTAssertEqual(app.keychainService, extensionConfiguration.keychainService)
        app.setActiveProfileId("generated-acceptance-account")
        defer { app.setActiveProfileId(nil) }
        XCTAssertEqual(extensionConfiguration.activeProfileId, "generated-acceptance-account")
        let production = VaultConfiguration(appGroupIdentifier: "group.net.1x0.iWarden", keychainAccessGroup: "unused")
        XCTAssertNotEqual(app.keychainService, production.keychainService)
        XCTAssertEqual(production.localAgentAppGroupIdentifier, production.appGroupIdentifier)
    }

    func testInvalidAcceptanceBuildMarkerCannotSelectInstalledStorage() {
        let configuration = VaultConfiguration.systemAcceptanceConfiguration(runIdentifier: "../../installed-vault",
            groupDirectory: nil, temporaryDirectory: directory)
        XCTAssertEqual(configuration.ephemeralStoreDirectory?.deletingLastPathComponent().path, directory.path)
        XCTAssertTrue(configuration.keychainService.hasPrefix("net.1x0.iWarden.system-acceptance."))
        XCTAssertFalse(configuration.keychainService.contains("installed-vault"))
    }

    func testDedicatedAcceptanceProviderHasSeparateGroupKeychainAndSuggestionIndex() {
        let run = UUID().uuidString
        let app = VaultConfiguration.systemAcceptanceConfiguration(runIdentifier: run,
            groupDirectory: directory, temporaryDirectory: directory,
            bundleIdentifier: "net.1x0.iWarden.Acceptance")
        let provider = VaultConfiguration.systemAcceptanceConfiguration(runIdentifier: run,
            groupDirectory: directory, temporaryDirectory: directory,
            bundleIdentifier: "net.1x0.iWarden.Acceptance.AutoFill")
        XCTAssertEqual(app.appGroupIdentifier, "group.net.1x0.iWarden.Acceptance")
        XCTAssertEqual(app.localAgentAppGroupIdentifier, "group.net.1x0.iWarden.Acceptance")
        XCTAssertEqual(app.keychainAccessGroup, "net.1x0.iWarden.Acceptance.shared")
        XCTAssertEqual(provider.keychainService, app.keychainService)
        XCTAssertTrue(app.allowsSystemCredentialPublishing)
        XCTAssertTrue(provider.allowsSystemCredentialPublishing)
    }

    func testMarkerCannotEnableSuggestionsOrLocalAgentsForInstalledOrLookalikeProvider() {
        for identifier in [nil, "net.1x0.iWarden", "net.1x0.iWarden.AutoFill", "net.1x0.iWarden.AcceptanceLookalike"] {
            let configuration = VaultConfiguration.systemAcceptanceConfiguration(runIdentifier: UUID().uuidString,
                groupDirectory: directory, temporaryDirectory: directory, bundleIdentifier: identifier)
            XCTAssertNil(configuration.localAgentAppGroupIdentifier)
            XCTAssertFalse(configuration.allowsSystemCredentialPublishing)
        }
    }

    func testConfiguredPinCustodyCannotFallBackWhenItsSharedLockIsUnavailable() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("pin-config-\(UUID())")
        defer { try? FileManager.default.removeItem(at: directory) }
        let configuration = VaultConfiguration(appGroupIdentifier: "unused", keychainAccessGroup: "unused",
            ephemeralStoreDirectory: directory)
        let keychain = FakeKeychain()
        let custody = configuration.makeVaultKeyStore(keychain: keychain)
        try custody.enablePinUnlock(userKeyMaterial: Data(repeating: 1, count: 64), pin: "271828", profileId: "generated")
        let lock = try XCTUnwrap(FileManager.default.contentsOfDirectory(at: configuration.sessionLockDirectory(),
            includingPropertiesForKeys: nil).first)
        let target = directory.appendingPathComponent("untouched")
        try Data("public fixture".utf8).write(to: target)
        try FileManager.default.removeItem(at: lock)
        try FileManager.default.createSymbolicLink(at: lock, withDestinationURL: target)
        XCTAssertThrowsError(try custody.userKeyWithPin("271828", profileId: "generated")) { error in
            guard case VaultKeyStore.Failure.coordinationUnavailable = error else { return XCTFail("must refuse uncoordinated unlock") }
        }
        XCTAssertEqual(try Data(contentsOf: target), Data("public fixture".utf8))
        XCTAssertNil(try keychain.data(for: KeychainKey(account: "vault-key.pin.failures.generated", policy: .whenUnlockedThisDeviceOnly), context: nil))
    }
}
#endif
