#if os(macOS)
import AuthenticationServices
import SwiftUI
import WardenAPI
import WardenCrypto
import WardenPortability
import WardenStore
import XCTest
@testable import iWarden

@MainActor
final class CredentialExchangeSnapshotTests: XCTestCase {
    private let size = CGSize(width: 520, height: 680)
    private func fixture() throws -> (VaultSession, CredentialExchangeAdapter.Exported, VaultStore) {
        let key = try SymmetricCryptoKey.generate()
        let store = try VaultStore(inMemory: true)
        let environment = ServerEnvironment.selfHosted(URL(string: "https://vault.example.test")!)
        let account = try store.installGeneratedVaultBinding(profileId: "fixture", email: "fixture@example.test",
            environment: environment, key: key)
        let vault = PortableVault(items: [
            .init(type: .login, name: "Example Login", notes: "Generated fixture note", reprompt: true,
                login: .init(username: "fixture@example.test", password: "generated fixture"),
                customFields: [.init(name: "Recovery", value: "fixture", kind: .hidden)]),
            .init(type: .secureNote, name: "Travel Notes", notes: "Generated fixture"),
        ])
        let ciphers = try vault.items.enumerated().map { index, item in
            var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(CipherEncoder(userKey: key).encode(item))) as? [String: Any])
            object["id"] = "item-\(index)"
            return try JSONDecoder().decode(Cipher.self, from: JSONSerialization.data(withJSONObject: object))
        }
        return (VaultSession(client: WardenClient(environment: environment),
            accessToken: "fixture", profileId: "fixture", userKey: key, email: "fixture@example.test",
            items: VaultItem.items(from: ciphers, userKey: key), folders: [], accountContext: account),
            try CredentialExchangeAdapter.write(vault, accountID: "fixture", email: "fixture@example.test"), store)
    }
    private func waitFor(_ predicate: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(3)
        while !predicate(), ContinuousClock.now < deadline { await Task.yield() }
        guard predicate() else { XCTFail("preview did not load"); throw CancellationError() }
    }

    func testNativeImportPreview() async throws {
        let (session, exported, _) = try fixture()
        var native = exported.data
        native.accounts[0].items[0].tags = ["Fixture tag"]
        let payload = native
        let transfer = CredentialImportModel { _ in payload }
        let activity = NSUserActivity(activityType: ASCredentialExchangeActivity)
        activity.userInfo = [ASCredentialImportToken: UUID()]
        transfer.handle(activity); transfer.select(profileID: session.profileId)
        transfer.sessionChanged(session, profileID: session.profileId)
        try await waitFor { transfer.phase == .preview }
        try assertMacSnapshot(of: CredentialImportView(app: AppModel(), transfer: transfer), named: "credential-import-preview", size: size)
    }

    func testNativeExportSelection() throws {
        let (session, exported, store) = try fixture()
        let transfer = CredentialExportModel(store: store, authenticate: {}, prepare: { _, _ in exported })
        transfer.selectedIDs = ["item-0"]
        try assertMacSnapshot(of: NavigationStack { CredentialExportView(session: session, transfer: transfer) },
            named: "credential-export-selection", size: size)
    }

    func testNativeExportOmissionPreview() async throws {
        let (session, exported, store) = try fixture()
        let transfer = CredentialExportModel(store: store, authenticate: {}, prepare: { _, _ in exported })
        transfer.selectedIDs = ["item-0", "item-1"]; transfer.prepareSelection(session: session)
        try await waitFor { transfer.phase == .preview }
        try assertMacSnapshot(of: NavigationStack { CredentialExportView(session: session, transfer: transfer) },
            named: "credential-export-preview", size: size)
    }

    func testRuntimeActivityIsDeclaredInInstalledApp() throws {
        let activities = try XCTUnwrap(Bundle.main.object(forInfoDictionaryKey: "NSUserActivityTypes") as? [String])
        XCTAssertTrue(activities.contains(ASCredentialExchangeActivity))
        XCTAssertTrue(activities.contains("ASCredentialExchangeActivityType"))
    }
}
#endif
