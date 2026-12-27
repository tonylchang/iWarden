#if os(macOS)
import SwiftUI
import WardenStore
import XCTest
@testable import WardenVault

/// Rendering regression guards for the AutoFill UI's three screens (the
/// flows themselves are covered by ExtensionModelTests). Rendered at the
/// extension's macOS panel size; local-only — see MacSnapshotSupport.
@MainActor
final class CredentialProviderSnapshotTests: XCTestCase {
    private static let panelSize = CGSize(width: 460, height: 560)

    private func makeModel(store: VaultStore, keychain: FakeKeychain) -> ExtensionModel {
        ExtensionModel(
            unlocker: VaultUnlocker(store: store, keychain: keychain),
            serviceIdentifiers: ["https://example.com"],
            targetRecordIdentifier: nil,
            onFill: { _, _ in },
            onCancel: {}
        )
    }

    /// The grouped form style matches what the extension host applies.
    private func panel(_ model: ExtensionModel) -> some View {
        CredentialProviderView(model: model).formStyle(.grouped)
    }

    func testUnlockStep() throws {
        let fixture = try ExtensionFixture.make()
        let model = makeModel(store: fixture.store, keychain: fixture.keychain)
        model.start()
        try assertMacSnapshot(of: panel(model), named: "extension-unlock", size: Self.panelSize)
    }

    func testCredentialList() async throws {
        let fixture = try ExtensionFixture.make()
        let model = makeModel(store: fixture.store, keychain: fixture.keychain)
        model.start()
        await model.unlockWithMasterPassword(ExtensionFixture.password)
        try assertMacSnapshot(of: panel(model), named: "extension-list", size: Self.panelSize)
    }

    func testAccountChooser() throws {
        let fixture = try ExtensionFixture.make()
        try ExtensionRequestTests.addSecondAccount(to: fixture.store)
        let model = makeModel(store: fixture.store, keychain: fixture.keychain)
        model.start()
        model.showAccounts()
        try assertMacSnapshot(of: panel(model), named: "extension-accounts", size: Self.panelSize)
    }

    func testRegistrationDestination() async throws {
        let fixture = try ExtensionFixture.make()
        let model = ExtensionModel(unlocker: VaultUnlocker(store: fixture.store, keychain: fixture.keychain),
            serviceIdentifiers: [], targetRecordIdentifier: nil, onFill: { _, _ in }, onCancel: {},
            registrationRequest: ExtensionRequestTests.registration,
            registrar: PasskeyRegistrar(store: fixture.store, keychain: fixture.keychain), onRegister: { _ in })
        model.start()
        await model.unlockWithMasterPassword(ExtensionFixture.password)
        try assertMacSnapshot(of: panel(model), named: "extension-registration", size: Self.panelSize)
    }

    func testRegistrationWarnsAboutEd25519Fallback() async throws {
        let fixture = try ExtensionFixture.make()
        let model = ExtensionModel(unlocker: VaultUnlocker(store: fixture.store, keychain: fixture.keychain),
            serviceIdentifiers: [], targetRecordIdentifier: nil, onFill: { _, _ in }, onCancel: {},
            registrationRequest: ExtensionRequestTests.registration, registrationAlgorithm: .edDSA,
            registrar: PasskeyRegistrar(store: fixture.store, keychain: fixture.keychain), onRegister: { _ in })
        model.start()
        await model.unlockWithMasterPassword(ExtensionFixture.password)
        try assertMacSnapshot(of: panel(model), named: "extension-registration-ed25519", size: Self.panelSize)
    }

    func testNoVault() throws {
        let model = makeModel(store: try VaultStore(inMemory: true), keychain: FakeKeychain())
        model.start()
        try assertMacSnapshot(of: panel(model), named: "extension-novault", size: Self.panelSize)
    }
}
#endif
