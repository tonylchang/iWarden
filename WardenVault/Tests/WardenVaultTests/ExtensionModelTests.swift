import Foundation
import LocalAuthentication
import WardenAPI
import WardenCrypto
import WardenSecurity
import WardenStore
import XCTest
@testable import WardenVault

/// The AutoFill extension's unlock/rank/fill flows, driven end-to-end
/// against an in-memory vault — the regression net for the extension's
/// login/unlock behavior that UI automation can't reach reliably.
/// (The vault fixture lives in ExtensionFixtures.swift, shared with the
/// snapshot tests.)
@MainActor
final class ExtensionModelTests: XCTestCase {
    private let email = ExtensionFixture.email
    private let password = ExtensionFixture.password

    private func makeFixture() throws -> ExtensionFixture {
        try ExtensionFixture.make()
    }

    private func makeModel(
        fixture: ExtensionFixture,
        serviceIdentifiers: [String] = ["https://example.com"],
        targetRecordIdentifier: String? = nil,
        onFill: @escaping (String, String) -> Void = { _, _ in XCTFail("unexpected fill") },
        onCancel: @escaping () -> Void = { XCTFail("unexpected cancel") }
    ) -> ExtensionModel {
        ExtensionModel(
            unlocker: VaultUnlocker(store: fixture.store, keychain: fixture.keychain),
            serviceIdentifiers: serviceIdentifiers,
            targetRecordIdentifier: targetRecordIdentifier,
            onFill: onFill,
            onCancel: onCancel
        )
    }

    func testStartShowsUnlockForCachedAccount() throws {
        let model = makeModel(fixture: try makeFixture())
        model.start()
        guard case .unlock(let info) = model.phase else {
            return XCTFail("expected unlock phase, got \(model.phase)")
        }
        XCTAssertEqual(info.email, email)
        XCTAssertFalse(info.biometricUnlockAvailable)
    }

    func testSilentCancellationCoversPromptsThatCouldNotBeShown() {
        // Dismissed or never presented: nothing to tell the user.
        for code in [LAError.userCancel, .systemCancel, .appCancel, .notInteractive, .invalidContext] {
            XCTAssertTrue(ExtensionModel.isSilentCancellation(LAError(code)), "\(code)")
        }
        // Biometrics actually failing still surfaces the error text.
        for code in [LAError.authenticationFailed, .biometryLockout, .biometryNotAvailable, .biometryNotEnrolled] {
            XCTAssertFalse(ExtensionModel.isSilentCancellation(LAError(code)), "\(code)")
        }
        XCTAssertFalse(ExtensionModel.isSilentCancellation(WardenSecurityError.userCancelled))
    }

    func testAutoBiometricPromptIsSkippedWithoutBiometrics() async throws {
        // The fixture has no biometric unlock enrolled, so the auto-prompt
        // must be a no-op: no LAContext evaluation, no error, still locked.
        let model = makeModel(fixture: try makeFixture())
        model.start()
        await model.attemptAutoBiometricUnlock()
        guard case .unlock = model.phase else {
            return XCTFail("expected to stay on unlock, got \(model.phase)")
        }
        XCTAssertNil(model.errorMessage)
        XCTAssertFalse(model.isWorking)
    }

    func testStartReportsNoVaultWhenNothingCached() throws {
        let model = ExtensionModel(
            unlocker: VaultUnlocker(store: try VaultStore(inMemory: true), keychain: FakeKeychain()),
            serviceIdentifiers: [],
            targetRecordIdentifier: nil,
            onFill: { _, _ in XCTFail("unexpected fill") },
            onCancel: { XCTFail("unexpected cancel") }
        )
        model.start()
        guard case .noVault = model.phase else {
            return XCTFail("expected noVault, got \(model.phase)")
        }
    }

    func testMasterPasswordUnlockRanksMatchingCredentialFirst() async throws {
        let model = makeModel(fixture: try makeFixture())
        model.start()
        await model.unlockWithMasterPassword(password)
        guard case .list(let credentials) = model.phase else {
            return XCTFail("expected list, got \(model.phase)")
        }
        XCTAssertEqual(credentials.count, 2)
        // example.com is the requesting service, so Example ranks first.
        XCTAssertEqual(credentials.first?.name, "Example")
        // Passwords stay ciphertext until fill.
        XCTAssertNotEqual(credentials.first?.encryptedPassword, "s3cret")
    }

    func testWrongMasterPasswordSurfacesError() async throws {
        let model = makeModel(fixture: try makeFixture())
        model.start()
        await model.unlockWithMasterPassword("wrong password")
        XCTAssertEqual(model.errorMessage, "Invalid master password.")
        guard case .unlock = model.phase else {
            return XCTFail("phase must stay on unlock, got \(model.phase)")
        }
    }

    func testDirectFillDecryptsRequestedRecord() async throws {
        let fixture = try makeFixture()
        var filled: (String, String)?
        let model = makeModel(
            fixture: fixture,
            serviceIdentifiers: ["https://bank.test"],
            targetRecordIdentifier: "c2",
            onFill: { filled = ($0, $1) }
        )
        model.start()
        await model.unlockWithMasterPassword(password)
        XCTAssertEqual(filled?.0, "bob")
        XCTAssertEqual(filled?.1, "hunter2")
    }

    func testStaleDirectSuggestionCannotBypassChangedUriRules() async throws {
        for uri in [LoginURI(uri: "https://example.com", match: .never), LoginURI(uri: "https://changed.example", match: .exact)] {
            let fixture = try makeFixture()
            let cipher = try XCTUnwrap(fixture.store.ciphers(profileId: "p1").first { $0.cipherId == "c1" })
            cipher.urisJSON = String(decoding: try JSONEncoder().encode([Cipher.Uri(uri: fixture.userKey.encrypt(Data(uri.uri.utf8)).serialized,
                match: uri.match?.rawValue)]), as: UTF8.self)
            try fixture.store.container.mainContext.save()
            let model = makeModel(fixture: fixture, targetRecordIdentifier: "c1")
            model.start()
            await model.unlockWithMasterPassword(password)
            guard case .list = model.phase else { return XCTFail("stale suggestion should recover to picker") }
            XCTAssertNotNil(model.errorMessage)
        }
    }

    func testDeletedDirectSuggestionRecoversToPicker() async throws {
        let model = makeModel(fixture: try makeFixture(), targetRecordIdentifier: "missing-item")
        model.start()
        await model.unlockWithMasterPassword(password)
        guard case .list = model.phase else { return XCTFail("deleted suggestion should recover to picker") }
        XCTAssertNotNil(model.errorMessage)
    }

    func testPasswordRemovedFromADirectSuggestionRecoversToUsablePicker() async throws {
        let fixture = try makeFixture()
        let cipher = try XCTUnwrap(fixture.store.ciphers(profileId: "p1").first { $0.cipherId == "c1" })
        cipher.password = nil
        try fixture.store.container.mainContext.save()
        var filled: String?
        let model = makeModel(fixture: fixture, targetRecordIdentifier: "c1", onFill: { _, password in filled = password })
        model.start()
        await model.unlockWithMasterPassword(password)
        XCTAssertNil(filled)
        guard case .list(let credentials) = model.phase else { return XCTFail("must recover to picker") }
        XCTAssertEqual(credentials.map(\.id), ["c2"])
        XCTAssertTrue(model.errorMessage?.contains("out of date") == true)
        model.fill(try XCTUnwrap(credentials.first { $0.id == "c2" }))
        XCTAssertEqual(filled, "hunter2")
    }

    func testFillDecryptsSelectedCredentialOnDemand() async throws {
        let fixture = try makeFixture()
        var filled: (String, String)?
        let model = makeModel(fixture: fixture, onFill: { filled = ($0, $1) })
        model.start()
        await model.unlockWithMasterPassword(password)
        guard case .list(let credentials) = model.phase,
              let bank = credentials.first(where: { $0.name == "Bank" }) else {
            return XCTFail("expected list with Bank")
        }
        model.fill(bank)
        XCTAssertEqual(filled?.0, "bob")
        XCTAssertEqual(filled?.1, "hunter2")
    }

    func testPinUnlockRoundTripAndFailure() async throws {
        let fixture = try makeFixture()
        try VaultKeyStore(keychain: fixture.keychain)
            .enablePinUnlock(userKeyMaterial: fixture.userKey.keyMaterial, pin: "246810", profileId: "p1")
        let model = makeModel(fixture: fixture)
        model.start()

        await model.unlockWithPin("000000")
        XCTAssertEqual(model.errorMessage, "Invalid PIN.")

        await model.unlockWithPin("246810")
        guard case .list(let credentials) = model.phase else {
            return XCTFail("expected list, got \(model.phase)")
        }
        XCTAssertEqual(credentials.count, 2)
    }
}
