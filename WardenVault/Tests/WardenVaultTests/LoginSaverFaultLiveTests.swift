import Foundation
import XCTest
import WardenAPI
import WardenSecurity
import WardenStore
@testable import WardenVault

/// The owned relay drops confirmations AFTER the real backend commits.
/// Exercises the extension's real saver, not an OS AutoFill ceremony.
@MainActor
final class LoginSaverFaultLiveTests: XCTestCase {
    func testCommittedLoginWithLostReplyCannotBeBlindlyCreatedAgain() async throws {
        guard ProcessInfo.processInfo.environment["IWARDEN_NATIVE_LOGIN_SAVE_FAULT"] == "1" else {
            throw XCTSkip("Requires the owned generated NativeAcceptance --drop-write-response fixture")
        }
        let environment = ServerEnvironment.selfHosted(URL(string: "http://localhost:61825")!)
        let client = WardenClient(environment: environment)
        let reader = WardenClient(environment: environment)
        let login = try await client.loginWithMasterPassword(email: "native-two@iwarden.test",
            masterPassword: "fixture master password 2026!", deviceIdentifier: UUID().uuidString)
        let before = try await reader.sync(accessToken: login.token.accessToken)
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("login-save-fault-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                              attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("vault.store")
        let store = try VaultStore(directURL: url)
        XCTAssertNotNil(store.accountSecurityLockURL)
        try store.saveSession(profileId: before.profile.id, email: before.profile.email,
            environment: environment, kdf: login.unlockParameters, protectedUserKey: XCTUnwrap(login.token.key),
            encryptedPrivateKey: login.token.privateKey, sync: before, syncDate: .now, authenticationKdf: login.prelogin)
        let account = try VaultAccountContext(XCTUnwrap(store.account(profileId: before.profile.id)))
        let keychain = FakeKeychain(), tokens = TokenVault(keychain: FakeKeychain())
        try tokens.setRefreshToken(XCTUnwrap(login.token.refreshToken), profileId: account.profileId)
        let saver = LoginSaver(store: store, keychain: keychain, tokens: tokens, makeClient: { _ in client })
        let name = "Generated extension save \(UUID())"
        do {
            try await saver.save(name: name, username: "generated", password: "public generated test password",
                uri: "https://example.test", userKey: login.userKey, account: account)
            XCTFail("The confirmation must be lost")
        } catch PersonalWriteDelivery.Failure.unconfirmed {}
        let attempt = try XCTUnwrap(store.pendingWriteAttempt(profileId: account.profileId))
        let payload = try JSONDecoder().decode(CipherWriteRequest.self, from: Data(XCTUnwrap(attempt.payloadJSON).utf8))
        let after = try await reader.sync(accessToken: login.token.accessToken)
        let added = Set(after.ciphers.map(\.id)).subtracting(before.ciphers.map(\.id))
        XCTAssertEqual(added.count, 1)
        XCTAssertEqual(after.ciphers.filter { $0.name == payload.name }.count, 1)
        let reopened = try VaultStore(directURL: url)
        XCTAssertEqual(try reopened.pendingWriteAttempt(profileId: account.profileId)?.attemptId, attempt.attemptId)
        let reopenedSaver = LoginSaver(store: reopened, keychain: keychain, tokens: tokens, makeClient: { _ in client })
        do {
            try await reopenedSaver.save(name: name, username: "generated", password: "public generated test password",
                uri: "https://example.test", userKey: login.userKey, account: account)
            XCTFail("The old outcome must be reviewed first")
        } catch PersonalWriteDelivery.Failure.pendingChanges {}
        let final = try await reader.sync(accessToken: login.token.accessToken)
        XCTAssertEqual(Set(final.ciphers.map(\.id)), Set(after.ciphers.map(\.id)))
        XCTAssertEqual(try reopened.pendingWrites(profileId: account.profileId).count, 1)
    }
}
