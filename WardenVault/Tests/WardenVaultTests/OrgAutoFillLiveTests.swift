import WardenTestSupport
import Foundation
import WardenAPI
import WardenCrypto
import WardenStore
import XCTest
@testable import WardenVault

/// The AutoFill extension must surface organization-shared logins and decrypt
/// their password under the org key at fill time. This drives the real path:
/// log in as the fixture org owner, persist the sync to a store, then read it
/// back through VaultUnlocker exactly as the extension does. Skipped without a
/// reachable rig.
final class OrgAutoFillLiveTests: XCTestCase {
    private static let masterPassword = "fixture master password 2026!"
    private static let baseURL = URL(
        string: ProcessInfo.processInfo.environment["VAULTWARDEN_URL"] ?? "http://localhost:8888"
    )!

    private static func requireServer() async throws {
        try await LiveVaultwarden.requireServer()
    }

    @MainActor
    func testOrgLoginIsFillableWithOrgKey() async throws {
        try await Self.requireServer()
        let client = WardenClient(environment: .selfHosted(Self.baseURL), session: LiveVaultwarden.session)
        let login = try await client.loginWithMasterPassword(
            email: "pbkdf2-user@iwarden.test",
            masterPassword: Self.masterPassword,
            deviceIdentifier: UUID().uuidString
        )
        let sync = try await client.sync(accessToken: login.token.accessToken)
        let kdf = try JSONDecoder().decode(
            PreloginResponse.self,
            from: Data(#"{"kdf":0,"kdfIterations":600000,"kdfMemory":null,"kdfParallelism":null}"#.utf8)
        )

        // Persist the sync exactly as the app does, so the extension's
        // store-backed VaultUnlocker sees the org membership and cipher.
        let store = try VaultStore(inMemory: true)
        try store.saveSession(
            profileId: sync.profile.id,
            email: sync.profile.email,
            environment: .selfHosted(Self.baseURL),
            kdf: kdf,
            protectedUserKey: sync.profile.key ?? "",
            encryptedPrivateKey: sync.profile.privateKey,
            sync: sync,
            syncDate: Date(timeIntervalSince1970: 1_800_000_000)
        )

        let unlocker = VaultUnlocker(store: store, keychain: FakeKeychain())
        let unlocked = try unlocker.loginCredentials(profileId: sync.profile.id, userKey: login.userKey)

        // The shared fixture login is present, stamped with its org.
        let org = try XCTUnwrap(unlocked.credentials.first { $0.name == "iWarden Org Login" })
        XCTAssertEqual(org.username, "org-user")
        XCTAssertNotNil(org.organizationId)

        // Its password decrypts only under the org key (the fill-time path).
        let orgKey = try XCTUnwrap(
            unlocked.orgKeyring.contentKey(forOrganization: org.organizationId, userKey: login.userKey)
        )
        XCTAssertEqual(org.password(using: orgKey), "org item password")
        // ...and NOT under the user key (proves the resolution is load-bearing).
        XCTAssertNil(org.password(using: login.userKey))

        // A personal login still decrypts under the user key.
        let personal = try XCTUnwrap(unlocked.credentials.first { $0.name == "iWarden Fixture Login" })
        XCTAssertNil(personal.organizationId)
        XCTAssertEqual(personal.password(using: login.userKey), "item password: correct horse battery staple")
    }
}
