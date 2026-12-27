import WardenTestSupport
import Foundation
import WardenAPI
import WardenCrypto
import XCTest

/// Live end-to-end test of `NotificationsConnection` against a local
/// Vaultwarden (fixtures from scripts/setup_vaultwarden_fixtures.py). Connects
/// the hub as one device, mutates the vault from a *second* device (the
/// originating device is excluded from pushes), and asserts a push arrives.
///
/// Skipped automatically when no server is reachable. Default
/// http://localhost:8888; the host rig is direct at http://127.0.0.1:8889 —
/// set VAULTWARDEN_URL accordingly.
final class PushNotificationsLiveTests: XCTestCase {
    private static let masterPassword = "fixture master password 2026!"
    private static let email = "pbkdf2-user@iwarden.test"
    private static let baseURL = URL(
        string: ProcessInfo.processInfo.environment["VAULTWARDEN_URL"] ?? "http://localhost:8888"
    )!
    private let client = WardenClient(environment: .selfHosted(baseURL), session: LiveVaultwarden.session)

    private func requireServer() async throws {
        try await LiveVaultwarden.requireServer()
    }

    private func socketSession() -> URLSession {
        let certificate = ProcessInfo.processInfo.environment["VAULTWARDEN_CA_CERTIFICATE"].map(URL.init(fileURLWithPath:))
        // Match production ownership: the long-lived socket never shares the
        // HTTP client's connection pool. Trust remains fixture-host scoped.
        return LiveVaultwarden.makeSession(baseURL: Self.baseURL, certificate: certificate)
    }

    func testConnectionCatchesUpWithChangeMadeBeforeSocketOpened() async throws {
        try await requireServer()
        let client = self.client
        let reader = try await client.loginWithMasterPassword(email: Self.email, masterPassword: Self.masterPassword,
            deviceIdentifier: UUID().uuidString)
        let writer = try await client.loginWithMasterPassword(email: Self.email, masterPassword: Self.masterPassword,
            deviceIdentifier: UUID().uuidString)
        let name = try reader.userKey.encrypt(Data("generated pre-connection change".utf8)).serialized
        let folder = try await client.createFolder(encryptedName: name, accessToken: writer.token.accessToken)
        // No mutation occurs after opening the socket. Only its local connected
        // event can start this catch-up pull; it is not a synthetic server push.
        let session = socketSession()
        defer { session.invalidateAndCancel() }
        let connection = NotificationsConnection(environment: .selfHosted(Self.baseURL),
            tokenProvider: { reader.token.accessToken }, session: session)
        let events = connection.events()
        let recovered = await withTaskGroup(of: Bool.self) { group in
            group.addTask {
                for await event in events {
                    if case .connected = event {
                        guard let sync = try? await client.sync(accessToken: reader.token.accessToken),
                              let found = sync.folders.first(where: { $0.id == folder.id }),
                              let decrypted = try? reader.userKey.decryptUTF8(EncString(parsing: found.name)) else { return false }
                        return decrypted == "generated pre-connection change"
                    }
                }
                return false
            }
            group.addTask { try? await Task.sleep(for: .seconds(10)); return false }
            let first = await group.next() ?? false
            group.cancelAll(); await connection.stop()
            return first
        }
        try? await client.deleteFolder(id: folder.id, accessToken: writer.token.accessToken)
        XCTAssertTrue(recovered, "Initial/reconnected sockets must trigger a catch-up pull")
    }

    func testReceivesPushForCrossDeviceChange() async throws {
        try await requireServer()
        let client = self.client // a Sendable local, so closures don't capture self

        // Device A: connect the notifications hub.
        let deviceA = try await client.loginWithMasterPassword(
            email: Self.email, masterPassword: Self.masterPassword, deviceIdentifier: UUID().uuidString
        )
        let tokenA = deviceA.token.accessToken
        let session = socketSession()
        defer { session.invalidateAndCancel() }
        let connection = NotificationsConnection(
            environment: .selfHosted(Self.baseURL),
            tokenProvider: { tokenA }, session: session
        )

        // Listen for the first sync push (the closure captures only the
        // Sendable stream, not the connection).
        let events = connection.events()
        let listener = Task { () -> Bool in
            for await note in events {
                if case .sync = note { return true }
            }
            return false
        }
        defer { listener.cancel() }
        // Let the socket connect + handshake before mutating.
        try await Task.sleep(for: .seconds(2))

        // Device B (different id) makes a change → pushes to device A.
        let deviceB = try await client.loginWithMasterPassword(
            email: Self.email, masterPassword: Self.masterPassword, deviceIdentifier: UUID().uuidString
        )
        let folderName = try deviceA.userKey.encrypt(Data("push-live-test".utf8)).serialized
        let folder = try await client.createFolder(encryptedName: folderName, accessToken: deviceB.token.accessToken)
        defer { Task { try? await client.deleteFolder(id: folder.id, accessToken: deviceB.token.accessToken) } }

        // Await the push, bounded by a timeout.
        let receivedPush = await withTaskGroup(of: Bool.self) { group in
            group.addTask { await listener.value }
            group.addTask { try? await Task.sleep(for: .seconds(12)); return false }
            let first = await group.next() ?? false
            group.cancelAll()
            return first
        }
        await connection.stop()
        XCTAssertTrue(receivedPush, "expected a sync push from the cross-device change")
    }
}
