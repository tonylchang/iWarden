#if os(macOS)
import Foundation
import WardenSecurity
import WardenStore
import WardenVault

/// Owns the macOS in-process SSH agent's lifecycle: the `SshAgentServer` on the
/// App-Group Unix socket and the `VaultSshKeySource` that feeds it. The server
/// runs while the feature is enabled; the source holds keys only while the vault
/// is unlocked (fed on unlock/sync, cleared on lock), so `SSH_AUTH_SOCK` stays
/// valid across locks but a locked vault serves nothing.
///
/// See `docs/design/SSH_AGENT_SECURITY.md`. This is app-lifecycle wiring; its
/// real proof is the VM `ssh`/`git` handshake (the logic underneath is unit
/// tested in the transport and key-source suites).
@MainActor
final class SshAgentController {
    static let socketName = "ssh-agent.sock"

    private let appGroupIdentifier: String?
    private let source: VaultSshKeySource
    private var server: SshAgentServer?
    private var materialAuthorization = SessionAuthorization()
    private var servedMaterial: [SshAgentKeyMaterial] = []

    private(set) var socketPath: String?
    private(set) var lastError: String?

    init(store: VaultStore?, appGroupIdentifier: String?) {
        self.appGroupIdentifier = appGroupIdentifier
        source = VaultSshKeySource(store: store)
    }

    var isRunning: Bool { server != nil }

    /// The App-Group container socket path (nil if the container is unavailable).
    private var containerSocketPath: String? {
        guard let appGroupIdentifier else { return nil }
        return FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: appGroupIdentifier)?
            .appendingPathComponent(Self.socketName)
            .path
    }

    /// Start or stop the server to match `enabled`. Feeding keys is separate
    /// (`sessionChanged`) so enabling while locked still brings the socket up.
    func setEnabled(_ enabled: Bool) {
        enabled ? start() : stop()
    }

    /// React to a session transition: hold keys only while unlocked.
    func sessionChanged(isUnlocked: Bool, material: [SshAgentKeyMaterial]) {
        updateSource(isUnlocked && isRunning ? material : [])
    }

    private func start() {
        guard server == nil else { return }
        guard let path = containerSocketPath else {
            lastError = "The App Group container is unavailable."
            return
        }
        let server = SshAgentServer(socketPath: path, source: source)
        do {
            try server.start()
            self.server = server
            self.socketPath = path
            self.lastError = nil
        } catch let error as SshAgentServer.StartError {
            self.lastError = Self.describe(error)
        } catch {
            self.lastError = "Could not start the SSH agent."
        }
    }

    private func stop() {
        server?.stop()
        server = nil
        socketPath = nil
        updateSource([])
    }

    private func updateSource(_ material: [SshAgentKeyMaterial]) {
        // An unrelated background sync must not cancel an unchanged key's
        // authentication prompt. A new unlock has a distinct authorization.
        guard servedMaterial != material || !materialAuthorization.isActive else { return }
        servedMaterial = material
        // Revoke synchronously on the main actor, before the source actor runs
        // its queued update. A late update carries a revoked authorization and
        // cannot restore keys after disable, lock, or a newer session.
        materialAuthorization.revoke()
        let authorization = SessionAuthorization()
        materialAuthorization = authorization
        Task { await source.setMaterial(material, authorization: authorization) }
    }

    private static func describe(_ error: SshAgentServer.StartError) -> String {
        switch error {
        case .pathTooLong:
            return "The agent socket path is too long on this system."
        case .addressInUse:
            return "Another SSH agent is already using the socket."
        case .pathNotASocket:
            return "A file that isn't a socket is in the SSH agent's place. Move it, then turn the agent on again."
        case .socketFailed:
            return "The SSH agent socket could not be created."
        }
    }
}
#endif
