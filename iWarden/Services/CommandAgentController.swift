#if os(macOS)
import Foundation
import WardenCLIProtocol
import WardenVault

/// Owns the macOS CLI agent's lifecycle: the `CommandAgentServer` on the
/// App-Group Unix socket. Mirrors `SshAgentController`, but simpler — the source
/// reads live session state via callbacks, so there is nothing to feed on
/// session changes. The socket stays up while the feature is enabled and answers
/// `locked` while the vault is locked. See `docs/design/CLI.md`.
@MainActor
final class CommandAgentController {
    private let appGroupIdentifier: String?
    private var server: CommandAgentServer?
    private(set) var socketPath: String?
    private(set) var lastError: String?

    var isRunning: Bool { server != nil }

    init(appGroupIdentifier: String?) {
        self.appGroupIdentifier = appGroupIdentifier
    }

    /// The App-Group container socket path — the same path the CLI computes from
    /// `~/Library/Group Containers/…` (shared constants keep them in lockstep).
    /// nil if the container is unavailable.
    private var containerSocketPath: String? {
        guard let appGroupIdentifier else { return nil }
        return FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: appGroupIdentifier)?
            .appendingPathComponent(CLIProtocol.socketName)
            .path
    }

    func setEnabled(_ enabled: Bool, source: CommandVaultSource) {
        if enabled { start(source: source) } else { stop() }
    }

    private func start(source: CommandVaultSource) {
        guard server == nil else { return }
        guard let path = containerSocketPath else {
            lastError = "The App Group container is unavailable."
            return
        }
        let server = CommandAgentServer(socketPath: path, source: source)
        do {
            try server.start()
            self.server = server
            self.socketPath = path
            self.lastError = nil
        } catch let error as CommandAgentServer.StartError {
            self.lastError = Self.describe(error)
        } catch {
            self.lastError = "Could not start the CLI agent."
        }
    }

    private func stop() {
        server?.stop()
        server = nil
        socketPath = nil
    }

    private static func describe(_ error: CommandAgentServer.StartError) -> String {
        switch error {
        case .pathTooLong:
            return "The CLI agent socket path is too long on this system."
        case .addressInUse:
            return "Another iWarden CLI agent is already using the socket."
        case .pathNotASocket:
            return "A file that isn't a socket is in the CLI agent's place. Move it, then turn the agent on again."
        case .socketFailed:
            return "The CLI agent socket could not be created."
        }
    }
}
#endif
