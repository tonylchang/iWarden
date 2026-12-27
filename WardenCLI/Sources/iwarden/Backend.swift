import Darwin
import Foundation
import WardenCLIProtocol

/// The single seam every command talks to, independent of *how* the vault is
/// reached. Today the only implementation is `AppSocketBackend` (the running
/// app over a socket); a future standalone/server-direct backend implements the
/// same protocol and slots in behind `--backend direct` with no command changes.
protocol VaultBackend {
    func status() throws -> StatusInfo
    func list(_ filter: ListFilter) throws -> [ItemSummary]
    func get(_ query: String) throws -> ItemDetail
    func reveal(_ query: String, _ field: SecretField) throws -> String
    func totp(_ query: String) throws -> String
    func lock() throws
}

/// Selects a backend from `--backend` (default `app`) and resolves the socket
/// path (from `--socket`, then `IWARDEN_CLI_SOCK`, then the App Group container).
enum BackendFactory {
    static func make(_ args: Args) throws -> VaultBackend {
        switch args.options["backend"] ?? "app" {
        case "app":
            return AppSocketBackend(socketPath: socketPath(args))
        case "direct":
            throw CLIError(.unsupported, "The standalone (server-direct) backend isn't built yet. See docs/design/CLI.md.")
        case let other:
            throw CLIError(.badRequest, "Unknown --backend '\(other)' (expected 'app' or 'direct').")
        }
    }

    static func socketPath(_ args: Args) -> String {
        if let explicit = args.options["socket"] { return explicit }
        let env = ProcessInfo.processInfo.environment["IWARDEN_CLI_SOCK"]
        if let env, !env.isEmpty { return env }
        return NSHomeDirectory()
            + "/Library/Group Containers/" + CLIProtocol.appGroup + "/" + CLIProtocol.socketName
    }
}

/// Talks to the running app over its CLI Unix-domain socket: send one framed
/// `CLIRequest`, read one framed `CLIResponse`. Blocking socket I/O is fine — a
/// CLI invocation is one short round trip. Mirrors the ssh-agent's client side.
struct AppSocketBackend: VaultBackend {
    let socketPath: String

    func status() throws -> StatusInfo {
        guard case let .status(info) = try request(.status) else { throw unexpected }
        return info
    }

    func list(_ filter: ListFilter) throws -> [ItemSummary] {
        guard case let .items(items) = try request(.list(filter)) else { throw unexpected }
        return items
    }

    func get(_ query: String) throws -> ItemDetail {
        guard case let .detail(detail) = try request(.get(query: query)) else { throw unexpected }
        return detail
    }

    func reveal(_ query: String, _ field: SecretField) throws -> String {
        guard case let .secret(value) = try request(.reveal(query: query, field: field)) else { throw unexpected }
        return value
    }

    func totp(_ query: String) throws -> String {
        guard case let .secret(value) = try request(.totp(query: query)) else { throw unexpected }
        return value
    }

    func lock() throws {
        guard case .ok = try request(.lock) else { throw unexpected }
    }

    private var unexpected: CLIError { CLIError(.internalError, "unexpected response from the app") }

    // MARK: - Transport

    private func request(_ command: CLIRequest.Command) throws -> CLIResponse.Result {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw CLIError(.internalError, "socket() failed (errno \(errno))") }
        defer { close(fd) }

        try connect(fd)

        let body = try JSONEncoder().encode(CLIRequest(command: command))
        try writeAll(fd, CLIFraming.frame(body))

        var decoder = CLIFraming.Decoder()
        var chunk = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = read(fd, &chunk, chunk.count)
            if n > 0 { decoder.append(Data(chunk[0..<n])) }
            if let responseBody = try decoder.next() {
                let response = try JSONDecoder().decode(CLIResponse.self, from: responseBody)
                guard response.version == CLIProtocol.version else {
                    throw CLIError(.badRequest, "protocol mismatch (app speaks v\(response.version), CLI speaks v\(CLIProtocol.version))")
                }
                if case let .failure(error) = response.result { throw error }
                return response.result
            }
            if n <= 0 { throw CLIError(.internalError, "the app closed the connection before a full response") }
        }
    }

    private func connect(_ fd: Int32) throws {
        let bytes = Array(socketPath.utf8)
        guard bytes.count < 104 else { throw CLIError(.badRequest, "socket path is too long (max 103 bytes)") }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: 104) { dst in
                bytes.withUnsafeBytes { _ = memcpy(dst, $0.baseAddress, bytes.count) }
                dst[bytes.count] = 0
            }
        }
        let size = socklen_t(MemoryLayout<sockaddr_un>.size)
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, size) }
        }
        guard rc == 0 else {
            throw CLIError(.unreachable, "couldn't reach iWarden. Is it running with CLI access enabled? (socket: \(socketPath))")
        }
    }

    private func writeAll(_ fd: Int32, _ data: Data) throws {
        var remaining = data
        while !remaining.isEmpty {
            let n = remaining.withUnsafeBytes { write(fd, $0.baseAddress, remaining.count) }
            guard n > 0 else { throw CLIError(.internalError, "write to the app socket failed") }
            remaining = remaining.dropFirst(n)
        }
    }
}
