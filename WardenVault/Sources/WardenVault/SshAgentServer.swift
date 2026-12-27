#if os(macOS)
import Darwin
import Foundation
import WardenCrypto

/// The macOS in-process SSH agent: a Unix-domain socket that speaks the SSH
/// agent protocol, delegating list/sign to an injected ``SshAgentKeySource``
/// (the app backs it with the unlocked vault + Touch ID). This is the transport
/// only — the protocol logic and its refusals live in `SshAgentProtocol`, the
/// framing in `SshAgentFraming`, both pure and unit-tested; here we do socket
/// I/O and hand bytes across.
///
/// Security posture (`docs/design/SSH_AGENT_SECURITY.md`): the socket is created
/// 0600 (chmod result checked) and user-owned at a path the caller controls
/// (the App-Group container); a stale path is only replaced after confirming
/// it isn't a live agent and that this user owns the file. The server never
/// holds key material — every sign round-trips to the source, which prompts
/// per use.
///
/// Connection handling is intentionally simple: one serial queue per connection
/// with blocking reads. There is no connection bound or idle timeout — a
/// same-uid local process can hold connections open, which is accepted as a
/// nuisance-DoS risk (the socket is 0600 and the source prompts per sign).
public final class SshAgentServer: @unchecked Sendable {
    private let socketPath: String
    private let source: SshAgentKeySource
    private let acceptQueue = DispatchQueue(label: "net.1x0.iWarden.ssh-agent.accept")
    /// Guards `listenFD` and `acceptSource`, which are written by `start()`/
    /// `stop()` on the caller's thread and read by `acceptOne()` on
    /// `acceptQueue`. Without this lock, `stop()` setting `listenFD = -1`
    /// races with `acceptOne()` reading it — a genuine data race.
    private let stateLock = NSLock()
    private var _listenFD: Int32 = -1
    private var _acceptSource: DispatchSourceRead?
    private var _socketFile: BoundSocketFile?

    public enum StartError: Error, Equatable {
        case pathTooLong(max: Int)
        case addressInUse            // a live agent already owns the path
        case pathNotASocket          // something other than a socket is there; it is kept
        case socketFailed(errno: Int32)
    }

    public init(socketPath: String, source: SshAgentKeySource) {
        self.socketPath = socketPath
        self.source = source
    }

    /// Binds and listens. After this returns the socket exists and accepts
    /// connections; accepting and serving happen on background queues.
    public func start() throws {
        // sockaddr_un.sun_path is a fixed 104-byte field on Darwin.
        let pathBytes = Array(socketPath.utf8)
        guard pathBytes.count < 104 else { throw StartError.pathTooLong(max: 103) }

        try replaceStaleSocketIfSafe()

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw StartError.socketFailed(errno: errno) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: 104) { dst in
                _ = pathBytes.withUnsafeBytes { src in
                    memcpy(dst, src.baseAddress, pathBytes.count)
                }
                dst[pathBytes.count] = 0
            }
        }
        let size = socklen_t(MemoryLayout<sockaddr_un>.size)
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, size) }
        }
        guard bound == 0 else { let e = errno; close(fd); throw StartError.socketFailed(errno: e) }
        let socketFile = BoundSocketFile(path: socketPath)

        // 0600, owner-only. The return value must be checked: an unchecked
        // chmod fails silently and leaves the socket world-readable.
        guard chmod(socketPath, 0o600) == 0 else {
            let e = errno
            close(fd)
            socketFile?.remove()
            throw StartError.socketFailed(errno: e)
        }

        guard listen(fd, 8) == 0 else { let e = errno; close(fd); socketFile?.remove(); throw StartError.socketFailed(errno: e) }

        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: acceptQueue)
        src.setEventHandler { [weak self] in self?.acceptOne() }
        src.setCancelHandler { close(fd) }
        stateLock.lock()
        _listenFD = fd
        _acceptSource = src
        _socketFile = socketFile
        stateLock.unlock()
        src.resume()
    }

    public func stop() {
        stateLock.lock()
        let oldSource = _acceptSource
        _acceptSource = nil
        let oldSocketFile = _socketFile
        _socketFile = nil
        _listenFD = -1
        stateLock.unlock()
        // The source's cancel handler owns close(fd). Closing it here as well
        // would double-close: by the time the handler runs on acceptQueue the
        // descriptor number may already belong to an unrelated file. Dispatch
        // also requires the fd to stay open until the cancel handler runs.
        oldSource?.cancel()
        oldSocketFile?.remove()
    }

    // MARK: - Accept / serve

    private func acceptOne() {
        stateLock.lock()
        let fd = _listenFD
        stateLock.unlock()
        guard fd >= 0 else { return }
        let clientFD = accept(fd, nil, nil)
        guard clientFD >= 0 else { return }
        // A client can disconnect while its request waits for approval (Ctrl-C
        // during the Touch ID prompt). Writing the reply must then fail with
        // EPIPE instead of raising SIGPIPE, which would terminate the app.
        var noSigPipe: Int32 = 1
        guard setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe,
                         socklen_t(MemoryLayout<Int32>.size)) == 0 else { close(clientFD); return }
        // One serial queue per connection; blocking reads are fine here (not the
        // cooperative pool), and the async protocol is bridged with a semaphore.
        let queue = DispatchQueue(label: "net.1x0.iWarden.ssh-agent.conn")
        let source = self.source
        queue.async { SshAgentServer.serve(clientFD, source: source) }
    }

    private static func serve(_ fd: Int32, source: SshAgentKeySource) {
        defer { close(fd) }
        var decoder = SshAgentFraming.Decoder()
        var chunk = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = read(fd, &chunk, chunk.count)
            if n <= 0 { return }                                  // EOF or error
            decoder.append(Data(chunk[0..<n]))
            while true {
                let body: Data?
                do { body = try decoder.next() }
                catch { return }                                  // oversized frame → drop
                guard let body else { break }                     // incomplete → read more
                let response = awaitResponse(body: body, source: source)
                guard writeAll(fd, SshAgentFraming.frame(response)) else { return }
            }
        }
    }

    /// Bridges the async protocol onto this connection's blocking thread. Safe
    /// to block here — it's a dedicated per-connection queue, not the async pool.
    private static func awaitResponse(body: Data, source: SshAgentKeySource) -> Data {
        let semaphore = DispatchSemaphore(value: 0)
        let box = ResultBox()
        Task {
            box.value = await SshAgentProtocol.respond(toBody: body, source: source)
            semaphore.signal()
        }
        semaphore.wait()
        return box.value ?? Data([5])                             // SSH_AGENT_FAILURE
    }

    private static func writeAll(_ fd: Int32, _ data: Data) -> Bool {
        var remaining = data
        while !remaining.isEmpty {
            let n = remaining.withUnsafeBytes { raw in
                write(fd, raw.baseAddress, remaining.count)
            }
            if n <= 0 { return false }
            remaining = remaining.dropFirst(n)
        }
        return true
    }

    private final class ResultBox: @unchecked Sendable { var value: Data? }

    // MARK: - Stale socket handling

    /// Clears a socket left behind by an agent that is no longer running.
    /// Anything else at the path is left alone and start() fails: a non-socket
    /// (including a symlink, hence `lstat`), a file owned by another user, or
    /// a socket that isn't confirmed dead.
    private func replaceStaleSocketIfSafe() throws {
        var st = stat()
        guard lstat(socketPath, &st) == 0 else { return }         // nothing there
        guard (st.st_mode & S_IFMT) == S_IFSOCK else { throw StartError.pathNotASocket }
        guard st.st_uid == getuid(), isSocketStale(socketPath) else { throw StartError.addressInUse }
        unlink(socketPath)
    }

    /// True only when the connection is actively refused, meaning no process
    /// is listening. Any other failure leaves the socket's state unknown.
    private func isSocketStale(_ path: String) -> Bool {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < 104 else { return false }
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: 104) { dst in
                _ = bytes.withUnsafeBytes { memcpy(dst, $0.baseAddress, bytes.count) }
                dst[bytes.count] = 0
            }
        }
        let size = socklen_t(MemoryLayout<sockaddr_un>.size)
        let result = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, size) }
        }
        return result != 0 && errno == ECONNREFUSED
    }
}
#endif
