import Darwin
import Foundation

/// Native advisory lock. Lock files contain no credentials and must not be
/// unlinked while other processes may be waiting on their inode.
public enum ProcessFileLock {
    public enum Failure: Error { case unavailable(Int32), timeout }
    public enum Mode: Sendable, Equatable { case shared, exclusive }
    public final class Lease: @unchecked Sendable {
        private let lock = NSLock()
        private var descriptor: Int32
        fileprivate init(_ descriptor: Int32) { self.descriptor = descriptor }
        public func release() { lock.withLock { if descriptor >= 0 { Darwin.close(descriptor); descriptor = -1 } } }
        deinit { release() }
    }
    private static func openFile(_ url: URL) throws -> Int32 {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
        let fd = Darwin.open(url.path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, mode_t(0o600))
        guard fd >= 0 else { throw Failure.unavailable(errno) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid() else {
            Darwin.close(fd); throw Failure.unavailable(EINVAL)
        }
        return fd
    }
    public static func acquire(at url: URL, mode: Mode = .exclusive, timeout: Duration = .seconds(30)) async throws -> Lease {
        let fd = try openFile(url)
        let lease = Lease(fd)
        do {
            let deadline = ContinuousClock.now.advanced(by: timeout)
            while true {
                try Task.checkCancellation()
                if flock(fd, (mode == .shared ? LOCK_SH : LOCK_EX) | LOCK_NB) == 0 { return lease }
                let code = errno
                guard code == EWOULDBLOCK || code == EINTR else { throw Failure.unavailable(code) }
                guard ContinuousClock.now < deadline else { throw Failure.timeout }
                try await Task.sleep(for: .milliseconds(10))
            }
        } catch { lease.release(); throw error }
    }
    /// Bounded synchronous custody transactions. PIN verification also holds
    /// this lease through its local KDF, on a background worker. Never hold it
    /// around network requests or biometric prompts.
    public static func withLock<T>(at url: URL, mode: Mode = .exclusive, timeout: Duration = .seconds(2), _ body: () throws -> T) throws -> T {
        let fd = try openFile(url)
        let lease = Lease(fd)
        defer { lease.release() }
        let deadline = ContinuousClock.now.advanced(by: timeout)
        while flock(fd, (mode == .shared ? LOCK_SH : LOCK_EX) | LOCK_NB) != 0 {
            let code = errno
            guard code == EWOULDBLOCK || code == EINTR else { throw Failure.unavailable(code) }
            guard ContinuousClock.now < deadline else { throw Failure.timeout }
            usleep(1_000)
        }
        return try body()
    }
}
