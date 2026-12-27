import Darwin
import Foundation
import XCTest
@testable import WardenSecurity

final class ProcessFileLockTests: XCTestCase {
    func testSharedAccessCoexistsAndExclusiveAccessExcludesBothModes() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("shared-lock-\(UUID())")
        defer { try? FileManager.default.removeItem(at: directory) }
        let path = directory.appendingPathComponent("lock")
        let first = try await ProcessFileLock.acquire(at: path, mode: .shared)
        defer { first.release() }
        let second = try await ProcessFileLock.acquire(at: path, mode: .shared)
        defer { second.release() }
        do { _ = try await ProcessFileLock.acquire(at: path, timeout: .milliseconds(20)); XCTFail("shared access must block exclusive access") }
        catch ProcessFileLock.Failure.timeout {}
        first.release()
        do { _ = try await ProcessFileLock.acquire(at: path, timeout: .milliseconds(20)); XCTFail("every shared lease must finish") }
        catch ProcessFileLock.Failure.timeout {}
        second.release()
        let exclusive = try await ProcessFileLock.acquire(at: path)
        defer { exclusive.release() }
        var ran = false
        XCTAssertThrowsError(try ProcessFileLock.withLock(at: path, mode: .shared, timeout: .zero) { ran = true })
        XCTAssertFalse(ran)
        let waiter = Task { try await ProcessFileLock.acquire(at: path, mode: .shared) }
        waiter.cancel()
        do { _ = try await waiter.value; XCTFail("shared waiter must cancel") }
        catch is CancellationError {}
        exclusive.release()
        try ProcessFileLock.withLock(at: path, mode: .shared) { ran = true }
        XCTAssertTrue(ran)
    }

    func testContentionTimeoutCancellationAndIndependentScopes() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("session-lock-\(UUID())")
        defer { try? FileManager.default.removeItem(at: directory) }
        let path = directory.appendingPathComponent("account-a.lock")
        let first = try await ProcessFileLock.acquire(at: path)
        do { _ = try await ProcessFileLock.acquire(at: path, timeout: .milliseconds(30)); XCTFail("must contend") }
        catch ProcessFileLock.Failure.timeout {}
        let independent = try await ProcessFileLock.acquire(at: directory.appendingPathComponent("account-b.lock"))
        independent.release()
        let waiter = Task { try await ProcessFileLock.acquire(at: path) }
        waiter.cancel()
        do { _ = try await waiter.value; XCTFail("must cancel") }
        catch is CancellationError {}
        first.release()
        let next = try await ProcessFileLock.acquire(at: path)
        next.release()
        XCTAssertEqual(try Data(contentsOf: path).count, 0)
    }

    func testRefusesSymlinkWithoutTouchingTarget() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("session-symlink-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let target = directory.appendingPathComponent("target")
        try Data("fixture".utf8).write(to: target)
        let path = directory.appendingPathComponent("lock")
        try FileManager.default.createSymbolicLink(at: path, withDestinationURL: target)
        do { _ = try await ProcessFileLock.acquire(at: path); XCTFail("must reject link") }
        catch ProcessFileLock.Failure.unavailable {}
        XCTAssertEqual(try Data(contentsOf: target), Data("fixture".utf8))
    }

    #if os(macOS)
    func testCompetingProcessLockIsReleasedWhenProcessDies() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("session-process-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let source = directory.appendingPathComponent("probe.c")
        let binary = directory.appendingPathComponent("probe")
        let path = directory.appendingPathComponent("lock")
        try """
        #include <fcntl.h>
        #include <sys/file.h>
        #include <unistd.h>
        int main(int argc, char **argv) {
          int fd = open(argv[1], O_CREAT | O_RDWR, 0600);
          if (fd < 0 || flock(fd, argc > 3 ? LOCK_SH : LOCK_EX) != 0) return 2;
          int marker = open(argv[2], O_CREAT | O_WRONLY, 0600);
          if (marker < 0) return 3;
          close(marker);
          for (;;) pause();
        }
        """.write(to: source, atomically: true, encoding: .utf8)
        let compiler = Process()
        compiler.executableURL = URL(fileURLWithPath: "/usr/bin/cc")
        compiler.arguments = [source.path, "-o", binary.path]
        try compiler.run(); compiler.waitUntilExit()
        XCTAssertEqual(compiler.terminationStatus, 0)
        for shared in [false, true] {
            let ready = directory.appendingPathComponent("ready-\(shared)")
            let child = Process()
            child.executableURL = binary
            child.arguments = [path.path, ready.path] + (shared ? ["shared"] : [])
            try child.run()
            defer { if child.isRunning { kill(child.processIdentifier, SIGKILL); child.waitUntilExit() } }
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            while !FileManager.default.fileExists(atPath: ready.path) {
                guard ContinuousClock.now < deadline else { return XCTFail("child did not acquire lock") }
                try await Task.sleep(for: .milliseconds(5))
            }
            if shared {
                let concurrent = try await ProcessFileLock.acquire(at: path, mode: .shared, timeout: .seconds(2))
                concurrent.release()
            }
            do { _ = try await ProcessFileLock.acquire(at: path, timeout: .milliseconds(30)); XCTFail("must contend across processes") }
            catch ProcessFileLock.Failure.timeout {}
            kill(child.processIdentifier, SIGKILL)
            child.waitUntilExit()
            let recovered = try await ProcessFileLock.acquire(at: path, timeout: .seconds(2))
            recovered.release()
        }
    }
    #endif
}
