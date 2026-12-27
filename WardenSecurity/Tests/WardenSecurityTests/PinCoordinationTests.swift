#if os(macOS)
import Darwin
import Foundation
import LocalAuthentication
import XCTest
@testable import WardenSecurity

/// Separate native test processes share generated, file-backed Keychain data.
/// This exercises the custody code and OS lease, not the real system Keychain.
final class PinCoordinationTests: XCTestCase {
    private let profile = "generated-profile"
    private let key = Data(repeating: 0xA5, count: 64)
    private static let workerDirectory = "IWARDEN_PIN_TEST_DIRECTORY"
    private static let workerMode = "IWARDEN_PIN_TEST_MODE"

    func testCompetingProcessesCountEveryWrongGuess() throws {
        if let directory = workerDirectory {
            let store = makeStore(directory)
            try waitForFile(directory.appendingPathComponent("start"))
            do { _ = try store.userKeyWithPin("000000", profileId: profile); XCTFail("wrong PIN unlocked") }
            catch WardenSecurityError.invalidPin {}
            return
        }
        let directory = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = makeStore(directory)
        try store.enablePinUnlock(userKeyMaterial: key, pin: "271828", profileId: profile)
        let workers = try (0..<2).map { _ in try worker(directory, mode: "race", test: #function) }
        defer { workers.forEach(stop) }
        try Data().write(to: directory.appendingPathComponent("start"))
        try workers.forEach { try finish($0) }
        XCTAssertEqual(store.remainingPinAttempts(profileId: profile), VaultKeyStore.maxPinAttempts - 2,
                       "simultaneous app/extension guesses must not overwrite the same reservation")
        XCTAssertEqual(try store.userKeyWithPin("271828", profileId: profile), key)
        XCTAssertEqual(store.remainingPinAttempts(profileId: profile), VaultKeyStore.maxPinAttempts)
    }

    func testProcessDeathPreservesReservationAndReleasesLease() throws {
        if let directory = workerDirectory {
            _ = try makeStore(directory).userKeyWithPin("000000", profileId: profile)
            return XCTFail("parent should terminate the reserved worker")
        }
        let directory = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = makeStore(directory)
        try store.enablePinUnlock(userKeyMaterial: key, pin: "271828", profileId: profile)
        let child = try worker(directory, mode: "crash", test: #function)
        defer { stop(child) }
        try waitForFile(directory.appendingPathComponent("reserved"))
        stop(child)
        XCTAssertEqual(store.remainingPinAttempts(profileId: profile), VaultKeyStore.maxPinAttempts - 1)
        XCTAssertThrowsError(try store.userKeyWithPin("000000", profileId: profile)) { error in
            XCTAssertEqual(error as? WardenSecurityError, .invalidPin)
        }
        XCTAssertEqual(store.remainingPinAttempts(profileId: profile), VaultKeyStore.maxPinAttempts - 2)
    }

    func testCompetingProcessesCannotGuessPastTheFinalAttempt() throws {
        if let directory = workerDirectory {
            do { _ = try makeStore(directory).userKeyWithPin("000000", profileId: profile); XCTFail("wrong PIN unlocked") }
            catch WardenSecurityError.pinLockedOut {}
            catch WardenSecurityError.pinUnlockNotEnabled {}
            return
        }
        let directory = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = makeStore(directory)
        try store.enablePinUnlock(userKeyMaterial: key, pin: "271828", profileId: profile)
        try FileKeychain(directory: directory).set(Data(String(VaultKeyStore.maxPinAttempts - 1).utf8),
            for: KeychainKey(account: "vault-key.pin.failures." + profile, policy: .whenUnlockedThisDeviceOnly))
        let workers = try (0..<2).map { _ in try worker(directory, mode: "exhaust", test: #function) }
        defer { workers.forEach(stop) }
        try workers.forEach { try finish($0) }
        XCTAssertFalse(store.isPinUnlockEnabled(profileId: profile))
        XCTAssertThrowsError(try store.userKeyWithPin("271828", profileId: profile)) { error in
            XCTAssertEqual(error as? WardenSecurityError, .pinUnlockNotEnabled)
        }
    }

    func testCancelledWaiterCannotSpendAnAttemptOrReleaseAKey() async throws {
        let directory = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = makeStore(directory)
        try store.enablePinUnlock(userKeyMaterial: key, pin: "271828", profileId: profile)
        let locks = try FileManager.default.contentsOfDirectory(at: directory.appendingPathComponent("locks"),
                                                               includingPropertiesForKeys: nil)
        let lease = try await ProcessFileLock.acquire(at: XCTUnwrap(locks.first))
        defer { lease.release() }
        let profile = profile
        let attempt = Task.detached { try store.userKeyWithPin("271828", profileId: profile) }
        attempt.cancel()
        lease.release()
        do { _ = try await attempt.value; XCTFail("cancelled attempt released a key") }
        catch is CancellationError {}
        XCTAssertEqual(store.remainingPinAttempts(profileId: profile), VaultKeyStore.maxPinAttempts)
    }

    private var workerDirectory: URL? {
        ProcessInfo.processInfo.environment[Self.workerDirectory].map { URL(fileURLWithPath: $0) }
    }

    private func makeStore(_ directory: URL) -> VaultKeyStore {
        VaultKeyStore(keychain: FileKeychain(directory: directory), coordinationDirectory: directory.appendingPathComponent("locks"),
                      requiresCoordination: true)
    }

    private func temporaryDirectory() throws -> URL {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("pin-process-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                              attributes: [.posixPermissions: 0o700])
        return directory
    }

    private func worker(_ directory: URL, mode: String, test: String) throws -> Process {
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        child.arguments = ["xctest", "-XCTest", "WardenSecurityTests.PinCoordinationTests/" + test.replacingOccurrences(of: "()", with: ""),
                           Bundle(for: Self.self).bundleURL.path]
        var environment = ProcessInfo.processInfo.environment
        environment[Self.workerDirectory] = directory.path
        environment[Self.workerMode] = mode
        child.environment = environment
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        try child.run()
        return child
    }

    private func finish(_ child: Process) throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(15))
        while child.isRunning {
            guard ContinuousClock.now < deadline else { stop(child); throw ProbeError.timeout }
            usleep(5_000)
        }
        XCTAssertEqual(child.terminationStatus, 0, "native PIN worker failed")
    }

    private func stop(_ child: Process) {
        if child.isRunning { kill(child.processIdentifier, SIGKILL); child.waitUntilExit() }
    }

    private func waitForFile(_ url: URL) throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(10))
        while !FileManager.default.fileExists(atPath: url.path) {
            guard ContinuousClock.now < deadline else { throw ProbeError.timeout }
            usleep(5_000)
        }
    }

    private enum ProbeError: Error { case timeout }

    private struct FileKeychain: KeychainClient {
        let directory: URL
        private func path(_ key: KeychainKey) -> URL { directory.appendingPathComponent(key.account) }
        func set(_ data: Data, for key: KeychainKey) throws {
            try data.write(to: path(key), options: .atomic)
            if key.account.hasPrefix("vault-key.pin.failures."),
               ProcessInfo.processInfo.environment[PinCoordinationTests.workerMode] == "crash" {
                try Data().write(to: directory.appendingPathComponent("reserved"))
                while true { usleep(5_000) }
            }
        }
        func data(for key: KeychainKey, context: LAContext?) throws -> Data? {
            let value: Data?
            do { value = try Data(contentsOf: path(key)) }
            catch CocoaError.fileReadNoSuchFile { value = nil }
            // Both uncoordinated processes capture the same old counter. With
            // custody coordination, the second cannot read until the first
            // finishes; the bounded rendezvous then expires harmlessly.
            if key.account.hasPrefix("vault-key.pin.failures."),
               ProcessInfo.processInfo.environment[PinCoordinationTests.workerMode] == "race" {
                try Data().write(to: directory.appendingPathComponent("read-\(ProcessInfo.processInfo.processIdentifier)"))
                let deadline = ContinuousClock.now.advanced(by: .milliseconds(300))
                while ContinuousClock.now < deadline {
                    if try FileManager.default.contentsOfDirectory(atPath: directory.path).filter({ $0.hasPrefix("read-") }).count == 2 { break }
                    usleep(1_000)
                }
            }
            return value
        }
        func containsItem(for key: KeychainKey) throws -> Bool {
            FileManager.default.fileExists(atPath: path(key).path)
        }
        func removeItem(for key: KeychainKey) throws {
            do { try FileManager.default.removeItem(at: path(key)) }
            catch CocoaError.fileNoSuchFile {}
        }
    }
}
#endif
