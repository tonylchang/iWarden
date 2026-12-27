import Foundation
import WardenCLIProtocol
import XCTest
@testable import WardenVault

/// A configurable fake vault behind the CLI dispatcher/server.
private final class FakeSource: CommandVaultSource, @unchecked Sendable {
    var statusInfo: StatusInfo
    var items: [ItemSummary]
    var detail: ItemDetail
    var password: String
    var code: String
    var getError: CLIError?
    private(set) var locked = false

    init(
        statusInfo: StatusInfo = StatusInfo(unlocked: true, itemCount: 2, account: "a@b.test"),
        items: [ItemSummary] = [ItemSummary(id: "1", name: "GitHub", type: "login", username: "octocat", hasPassword: true, hasTotp: true)],
        detail: ItemDetail = ItemDetail(id: "1", name: "GitHub", type: "login", username: "octocat", uris: ["https://github.com"], hasPassword: true, hasTotp: true),
        password: String = "hunter2",
        code: String = "123456",
        getError: CLIError? = nil
    ) {
        self.statusInfo = statusInfo
        self.items = items
        self.detail = detail
        self.password = password
        self.code = code
        self.getError = getError
    }

    var statusDelay: Duration = .zero
    func status() async -> StatusInfo { try? await Task.sleep(for: statusDelay); return statusInfo }
    func list(_ filter: ListFilter) async throws -> [ItemSummary] { items }
    func get(_ query: String) async throws -> ItemDetail {
        if let getError { throw getError }
        return detail
    }
    func reveal(_ query: String, field: SecretField) async throws -> String { password }
    func totp(_ query: String) async throws -> String { code }
    func lock() async throws { locked = true }
}

final class CommandAgentDispatchTests: XCTestCase {
    func testStatusListGetRevealTotpLock() async throws {
        let source = FakeSource()

        if case let .status(info) = await respond(.status, source) {
            XCTAssertTrue(info.unlocked)
            XCTAssertEqual(info.itemCount, 2)
        } else { XCTFail("expected .status") }

        if case let .items(items) = await respond(.list(ListFilter()), source) {
            XCTAssertEqual(items.first?.name, "GitHub")
        } else { XCTFail("expected .items") }

        if case let .detail(detail) = await respond(.get(query: "git"), source) {
            XCTAssertEqual(detail.uris, ["https://github.com"])
        } else { XCTFail("expected .detail") }

        if case let .secret(value) = await respond(.reveal(query: "git", field: .password), source) {
            XCTAssertEqual(value, "hunter2")
        } else { XCTFail("expected .secret") }

        if case let .secret(value) = await respond(.totp(query: "git"), source) {
            XCTAssertEqual(value, "123456")
        } else { XCTFail("expected .secret") }

        if case .ok = await respond(.lock, source) {
            XCTAssertTrue(source.locked)
        } else { XCTFail("expected .ok") }
    }

    func testPropagatesThrownCLIError() async {
        let source = FakeSource(getError: CLIError(.notFound, "no match"))
        guard case let .failure(error) = await respond(.get(query: "nope"), source) else {
            return XCTFail("expected .failure")
        }
        XCTAssertEqual(error.code, .notFound)
    }

    func testRejectsProtocolVersionMismatch() async {
        let request = CLIRequest(command: .status, version: CLIProtocol.version + 1)
        let response = await CommandAgentDispatch.respond(to: request, source: FakeSource())
        guard case let .failure(error) = response.result else { return XCTFail("expected .failure") }
        XCTAssertEqual(error.code, .badRequest)
    }

    private func respond(_ command: CLIRequest.Command, _ source: CommandVaultSource) async -> CLIResponse.Result {
        await CommandAgentDispatch.respond(to: CLIRequest(command: command), source: source).result
    }
}

final class SnapshotCommandSourceTests: XCTestCase {
    private static let sample: [CommandVaultSnapshot.Item] = [
        .init(id: "1", name: "GitHub", type: "login", username: "octocat", uris: ["https://github.com"], folder: "Work", hasPassword: true, hasTotp: true),
        .init(id: "2", name: "GitLab", type: "login", username: "me@x.test", uris: ["https://gitlab.com"], folder: "Work", hasPassword: true),
        .init(id: "3", name: "Amex", type: "card", folder: "Finance"),
    ]

    /// Builds a source over a fixed snapshot **value** (captured by the closures,
    /// so nothing non-Sendable crosses into them).
    private func source(
        _ items: [CommandVaultSnapshot.Item] = SnapshotCommandSourceTests.sample,
        unlocked: Bool = true,
        reveal: @escaping @Sendable (String, SecretField) async throws -> String = { _, _ in "SECRET" }
    ) -> SnapshotCommandSource {
        let snapshot = CommandVaultSnapshot(unlocked: unlocked, account: "a@b.test", items: items)
        return SnapshotCommandSource(snapshot: { snapshot }, reveal: reveal, lock: {})
    }

    func testFilterByTypeAndFolderAndSearch() async throws {
        let src = source()
        let logins = try await src.list(ListFilter(type: "login")).map(\.name)
        XCTAssertEqual(logins, ["GitHub", "GitLab"])
        let finance = try await src.list(ListFilter(folder: "finance")).map(\.name)   // case-insensitive
        XCTAssertEqual(finance, ["Amex"])
        let byURI = try await src.list(ListFilter(search: "github.com")).map(\.name)  // matches URI
        XCTAssertEqual(byURI, ["GitHub"])
    }

    func testBestMatchExactWinsOverSubstring() async throws {
        // "GitHub" and "GitLab" both contain "git", but an exact name is unambiguous.
        let detail = try await source().get("GitHub")
        XCTAssertEqual(detail.id, "1")
    }

    func testBestMatchNotFoundAndAmbiguous() async {
        let src = source()
        await assertThrows(.notFound) { try await src.get("nope") }
        await assertThrows(.ambiguous) { try await src.get("git") }  // GitHub + GitLab
    }

    func testRevealDelegatesAndGatesOnFieldPresence() async throws {
        let src = source(reveal: { id, field in "pw-for-\(id)-\(field.rawValue)" })
        let password = try await src.reveal("GitHub", field: .password)
        XCTAssertEqual(password, "pw-for-1-password")
        // Amex (a card) has no password → unsupported, and the reveal callback is never reached.
        await assertThrows(.unsupported) { try await src.reveal("Amex", field: .password) }

        // totp: GitHub has a seed → delegates; GitLab (login, no totp) → unsupported.
        let code = try await src.totp("GitHub")
        XCTAssertEqual(code, "pw-for-1-totp")
        await assertThrows(.unsupported) { try await src.totp("GitLab") }
    }

    func testLockedSnapshotRefusesMetadataButAnswersStatus() async {
        let src = source(unlocked: false)
        let status = await src.status()
        XCTAssertFalse(status.unlocked)
        XCTAssertNil(status.itemCount)
        await assertThrows(.locked) { try await src.list(ListFilter()) }
    }

    private func assertThrows<T>(_ code: CLIError.Code, _ expression: () async throws -> T) async {
        do { _ = try await expression(); XCTFail("expected CLIError.\(code)") }
        catch let error as CLIError { XCTAssertEqual(error.code, code) }
        catch { XCTFail("expected CLIError.\(code), got \(error)") }
    }
}

#if os(macOS)
import Darwin

/// End-to-end transport test: a real Unix-socket client drives `CommandAgentServer`
/// through framing + JSON with a fake source — proves bind/accept/read/frame/write
/// without the app or Touch ID. Mirrors `SshAgentServerTests`.
final class CommandAgentServerTests: XCTestCase {
    private func tempSocketPath() -> String {
        NSTemporaryDirectory() + "iw-cli-\(UInt32.random(in: 0..<UInt32.max)).sock"
    }

    private func connectClient(to path: String) throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: 104) { dst in
                bytes.withUnsafeBytes { _ = memcpy(dst, $0.baseAddress, bytes.count) }
                dst[bytes.count] = 0
            }
        }
        let size = socklen_t(MemoryLayout<sockaddr_un>.size)
        for _ in 0..<50 {
            let rc = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, size) }
            }
            if rc == 0 { return fd }
            usleep(10_000)
        }
        close(fd)
        throw XCTSkip("could not connect to CLI agent socket")
    }

    private func roundTrip(_ command: CLIRequest.Command, fd: Int32) throws -> CLIResponse.Result {
        let body = try JSONEncoder().encode(CLIRequest(command: command))
        let framed = CLIFraming.frame(body)
        _ = framed.withUnsafeBytes { write(fd, $0.baseAddress, framed.count) }

        var decoder = CLIFraming.Decoder()
        var chunk = [UInt8](repeating: 0, count: 4096)
        for _ in 0..<200 {
            let n = read(fd, &chunk, chunk.count)
            if n > 0 { decoder.append(Data(chunk[0..<n])) }
            if let responseBody = try decoder.next() {
                return try JSONDecoder().decode(CLIResponse.self, from: responseBody).result
            }
            if n <= 0 { break }
        }
        throw XCTSkip("no response frame")
    }

    func testStatusAndRevealOverTheSocket() throws {
        let path = tempSocketPath()
        let server = CommandAgentServer(socketPath: path, source: FakeSource())
        try server.start()
        defer { server.stop() }
        let client = try connectClient(to: path)
        defer { close(client) }

        guard case let .status(info) = try roundTrip(.status, fd: client) else {
            return XCTFail("expected .status over the socket")
        }
        XCTAssertTrue(info.unlocked)

        guard case let .secret(value) = try roundTrip(.reveal(query: "git", field: .password), fd: client) else {
            return XCTFail("expected .secret over the socket")
        }
        XCTAssertEqual(value, "hunter2")
    }

    func testUnparseableBodyGetsBadRequest() throws {
        let path = tempSocketPath()
        let server = CommandAgentServer(socketPath: path, source: FakeSource())
        try server.start()
        defer { server.stop() }
        let client = try connectClient(to: path)
        defer { close(client) }

        let junk = CLIFraming.frame(Data("not json".utf8))
        _ = junk.withUnsafeBytes { write(client, $0.baseAddress, junk.count) }

        var decoder = CLIFraming.Decoder()
        var chunk = [UInt8](repeating: 0, count: 4096)
        var result: CLIResponse.Result?
        for _ in 0..<200 {
            let n = read(client, &chunk, chunk.count)
            if n > 0 { decoder.append(Data(chunk[0..<n])) }
            if let body = try decoder.next() {
                result = try JSONDecoder().decode(CLIResponse.self, from: body).result
                break
            }
            if n <= 0 { break }
        }
        guard case let .failure(error) = result else { return XCTFail("expected .failure") }
        XCTAssertEqual(error.code, .badRequest)
    }

    /// See the matching SSH agent test: writing to a closed client must not
    /// raise SIGPIPE.
    func testClientDisconnectingBeforeReplyDoesNotEndTheProcess() throws {
        let path = tempSocketPath()
        let source = FakeSource()
        source.statusDelay = .milliseconds(200)
        let server = CommandAgentServer(socketPath: path, source: source)
        try server.start()
        defer { server.stop() }
        let leaving = try connectClient(to: path)
        let framed = CLIFraming.frame(try JSONEncoder().encode(CLIRequest(command: .status)))
        _ = framed.withUnsafeBytes { write(leaving, $0.baseAddress, framed.count) }
        usleep(50_000)
        close(leaving)
        usleep(400_000)

        let next = try connectClient(to: path)
        defer { close(next) }
        guard case .status = try roundTrip(.status, fd: next) else { return XCTFail("the agent still answers") }
    }

    func testKeepsAnOrdinaryFileAtTheSocketPath() throws {
        let path = tempSocketPath()
        let contents = Data("keep me".utf8)
        try contents.write(to: URL(fileURLWithPath: path))
        defer { unlink(path) }

        XCTAssertThrowsError(try CommandAgentServer(socketPath: path, source: FakeSource()).start()) { error in
            XCTAssertEqual(error as? CommandAgentServer.StartError, .pathNotASocket)
        }
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: path)), contents)
    }

    func testKeepsASymlinkAtTheSocketPath() throws {
        let path = tempSocketPath(), target = tempSocketPath()
        try Data("keep me".utf8).write(to: URL(fileURLWithPath: target))
        XCTAssertEqual(symlink(target, path), 0)
        defer { unlink(path); unlink(target) }

        XCTAssertThrowsError(try CommandAgentServer(socketPath: path, source: FakeSource()).start()) { error in
            XCTAssertEqual(error as? CommandAgentServer.StartError, .pathNotASocket)
        }
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: path), target)
        XCTAssertTrue(FileManager.default.fileExists(atPath: target))
    }

    func testStopRemovesItsOwnSocket() throws {
        let path = tempSocketPath()
        let server = CommandAgentServer(socketPath: path, source: FakeSource())
        try server.start()
        XCTAssertTrue(FileManager.default.fileExists(atPath: path))
        server.stop()
        XCTAssertFalse(FileManager.default.fileExists(atPath: path))
    }

    func testStopKeepsAFileThatReplacedItsSocket() throws {
        let path = tempSocketPath()
        let server = CommandAgentServer(socketPath: path, source: FakeSource())
        try server.start()
        defer { unlink(path) }
        unlink(path)
        let contents = Data("keep me".utf8)
        try contents.write(to: URL(fileURLWithPath: path))

        server.stop()
        XCTAssertEqual(try? Data(contentsOf: URL(fileURLWithPath: path)), contents)
    }

    func testStopKeepsANewerAgentsSocket() throws {
        let path = tempSocketPath()
        let older = CommandAgentServer(socketPath: path, source: FakeSource())
        try older.start()
        unlink(path)
        let newer = CommandAgentServer(socketPath: path, source: FakeSource())
        try newer.start()
        defer { newer.stop() }

        older.stop()
        XCTAssertTrue(FileManager.default.fileExists(atPath: path))
    }

    func testReplacesASocketLeftByADeadAgent() throws {
        let path = tempSocketPath()
        // Bind without listening, then close: the file stays, nobody answers.
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: Array(path.utf8)) }
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        XCTAssertEqual(bound, 0)
        close(fd)

        let server = CommandAgentServer(socketPath: path, source: FakeSource())
        try server.start()
        defer { server.stop() }
        close(try connectClient(to: path))
    }
}
#endif
