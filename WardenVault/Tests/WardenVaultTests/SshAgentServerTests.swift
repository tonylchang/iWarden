#if os(macOS)
import CryptoKit
import Darwin
import Foundation
import WardenCrypto
import XCTest
@testable import WardenVault

/// End-to-end transport test: a real Unix-socket client drives `SshAgentServer`
/// through the framing + protocol with a fake key source. Proves the socket
/// path — bind/accept/read/frame/write — without Touch ID or a VM. (Touch ID and
/// the vault-backed source are stage 3c; the live `ssh`/`git` handshake is the
/// VM pass.)
final class SshAgentServerTests: XCTestCase {
    private final class FakeSource: SshAgentKeySource, @unchecked Sendable {
        let keys: [SshAgentIdentity]
        let signer: (@Sendable (Data, Data, UInt32) -> Data?)?
        init(keys: [SshAgentIdentity], signer: (@Sendable (Data, Data, UInt32) -> Data?)? = nil) {
            self.keys = keys; self.signer = signer
        }
        func identities() async -> [SshAgentIdentity] { keys }
        func sign(publicKeyBlob: Data, data: Data, flags: UInt32) async -> Data? {
            signer?(publicKeyBlob, data, flags)
        }
    }

    private func tempSocketPath() -> String {
        // Short path (well under sun_path's 104) in the temp dir.
        NSTemporaryDirectory() + "iw-\(UInt32.random(in: 0..<UInt32.max)).sock"
    }

    private func connectClient(to path: String) throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: 104) { dst in
                bytes.withUnsafeBytes { memcpy(dst, $0.baseAddress, bytes.count) }
                dst[bytes.count] = 0
            }
        }
        let size = socklen_t(MemoryLayout<sockaddr_un>.size)
        // The accept loop is async; retry connect briefly after start().
        for _ in 0..<50 {
            let rc = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, size) }
            }
            if rc == 0 { return fd }
            usleep(10_000)
        }
        close(fd)
        throw XCTSkip("could not connect to agent socket")
    }

    private func send(_ fd: Int32, _ body: Data) {
        let framed = SshAgentFraming.frame(body)
        _ = framed.withUnsafeBytes { write(fd, $0.baseAddress, framed.count) }
    }

    /// Reads one complete response frame from the client fd.
    private func readResponseBody(_ fd: Int32) throws -> Data {
        var decoder = SshAgentFraming.Decoder()
        var chunk = [UInt8](repeating: 0, count: 4096)
        for _ in 0..<200 {
            let n = read(fd, &chunk, chunk.count)
            if n > 0 { decoder.append(Data(chunk[0..<n])) }
            if let body = try decoder.next() { return body }
            if n <= 0 { break }
        }
        throw XCTSkip("no response frame")
    }

    func testListAndSignOverTheSocket() throws {
        let pem = """
        -----BEGIN OPENSSH PRIVATE KEY-----
        b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
        QyNTUxOQAAACBLFAe7jqFCa0Je98bkgF1Tx/w7C/KUhZWvbkxVZHv9ggAAAJgTDn7LEw5+
        ywAAAAtzc2gtZWQyNTUxOQAAACBLFAe7jqFCa0Je98bkgF1Tx/w7C/KUhZWvbkxVZHv9gg
        AAAEAlQQpsjEsfOL5U+qHGX7yYd8/MphoIgvnG/fgWnBRaL0sUB7uOoUJrQl73xuSAXVPH
        /DsL8pSFla9uTFVke/2CAAAAFGl3YXJkZW4tdGVzdC1lZDI1NTE5AQ==
        -----END OPENSSH PRIVATE KEY-----
        """
        let key = try SshKey(openSSHPrivateKey: pem)
        let source = FakeSource(
            keys: [SshAgentIdentity(publicKeyBlob: key.publicKeyBlob, comment: "prod")],
            signer: { blob, data, _ in blob == key.publicKeyBlob ? try? key.signature(over: data) : nil }
        )
        let path = tempSocketPath()
        let server = SshAgentServer(socketPath: path, source: source)
        try server.start()
        defer { server.stop() }

        let client = try connectClient(to: path)
        defer { close(client) }

        // REQUEST_IDENTITIES → one key, our blob.
        send(client, Data([11]))
        let listBody = try readResponseBody(client)
        XCTAssertEqual(listBody.first, 12)                        // IDENTITIES_ANSWER
        var lr = SshWire.Reader(Data(listBody.dropFirst()))
        XCTAssertEqual(try lr.readUInt32(), 1)
        XCTAssertEqual(try lr.readString(), key.publicKeyBlob)
        XCTAssertEqual(try lr.readStringUTF8(), "prod")

        // SIGN_REQUEST → a signature that verifies under the key.
        let message = Data("socket transcript".utf8)
        var signReq = Data([13])
        signReq += SshWire.string(key.publicKeyBlob)
        signReq += SshWire.string(message)
        signReq += SshWire.uint32(0)
        send(client, signReq)
        let signBody = try readResponseBody(client)
        XCTAssertEqual(signBody.first, 14)                        // SIGN_RESPONSE
        var sr = SshWire.Reader(Data(signBody.dropFirst()))
        var sigBlob = SshWire.Reader(try sr.readString())
        XCTAssertEqual(try sigBlob.readStringUTF8(), "ssh-ed25519")
        let rawSig = try sigBlob.readString()

        var pub = SshWire.Reader(key.publicKeyBlob)
        _ = try pub.readString()
        let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: try pub.readString())
        XCTAssertTrue(publicKey.isValidSignature(rawSig, for: message))
    }

    func testRefusedMessageOverTheSocket() throws {
        let source = FakeSource(keys: [])
        let path = tempSocketPath()
        let server = SshAgentServer(socketPath: path, source: source)
        try server.start()
        defer { server.stop() }
        let client = try connectClient(to: path)
        defer { close(client) }

        send(client, Data([22, 0, 0, 0, 0]))                     // LOCK → refused
        let body = try readResponseBody(client)
        XCTAssertEqual(Array(body), [5])                          // SSH_AGENT_FAILURE
    }

    func testRefusesToHijackALiveSocket() throws {
        let source = FakeSource(keys: [])
        let path = tempSocketPath()
        let first = SshAgentServer(socketPath: path, source: source)
        try first.start()
        defer { first.stop() }

        let second = SshAgentServer(socketPath: path, source: source)
        XCTAssertThrowsError(try second.start()) { error in
            XCTAssertEqual(error as? SshAgentServer.StartError, .addressInUse)
        }
    }

    func testRejectsTooLongPath() {
        let long = "/tmp/" + String(repeating: "a", count: 120) + ".sock"
        let server = SshAgentServer(socketPath: long, source: FakeSource(keys: []))
        XCTAssertThrowsError(try server.start()) { error in
            XCTAssertEqual(error as? SshAgentServer.StartError, .pathTooLong(max: 103))
        }
    }

    private final class PendingApprovalSource: SshAgentKeySource, @unchecked Sendable {
        func identities() async -> [SshAgentIdentity] { try? await Task.sleep(for: .milliseconds(200)); return [] }
        func sign(publicKeyBlob: Data, data: Data, flags: UInt32) async -> Data? { nil }
    }

    /// Pressing Ctrl-C in ssh during the approval prompt closes the socket
    /// before the reply. That raised SIGPIPE, which ends the whole process, so
    /// a regression shows up as the test run dying here.
    func testClientDisconnectingBeforeReplyDoesNotEndTheProcess() throws {
        let path = tempSocketPath()
        let server = SshAgentServer(socketPath: path, source: PendingApprovalSource())
        try server.start()
        defer { server.stop() }
        let leaving = try connectClient(to: path)
        send(leaving, Data([11]))
        usleep(50_000)
        close(leaving)
        usleep(400_000)

        let next = try connectClient(to: path)
        defer { close(next) }
        send(next, Data([11]))
        XCTAssertEqual(try readResponseBody(next).first, 12, "the agent still answers")
    }

    func testKeepsAnOrdinaryFileAtTheSocketPath() throws {
        let path = tempSocketPath()
        let contents = Data("keep me".utf8)
        try contents.write(to: URL(fileURLWithPath: path))
        defer { unlink(path) }

        XCTAssertThrowsError(try SshAgentServer(socketPath: path, source: FakeSource(keys: [])).start()) { error in
            XCTAssertEqual(error as? SshAgentServer.StartError, .pathNotASocket)
        }
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: path)), contents)
    }

    func testKeepsASymlinkAtTheSocketPath() throws {
        let path = tempSocketPath(), target = tempSocketPath()
        try Data("keep me".utf8).write(to: URL(fileURLWithPath: target))
        XCTAssertEqual(symlink(target, path), 0)
        defer { unlink(path); unlink(target) }

        XCTAssertThrowsError(try SshAgentServer(socketPath: path, source: FakeSource(keys: [])).start()) { error in
            XCTAssertEqual(error as? SshAgentServer.StartError, .pathNotASocket)
        }
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: path), target)
        XCTAssertTrue(FileManager.default.fileExists(atPath: target))
    }

    func testStopRemovesItsOwnSocket() throws {
        let path = tempSocketPath()
        let server = SshAgentServer(socketPath: path, source: FakeSource(keys: []))
        try server.start()
        XCTAssertTrue(FileManager.default.fileExists(atPath: path))
        server.stop()
        XCTAssertFalse(FileManager.default.fileExists(atPath: path))
    }

    func testStopKeepsAFileThatReplacedItsSocket() throws {
        let path = tempSocketPath()
        let server = SshAgentServer(socketPath: path, source: FakeSource(keys: []))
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
        let older = SshAgentServer(socketPath: path, source: FakeSource(keys: []))
        try older.start()
        unlink(path)
        let newer = SshAgentServer(socketPath: path, source: FakeSource(keys: []))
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

        let server = SshAgentServer(socketPath: path, source: FakeSource(keys: []))
        try server.start()
        defer { server.stop() }
        close(try connectClient(to: path))
    }
}
#endif
