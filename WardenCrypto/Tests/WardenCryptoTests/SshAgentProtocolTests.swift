import CryptoKit
import Foundation
import XCTest
@testable import WardenCrypto

/// Covers the SSH agent protocol core: list + sign are honored, everything else
/// is refused, and malformed input fails closed. The security invariants that
/// live here (read+sign only, locked ⇒ nothing, hostile-input safe) are the
/// reason this is a pure, exhaustively-tested layer separate from the socket.
final class SshAgentProtocolTests: XCTestCase {
    /// A configurable in-memory source.
    private final class FakeSource: SshAgentKeySource, @unchecked Sendable {
        var keys: [SshAgentIdentity]
        var signer: (@Sendable (Data, Data, UInt32) -> Data?)?
        private(set) var signCalls: [(blob: Data, data: Data, flags: UInt32)] = []

        init(keys: [SshAgentIdentity] = [], signer: (@Sendable (Data, Data, UInt32) -> Data?)? = nil) {
            self.keys = keys
            self.signer = signer
        }
        func identities() async -> [SshAgentIdentity] { keys }
        func sign(publicKeyBlob: Data, data: Data, flags: UInt32) async -> Data? {
            signCalls.append((publicKeyBlob, data, flags))
            return signer?(publicKeyBlob, data, flags)
        }
    }

    // Message numbers, mirrored so the test is independent of the enum's internals.
    private let requestIdentities: UInt8 = 11
    private let signRequest: UInt8 = 13
    private let failure: UInt8 = 5
    private let identitiesAnswer: UInt8 = 12
    private let signResponse: UInt8 = 14

    // MARK: REQUEST_IDENTITIES

    func testListsIdentities() async throws {
        let a = SshAgentIdentity(publicKeyBlob: Data([1, 2, 3]), comment: "key-a")
        let b = SshAgentIdentity(publicKeyBlob: Data([4, 5]), comment: "key-b")
        let source = FakeSource(keys: [a, b])

        let response = await SshAgentProtocol.respond(toBody: Data([requestIdentities]), source: source)

        var reader = SshWire.Reader(Data(response.dropFirst()))
        XCTAssertEqual(response.first, identitiesAnswer)
        XCTAssertEqual(try reader.readUInt32(), 2)
        XCTAssertEqual(try reader.readString(), a.publicKeyBlob)
        XCTAssertEqual(try reader.readStringUTF8(), "key-a")
        XCTAssertEqual(try reader.readString(), b.publicKeyBlob)
        XCTAssertEqual(try reader.readStringUTF8(), "key-b")
        XCTAssertTrue(reader.isAtEnd)
    }

    /// Locked vault: the source returns no keys, and the answer is a well-formed
    /// zero-count list (not a failure).
    func testLockedListsNothing() async {
        let source = FakeSource(keys: [])
        let response = await SshAgentProtocol.respond(toBody: Data([requestIdentities]), source: source)
        XCTAssertEqual(Array(response), [identitiesAnswer, 0, 0, 0, 0])
    }

    // MARK: SIGN_REQUEST

    func testSignDelegatesAndWraps() async throws {
        let blob = Data([0xAA, 0xBB])
        let toSign = Data("challenge".utf8)
        let sigBlob = Data("SSH-SIG-BLOB".utf8)
        let source = FakeSource(signer: { keyBlob, data, _ in
            (keyBlob == blob && data == toSign) ? sigBlob : nil
        })

        var body = Data([signRequest])
        body += SshWire.string(blob)
        body += SshWire.string(toSign)
        body += SshWire.uint32(0)

        let response = await SshAgentProtocol.respond(toBody: body, source: source)

        XCTAssertEqual(response.first, signResponse)
        var reader = SshWire.Reader(Data(response.dropFirst()))
        XCTAssertEqual(try reader.readString(), sigBlob)
        XCTAssertEqual(source.signCalls.count, 1)
        XCTAssertEqual(source.signCalls.first?.data, toSign)
    }

    /// Source declines (unknown key / user refused / locked) ⇒ FAILURE.
    func testSignRefusedIsFailure() async {
        let source = FakeSource(signer: { _, _, _ in nil })
        var body = Data([signRequest])
        body += SshWire.string(Data([1]))
        body += SshWire.string(Data([2]))
        body += SshWire.uint32(0)
        let response = await SshAgentProtocol.respond(toBody: body, source: source)
        XCTAssertEqual(Array(response), [failure])
    }

    /// A truncated sign request (missing the flags word) fails closed, and the
    /// source is never asked to sign.
    func testTruncatedSignRequestFailsClosed() async {
        let source = FakeSource(signer: { _, _, _ in Data([9]) })
        var body = Data([signRequest])
        body += SshWire.string(Data([1, 2, 3]))                 // key blob only; no data/flags
        let response = await SshAgentProtocol.respond(toBody: body, source: source)
        XCTAssertEqual(Array(response), [failure])
        XCTAssertTrue(source.signCalls.isEmpty)
    }

    // MARK: Refused operations

    func testMutatingAndUnknownMessagesAreRefused() async {
        // ADD_IDENTITY 17, REMOVE_IDENTITY 18, REMOVE_ALL 19, LOCK 22, UNLOCK 23,
        // ADD_ID_CONSTRAINED 25, extension 27, and an unknown number.
        for type: UInt8 in [17, 18, 19, 22, 23, 25, 27, 200] {
            let response = await SshAgentProtocol.respond(toBody: Data([type, 0, 0, 0, 0]), source: FakeSource())
            XCTAssertEqual(Array(response), [failure], "type \(type) should be refused")
        }
    }

    func testEmptyBodyIsFailure() async {
        let response = await SshAgentProtocol.respond(toBody: Data(), source: FakeSource())
        XCTAssertEqual(Array(response), [failure])
    }

    // MARK: End-to-end with a real key

    /// A source backed by a real Ed25519 SshKey: the agent lists its public
    /// blob, and a sign request returns a signature that verifies under that
    /// key — tying the protocol to real signing, not just a stub.
    func testEndToEndWithRealEd25519Key() async throws {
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
        let identity = SshAgentIdentity(publicKeyBlob: key.publicKeyBlob, comment: "prod")
        let source = FakeSource(keys: [identity], signer: { blob, data, _ in
            blob == key.publicKeyBlob ? try? key.signature(over: data) : nil
        })

        // List
        let list = await SshAgentProtocol.respond(toBody: Data([requestIdentities]), source: source)
        var lr = SshWire.Reader(Data(list.dropFirst()))
        XCTAssertEqual(try lr.readUInt32(), 1)
        XCTAssertEqual(try lr.readString(), key.publicKeyBlob)

        // Sign, then verify the wrapped SSH signature with the public key.
        let message = Data("real transcript".utf8)
        var body = Data([signRequest])
        body += SshWire.string(key.publicKeyBlob)
        body += SshWire.string(message)
        body += SshWire.uint32(0)
        let signResp = await SshAgentProtocol.respond(toBody: body, source: source)
        XCTAssertEqual(signResp.first, signResponse)

        var sr = SshWire.Reader(Data(signResp.dropFirst()))
        var sigBlob = SshWire.Reader(try sr.readString())
        XCTAssertEqual(try sigBlob.readStringUTF8(), "ssh-ed25519")
        let rawSig = try sigBlob.readString()

        var pub = SshWire.Reader(key.publicKeyBlob)
        _ = try pub.readString()
        let pubBytes = try pub.readString()
        let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: pubBytes)
        XCTAssertTrue(publicKey.isValidSignature(rawSig, for: message))
    }
}
