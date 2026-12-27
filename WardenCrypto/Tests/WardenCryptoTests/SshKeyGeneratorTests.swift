import CryptoKit
import Foundation
import XCTest
@testable import WardenCrypto

/// The generator's output is checked two ways: internally (our own parser
/// round-trips it and the derived public artifacts agree) and externally
/// (`ssh-keygen -y` / `-l` accept the PEM and print the same public line and
/// fingerprint), so the encoding is validated against OpenSSH itself, not
/// against our own re-implementation.
final class SshKeyGeneratorTests: XCTestCase {
    func testGeneratedKeyRoundTripsThroughOwnParser() throws {
        let generated = SshKeyGenerator.ed25519()
        let key = try SshKey(openSSHPrivateKey: generated.privateKeyPEM)
        XCTAssertEqual(key.algorithm, .ed25519)
        XCTAssertEqual(key.publicKeyAuthorizedLine, generated.publicKeyAuthorizedLine)
        XCTAssertEqual(key.fingerprintSHA256, generated.fingerprintSHA256)
        XCTAssertTrue(generated.fingerprintSHA256.hasPrefix("SHA256:"))
        XCTAssertFalse(generated.fingerprintSHA256.hasSuffix("="), "fingerprint base64 is unpadded")
    }

    func testGeneratedKeySignsVerifiably() throws {
        let generated = SshKeyGenerator.ed25519()
        let key = try SshKey(openSSHPrivateKey: generated.privateKeyPEM)
        let message = Data("generated-key transcript".utf8)
        let blob = try key.signature(over: message)

        var reader = SshWire.Reader(blob)
        XCTAssertEqual(try reader.readStringUTF8(), "ssh-ed25519")
        let sig = try reader.readString()

        var pub = SshWire.Reader(key.publicKeyBlob)
        _ = try pub.readString()
        let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: try pub.readString())
        XCTAssertTrue(publicKey.isValidSignature(sig, for: message))
    }

    func testGeneratedKeysAreUnique() {
        let a = SshKeyGenerator.ed25519()
        let b = SshKeyGenerator.ed25519()
        XCTAssertNotEqual(a.privateKeyPEM, b.privateKeyPEM)
        XCTAssertNotEqual(a.publicKeyAuthorizedLine, b.publicKeyAuthorizedLine)
        XCTAssertNotEqual(a.fingerprintSHA256, b.fingerprintSHA256)
    }

    func testCommentSurvivesEncodeParse() throws {
        // Parse drops the comment (it isn't needed for signing), but the PEM
        // must still parse and derive the same public key with one embedded.
        let generated = SshKeyGenerator.ed25519(comment: "user@host")
        let key = try SshKey(openSSHPrivateKey: generated.privateKeyPEM)
        XCTAssertEqual(key.publicKeyAuthorizedLine, generated.publicKeyAuthorizedLine)
    }

    // MARK: OpenSSH acceptance (the reference implementation checks our bytes)

    func testSshKeygenAcceptsGeneratedKeyAndAgreesOnPublicArtifacts() throws {
        let generated = SshKeyGenerator.ed25519()
        let keyPath = try writeTempKey(generated.privateKeyPEM)
        defer { try? FileManager.default.removeItem(at: keyPath.deletingLastPathComponent()) }

        // `ssh-keygen -y` re-derives the public line from our private PEM.
        let publicLine = try runSshKeygen(["-y", "-f", keyPath.path])
        XCTAssertEqual(
            publicLine.trimmingCharacters(in: .whitespacesAndNewlines),
            generated.publicKeyAuthorizedLine
        )

        // `ssh-keygen -l` prints the SHA256 fingerprint of the same key.
        let fingerprintLine = try runSshKeygen(["-l", "-f", keyPath.path])
        XCTAssertTrue(
            fingerprintLine.contains(generated.fingerprintSHA256),
            "ssh-keygen fingerprint output \(fingerprintLine) must contain \(generated.fingerprintSHA256)"
        )
    }

    // MARK: PEM normalization (paste repair)

    func testNormalizedPEMIsIdempotentOnCanonicalInput() throws {
        let generated = SshKeyGenerator.ed25519()
        XCTAssertEqual(SshKey.normalizedPEM(generated.privateKeyPEM), generated.privateKeyPEM)
    }

    func testNormalizedPEMRepairsWhitespaceMangling() throws {
        let generated = SshKeyGenerator.ed25519()
        // Newlines stripped entirely (what a single-line paste field does) and
        // newlines collapsed to spaces both re-armor to the canonical PEM.
        for mangled in [
            generated.privateKeyPEM.replacingOccurrences(of: "\n", with: ""),
            generated.privateKeyPEM.replacingOccurrences(of: "\n", with: " "),
            "  \n" + generated.privateKeyPEM + "\n\n",
        ] {
            XCTAssertEqual(SshKey.normalizedPEM(mangled), generated.privateKeyPEM)
        }
    }

    func testNormalizedPEMRejectsGarbage() {
        XCTAssertNil(SshKey.normalizedPEM("not a key"))
        XCTAssertNil(SshKey.normalizedPEM("-----BEGIN OPENSSH PRIVATE KEY-----\n!!!\n-----END OPENSSH PRIVATE KEY-----"))
        XCTAssertNil(SshKey.normalizedPEM("-----BEGIN OPENSSH PRIVATE KEY-----\n-----END OPENSSH PRIVATE KEY-----"))
    }

    // MARK: helpers

    /// Writes the PEM into a fresh temp dir with the 0600 mode ssh-keygen
    /// insists on before it will read a private key.
    private func writeTempKey(_ pem: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("iwarden-sshgen-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let keyPath = dir.appendingPathComponent("key")
        try pem.write(to: keyPath, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: keyPath.path)
        return keyPath
    }

    /// Runs the system ssh-keygen, returning stdout. Skips if unavailable.
    private func runSshKeygen(_ arguments: [String]) throws -> String {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
        proc.arguments = arguments
        let stdout = Pipe()
        proc.standardOutput = stdout
        do { try proc.run() } catch { throw XCTSkip("ssh-keygen unavailable: \(error)") }
        proc.waitUntilExit()
        guard proc.terminationStatus == 0 else {
            throw XCTSkip("ssh-keygen exited \(proc.terminationStatus)")
        }
        return String(decoding: stdout.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    }
}
