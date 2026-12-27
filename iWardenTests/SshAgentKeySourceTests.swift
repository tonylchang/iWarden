import CryptoKit
import Foundation
import WardenAPI
import WardenCrypto
import WardenSecurity
import WardenStore
import WardenVault
import XCTest
@testable import iWarden

/// Covers `VaultSshKeySource` — the vault-backed agent source — and the
/// `VaultSession` → material extraction, with a fake authenticator so the
/// key-matching, confirm-on-use, and lock behavior test without Touch ID.
/// (The socket and real biometrics are proven by the transport tests and the VM
/// handshake respectively.)
@MainActor
final class SshAgentKeySourceTests: XCTestCase {
    // A real unencrypted ed25519 OpenSSH key (from ssh-keygen; also used by the
    // WardenCrypto vector tests).
    private let ed25519PEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
    QyNTUxOQAAACBLFAe7jqFCa0Je98bkgF1Tx/w7C/KUhZWvbkxVZHv9ggAAAJgTDn7LEw5+
    ywAAAAtzc2gtZWQyNTUxOQAAACBLFAe7jqFCa0Je98bkgF1Tx/w7C/KUhZWvbkxVZHv9gg
    AAAEAlQQpsjEsfOL5U+qHGX7yYd8/MphoIgvnG/fgWnBRaL0sUB7uOoUJrQl73xuSAXVPH
    /DsL8pSFla9uTFVke/2CAAAAFGl3YXJkZW4tdGVzdC1lZDI1NTE5AQ==
    -----END OPENSSH PRIVATE KEY-----
    """

    private struct StubAuthenticator: SshSignAuthenticator {
        let approve: Bool
        func confirm(keyName: String) async -> Bool { approve }
    }

    /// Builds a session holding one personal SSH-key item, its public line and
    /// private key encrypted under the session user key (as the vault stores it).
    private func makeSession(store suppliedStore: VaultStore? = nil, name: String = "prod-key") throws -> (VaultSession, SshKey, VaultStore) {
        let store = try suppliedStore ?? VaultStore(inMemory: true)
        let userKey = try SymmetricCryptoKey.generate()
        let key = try SshKey(openSSHPrivateKey: ed25519PEM)
        func enc(_ s: String) throws -> String { try userKey.encrypt(Data(s.utf8)).serialized }

        let item = VaultItem(
            id: "ssh1", type: .sshKey, name: name, username: nil, uri: nil, notes: nil,
            encryptedPassword: nil, favorite: false, folderId: nil, revisionDate: nil,
            encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
            card: nil, identity: nil,
            sshKey: Cipher.SshKey(
                privateKey: try enc(ed25519PEM),
                publicKey: try enc(key.publicKeyAuthorizedLine + " prod-key"),
                keyFingerprint: try enc(key.fingerprintSHA256)
            ),
            fido2Credentials: nil, attachments: nil, collectionIds: nil, tags: []
        )
        let account = try store.installGeneratedVaultBinding(profileId: "p1", email: "t@example.com",
            environment: .bitwardenUS, key: userKey)
        let session = VaultSession(
            client: nil, accessToken: nil, profileId: "p1", userKey: userKey,
            email: "t@example.com", items: [item], folders: [], accountContext: account
        )
        return (session, key, store)
    }

    func testExtractsMaterialAndLists() async throws {
        let (session, key, store) = try makeSession()
        let material = session.sshAgentKeyMaterial()
        XCTAssertEqual(material.count, 1)
        XCTAssertEqual(material.first?.publicKeyBlob, key.publicKeyBlob)

        let source = VaultSshKeySource(store: store, authenticator: StubAuthenticator(approve: true))
        await source.setMaterial(material)
        let ids = await source.identities()
        XCTAssertEqual(ids.map(\.publicKeyBlob), [key.publicKeyBlob])
        // The wire comment must not be the vault item's name. Identity listing
        // is unauthenticated by protocol design, so any local process running
        // as the user can read it; names like "prod-key" would hand over the
        // user's SSH inventory and their labels for it.
        XCTAssertEqual(ids.first?.comment, "iWarden")
        XCTAssertNotEqual(ids.first?.comment, "prod-key")
        // The item name is still available locally, for the Touch ID prompt.
        XCTAssertEqual(material.first?.displayName, "prod-key")
    }

    func testSignsWhenApprovedAndVerifies() async throws {
        let (session, key, store) = try makeSession()
        let source = VaultSshKeySource(store: store, authenticator: StubAuthenticator(approve: true))
        await source.setMaterial(session.sshAgentKeyMaterial())

        let message = Data("agent-source transcript".utf8)
        let sigBlob = await source.sign(publicKeyBlob: key.publicKeyBlob, data: message, flags: 0)
        let sig = try XCTUnwrap(sigBlob)

        // Decode the SSH signature and verify under the public key.
        var reader = SshWire.Reader(sig)
        XCTAssertEqual(try reader.readStringUTF8(), "ssh-ed25519")
        let raw = try reader.readString()
        var pub = SshWire.Reader(key.publicKeyBlob)
        _ = try pub.readString()
        let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: try pub.readString())
        XCTAssertTrue(publicKey.isValidSignature(raw, for: message))
    }

    func testDeniedConfirmationRefusesToSign() async throws {
        let (session, key, store) = try makeSession()
        let source = VaultSshKeySource(store: store, authenticator: StubAuthenticator(approve: false))
        await source.setMaterial(session.sshAgentKeyMaterial())
        let sig = await source.sign(publicKeyBlob: key.publicKeyBlob, data: Data("x".utf8), flags: 0)
        XCTAssertNil(sig, "a declined confirmation must not produce a signature")
    }

    func testUnknownKeyIsRefused() async throws {
        let (session, _, store) = try makeSession()
        let source = VaultSshKeySource(store: store, authenticator: StubAuthenticator(approve: true))
        await source.setMaterial(session.sshAgentKeyMaterial())
        let sig = await source.sign(publicKeyBlob: Data([0, 1, 2]), data: Data("x".utf8), flags: 0)
        XCTAssertNil(sig)
    }

    func testLockedSourceListsNothingAndSignsNothing() async throws {
        let (session, key, store) = try makeSession()
        let source = VaultSshKeySource(store: store, authenticator: StubAuthenticator(approve: true))
        await source.setMaterial(session.sshAgentKeyMaterial())
        await source.clear()                                    // vault locked

        let ids = await source.identities()
        XCTAssertTrue(ids.isEmpty)
        let sig = await source.sign(publicKeyBlob: key.publicKeyBlob, data: Data("x".utf8), flags: 0)
        XCTAssertNil(sig)
    }

    private actor SuspendedAuthenticator: SshSignAuthenticator {
        private var pending: CheckedContinuation<Bool, Never>?

        func confirm(keyName: String) async -> Bool {
            await withCheckedContinuation { continuation in
                pending = continuation
            }
        }

        func waitForPrompt() async throws {
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            while pending == nil {
                if ContinuousClock.now >= deadline { throw NSError(domain: "iWardenTests.BarrierTimeout", code: 1) }
                await Task.yield()
            }
        }

        func finish(approved: Bool = true) {
            pending?.resume(returning: approved)
            pending = nil
        }
    }

    func testLockDuringAuthenticationRefusesSignatureEvenAfterSameKeyReturns() async throws {
        let (session, key, store) = try makeSession()
        let auth = SuspendedAuthenticator()
        let source = VaultSshKeySource(store: store, authenticator: auth)
        await source.setMaterial(session.sshAgentKeyMaterial())
        let request = Task { await source.sign(publicKeyBlob: key.publicKeyBlob, data: Data("x".utf8), flags: 0) }
        try await auth.waitForPrompt()
        await source.clear()
        await source.setMaterial(session.sshAgentKeyMaterial())
        await auth.finish()
        let signature = await request.value
        XCTAssertNil(signature, "reloading the same key must not revive an old authorization")
    }

    func testSynchronousSessionRevocationBlocksAnInFlightSignature() async throws {
        let (session, key, store) = try makeSession()
        let auth = SuspendedAuthenticator()
        let source = VaultSshKeySource(store: store, authenticator: auth)
        await source.setMaterial(session.sshAgentKeyMaterial())
        let request = Task { await source.sign(publicKeyBlob: key.publicKeyBlob, data: Data("x".utf8), flags: 0) }
        try await auth.waitForPrompt()
        session.authorization.revoke() // before the source actor processes any clear
        await auth.finish()
        let signature = await request.value
        XCTAssertNil(signature)
        let identities = await source.identities()
        XCTAssertTrue(identities.isEmpty)
    }

    func testSupersededQueuedUpdateCannotRestoreKeys() async throws {
        let (session, _, store) = try makeSession()
        let source = VaultSshKeySource(store: store, authenticator: StubAuthenticator(approve: true))
        let obsolete = SessionAuthorization()
        obsolete.revoke()
        await source.clear()
        await source.setMaterial(session.sshAgentKeyMaterial(), authorization: obsolete)
        let identities = await source.identities()
        XCTAssertTrue(identities.isEmpty)
    }

    func testCancelledSignatureRequestDoesNotSignAfterAuthentication() async throws {
        let (session, key, store) = try makeSession()
        let auth = SuspendedAuthenticator()
        let source = VaultSshKeySource(store: store, authenticator: auth)
        await source.setMaterial(session.sshAgentKeyMaterial())
        let request = Task { await source.sign(publicKeyBlob: key.publicKeyBlob, data: Data("x".utf8), flags: 0) }
        try await auth.waitForPrompt()
        request.cancel()
        await auth.finish()
        let signature = await request.value
        XCTAssertNil(signature)
    }

    func testApprovalCannotSignDuringExclusiveAccessOrAfterTheAccountKeyChanges() async throws {
        let directory = FileManager.default.temporaryDirectory.appending(path: "ssh-release-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        for replaceKey in [false, true] {
            let url = directory.appending(path: "vault-\(replaceKey).store")
            let store = try VaultStore(directURL: url)
            let (session, key, _) = try makeSession(store: store)
            let auth = SuspendedAuthenticator()
            let source = VaultSshKeySource(store: store, authenticator: auth)
            await source.setMaterial(session.sshAgentKeyMaterial())
            let request = Task { await source.sign(publicKeyBlob: key.publicKeyBlob, data: Data("generated ssh approval".utf8), flags: 0) }
            defer { request.cancel() }
            try await auth.waitForPrompt()
            let security = try await ProcessFileLock.acquire(at: XCTUnwrap(store.accountSecurityLockURL), timeout: .zero)
            defer { security.release() }
            if replaceKey {
                let replacement = try VaultStore(directURL: url)
                _ = try replacement.installGeneratedVaultBinding(profileId: "p1", email: session.email,
                    environment: .bitwardenUS, key: SymmetricCryptoKey.generate())
                security.release()
            }
            await auth.finish()
            let signature = await request.value
            XCTAssertNil(signature, "A pending approval cannot sign. replaceKey = \(replaceKey)")
        }
    }

    func testOrgSshKeysAreNotServed() throws {
        var (session, _, _) = try makeSession()
        // Re-tag the item as org-owned; org SSH keys aren't served by the agent.
        let orgItem = VaultItem(
            id: session.items[0].id, type: .sshKey, name: session.items[0].name,
            username: nil, uri: nil, notes: nil, encryptedPassword: nil, favorite: false,
            folderId: nil, revisionDate: nil, encryptedTotp: nil, firstURIMatch: nil,
            extraEncryptedURIs: [], passwordHistory: nil, customFields: nil, reprompt: nil,
            organizationId: "org-1", card: nil, identity: nil, sshKey: session.items[0].sshKey,
            fido2Credentials: nil, attachments: nil, collectionIds: ["c1"], tags: []
        )
        session.allItems = [orgItem]
        XCTAssertTrue(session.sshAgentKeyMaterial().isEmpty)
    }

    func testAuthorizedLineParsing() {
        let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEsUB7uOoUJrQl73xuSAXVPH/DsL8pSFla9uTFVke/2C comment here"
        let blob = VaultSshKeySource.publicKeyBlob(fromAuthorizedLine: line)
        XCTAssertNotNil(blob)
        XCTAssertNil(VaultSshKeySource.publicKeyBlob(fromAuthorizedLine: "garbage"))
    }
}
