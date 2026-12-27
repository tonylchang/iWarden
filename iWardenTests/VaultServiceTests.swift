import Synchronization
import WardenAPI
import WardenCrypto
import WardenStore
import WardenVault
import XCTest
@testable import iWarden

@MainActor
final class VaultServiceTests: XCTestCase {
    private func makeSession() throws -> VaultSession {
        VaultSession(
            client: nil,
            accessToken: nil,
            profileId: "p1",
            userKey: try SymmetricCryptoKey.generate(),
            email: "test@example.com",
            items: [],
            folders: []
        )
    }

    func testCustomFieldsEncryptEditablePreserveOpaqueAndDropBlank() throws {
        let session = try makeSession()
        var draft = ItemDraft()
        draft.name = "Item"
        draft.customFields = [
            .init(kind: .text, name: "plain", value: "visible"),
            .init(kind: .hidden, name: "secret", value: "s3cret"),
            .preservedField(CustomField(type: 2, name: "2.b|b|b", value: "2.c|c|c")),
            .init(kind: .text), // blank row the user never filled in
        ]

        let request = try VaultService().makeWriteRequest(
            draft: draft, name: "Item", original: nil, session: session
        )
        let fields = try XCTUnwrap(request.fields)
        XCTAssertEqual(fields.count, 3, "blank rows must be dropped")

        XCTAssertEqual(fields[0].type, 0)
        XCTAssertEqual(session.decryptField(fields[0].name), "plain")
        XCTAssertEqual(session.decryptField(fields[0].value), "visible")
        // Values must be ciphertext on the wire, not plaintext.
        XCTAssertNotEqual(fields[0].value, "visible")

        XCTAssertEqual(fields[1].type, 1)
        XCTAssertEqual(session.decryptField(fields[1].name), "secret")
        XCTAssertEqual(session.decryptField(fields[1].value), "s3cret")

        // The preserved boolean echoes its original ciphertext untouched.
        XCTAssertEqual(fields[2].type, 2)
        XCTAssertEqual(fields[2].name, "2.b|b|b")
        XCTAssertEqual(fields[2].value, "2.c|c|c")
    }

    func testMultipleURIsEncryptWithMatchTypesPreserveAndDropBlank() throws {
        let session = try makeSession()
        var draft = ItemDraft()
        draft.name = "Login"
        draft.type = .login
        draft.uris = [
            .init(uri: "https://example.com", match: nil),
            .init(uri: "https://app.example.com", match: .host),
            .preserved(CipherWriteRequest.UriWrite(uri: "2.x|x|x", match: 4)),
            .init(uri: "   ", match: nil), // blank, dropped
        ]

        let request = try VaultService().makeWriteRequest(
            draft: draft, name: "Login", original: nil, session: session
        )
        let uris = try XCTUnwrap(request.login?.uris)
        XCTAssertEqual(uris.count, 3, "blank URIs must be dropped")

        XCTAssertNil(uris[0].match) // default
        XCTAssertEqual(session.decryptField(uris[0].uri), "https://example.com")
        XCTAssertNotEqual(uris[0].uri, "https://example.com") // ciphertext

        XCTAssertEqual(uris[1].match, 1) // host
        XCTAssertEqual(session.decryptField(uris[1].uri), "https://app.example.com")

        // The undecryptable URI echoes verbatim.
        XCTAssertEqual(uris[2].uri, "2.x|x|x")
        XCTAssertEqual(uris[2].match, 4)
    }

    func testRepromptFlagWritesThrough() throws {
        let session = try makeSession()
        var draft = ItemDraft()
        draft.name = "Secret"
        draft.reprompt = true
        let on = try VaultService().makeWriteRequest(draft: draft, name: "Secret", original: nil, session: session)
        XCTAssertEqual(on.reprompt, 1)

        draft.reprompt = false
        let off = try VaultService().makeWriteRequest(draft: draft, name: "Secret", original: nil, session: session)
        XCTAssertEqual(off.reprompt, 0)
    }

    func testDraftLoadsAllURIsAndRepromptFlag() throws {
        let session = try makeSession()
        func enc(_ value: String) throws -> String {
            try session.userKey.encrypt(Data(value.utf8)).serialized
        }
        let item = VaultItem(
            id: "i1", type: .login, name: "Login",
            username: nil, uri: "https://example.com", notes: nil,
            encryptedPassword: nil, favorite: false, folderId: nil, revisionDate: nil,
            encryptedTotp: nil, firstURIMatch: 0,
            extraEncryptedURIs: [
                .init(uri: try enc("https://second.example.com"), match: 1),
                .init(uri: "2.bad|bad|bad", match: 4), // won't decrypt → preserved
            ],
            passwordHistory: nil, customFields: nil,
            reprompt: 1, organizationId: nil, card: nil, identity: nil,
            fido2Credentials: nil, attachments: nil, collectionIds: nil, tags: []
        )
        let draft = ItemDraft.from(item, session: session)
        XCTAssertTrue(draft.reprompt)
        XCTAssertEqual(draft.uris.count, 3)
        XCTAssertEqual(draft.uris[0].uri, "https://example.com")
        XCTAssertEqual(draft.uris[1].uri, "https://second.example.com")
        XCTAssertEqual(draft.uris[1].match, .host)
        XCTAssertNotNil(draft.uris[2].preserved, "an undecryptable URI is preserved")
    }

    /// A login with passkeys, used by the fido2Override cases below.
    private func loginWithPasskeys(_ passkeys: [Fido2Credential]) -> VaultItem {
        VaultItem(
            id: "i1", type: .login, name: "Example", username: nil, uri: nil, notes: nil,
            encryptedPassword: nil, favorite: false, folderId: nil, revisionDate: nil,
            encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
            card: nil, identity: nil, fido2Credentials: passkeys, attachments: nil, collectionIds: nil, tags: []
        )
    }

    func testNoFido2OverrideEchoesOriginalPasskeys() throws {
        let session = try makeSession()
        let original = loginWithPasskeys([
            Fido2Credential(credentialId: "c1", rpId: "a"),
            Fido2Credential(credentialId: "c2", rpId: "b"),
        ])
        let request = try VaultService().makeWriteRequest(
            draft: ItemDraft.from(original, session: session),
            name: "Example", original: original, session: session
        )
        // A plain edit must never drop a login's passkeys.
        XCTAssertEqual(request.login?.fido2Credentials?.map(\.credentialId), ["c1", "c2"])
    }

    func testFido2OverrideRemovesOnePasskey() throws {
        let session = try makeSession()
        let keep = Fido2Credential(credentialId: "c1", rpId: "a")
        let remove = Fido2Credential(credentialId: "c2", rpId: "b")
        let original = loginWithPasskeys([keep, remove])

        // Mirrors deletePasskey: filter out the target, override the write.
        let remaining = (original.fido2Credentials ?? []).filter { $0.credentialId != remove.credentialId }
        let request = try VaultService().makeWriteRequest(
            draft: ItemDraft.from(original, session: session),
            name: "Example", original: original, session: session, fido2Override: remaining
        )
        XCTAssertEqual(request.login?.fido2Credentials?.map(\.credentialId), ["c1"])
    }

    /// Deletes one of two passkeys of different kinds and checks what is sent.
    func testDeletingAPasskeyKeepsTheOtherAlgorithm() async throws {
        let store = try VaultStore(inMemory: true)
        let userKey = try SymmetricCryptoKey.generate()
        let environment = try ServerEnvironment.selfHosted(validating: "http://127.0.0.1:8888")
        let binding = try store.installGeneratedVaultBinding(
            profileId: "p1", email: "test@example.com", environment: environment, key: userKey)
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [RecordingURLProtocol.self]
        let session = VaultSession(
            client: WardenClient(environment: environment, session: URLSession(configuration: configuration)),
            accessToken: "access", profileId: "p1", userKey: userKey, email: "test@example.com",
            items: [], folders: [], accountContext: binding
        )
        func passkey(_ id: String, _ algorithm: String, _ curve: String) throws -> Fido2Credential {
            func enc(_ value: String) throws -> String { try userKey.encrypt(Data(value.utf8)).serialized }
            return Fido2Credential(credentialId: try enc(id), keyType: try enc("public-key"),
                keyAlgorithm: try enc(algorithm), keyCurve: try enc(curve), keyValue: try enc("key-\(id)"),
                rpId: try enc("example.com"))
        }
        let p256 = try passkey("c1", "ECDSA", "P-256"), ed25519 = try passkey("c2", "EdDSA", "Ed25519")
        let item = loginWithPasskeys([p256, ed25519])

        for (removed, kept) in [(p256, ed25519), (ed25519, p256)] {
            RecordingURLProtocol.body.withLock { $0 = nil }
            try await VaultService(store: store).deletePasskey(removed, from: item, session: session)

            let body = try XCTUnwrap(RecordingURLProtocol.body.withLock { $0 })
            let sent = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
            let login = try XCTUnwrap(sent["login"] as? [String: Any])
            let credentials = try XCTUnwrap(login["fido2Credentials"] as? [[String: Any]])
            XCTAssertEqual(credentials.count, 1)
            XCTAssertEqual(credentials.first?["credentialId"] as? String, kept.credentialId)
            XCTAssertEqual(credentials.first?["keyAlgorithm"] as? String, kept.keyAlgorithm)
            XCTAssertEqual(credentials.first?["keyCurve"] as? String, kept.keyCurve)
            XCTAssertEqual(credentials.first?["keyValue"] as? String, kept.keyValue)
        }
    }

    func testFido2OverrideEmptyClearsPasskeys() throws {
        let session = try makeSession()
        let original = loginWithPasskeys([Fido2Credential(credentialId: "c1", rpId: "a")])
        let request = try VaultService().makeWriteRequest(
            draft: ItemDraft.from(original, session: session),
            name: "Example", original: original, session: session, fido2Override: []
        )
        // Removing the last passkey sends no fido2Credentials, not an empty array.
        XCTAssertNil(request.login?.fido2Credentials)
    }

    func testRestoringPasswordPushesCurrentOntoHistory() throws {
        let session = try makeSession()
        func enc(_ value: String) throws -> String {
            try session.userKey.encrypt(Data(value.utf8)).serialized
        }
        // Mirrors AppModel.restorePassword: load the item, set the password to
        // a historical value, write. The outgoing current password must land
        // in history so the restore is itself reversible.
        let original = VaultItem(
            id: "i1", type: .login, name: "Login", username: nil, uri: nil, notes: nil,
            encryptedPassword: try enc("current-pw"), favorite: false, folderId: nil, revisionDate: nil,
            encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
            card: nil, identity: nil, fido2Credentials: nil, attachments: nil, collectionIds: nil, tags: []
        )
        var draft = ItemDraft.from(original, session: session)
        draft.password = "restored-old"

        let request = try VaultService().makeWriteRequest(
            draft: draft, name: "Login", original: original, session: session
        )
        XCTAssertEqual(session.decryptField(request.login?.password), "restored-old")
        let history = try XCTUnwrap(request.passwordHistory)
        XCTAssertEqual(history.count, 1)
        XCTAssertEqual(session.decryptField(history[0].password), "current-pw")
    }

    // MARK: SSH keys (UX-23)

    func testNewSshKeyItemEncryptsDraftMaterial() throws {
        let session = try makeSession()
        let generated = SshKeyGenerator.ed25519()
        var draft = ItemDraft()
        draft.type = .sshKey
        draft.name = "Deploy Key"
        XCTAssertNil(draft.sshKey.applyPrivateKey(generated.privateKeyPEM))

        let request = try VaultService().makeWriteRequest(
            draft: draft, name: "Deploy Key", original: nil, session: session
        )
        XCTAssertEqual(request.type, 5)
        let payload = try XCTUnwrap(request.sshKey)
        // Fields land in the synced shape, ciphertext on the wire, and
        // round-trip byte-identical to the generated material.
        XCTAssertNotEqual(payload.privateKey, generated.privateKeyPEM)
        XCTAssertEqual(session.decryptField(payload.privateKey), generated.privateKeyPEM)
        XCTAssertEqual(session.decryptField(payload.publicKey), generated.publicKeyAuthorizedLine)
        XCTAssertEqual(session.decryptField(payload.keyFingerprint), generated.fingerprintSHA256)
    }

    func testEditingSshKeyItemEchoesPayloadVerbatim() throws {
        let session = try makeSession()
        let stored = Cipher.SshKey(
            privateKey: "2.priv|priv|priv", publicKey: "2.pub|pub|pub", keyFingerprint: "2.fp|fp|fp"
        )
        let original = VaultItem(
            id: "i1", type: .sshKey, name: "Server Key", username: nil, uri: nil, notes: nil,
            encryptedPassword: nil, favorite: false, folderId: nil, revisionDate: nil,
            encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
            card: nil, identity: nil, sshKey: stored,
            fido2Credentials: nil, attachments: nil, collectionIds: nil, tags: []
        )
        // A metadata edit (the draft never carries key material for existing
        // items) must echo the stored payload untouched.
        let request = try VaultService().makeWriteRequest(
            draft: ItemDraft.from(original, session: session),
            name: "Server Key", original: original, session: session
        )
        XCTAssertEqual(request.sshKey, stored)
    }

    func testSshKeyDraftRejectsInvalidPasteAndRecovers() throws {
        var draft = ItemDraft.SshKeyDraft()
        XCTAssertNotNil(draft.applyPrivateKey("not a key"), "garbage must be rejected")
        XCTAssertFalse(draft.hasKey)

        let generated = SshKeyGenerator.ed25519()
        // A paste field may strip the PEM's newlines; the draft repairs that.
        let mangled = generated.privateKeyPEM.replacingOccurrences(of: "\n", with: "")
        XCTAssertNil(draft.applyPrivateKey(mangled))
        XCTAssertTrue(draft.hasKey)
        XCTAssertEqual(draft.privateKey, generated.privateKeyPEM, "PEM canonicalizes on parse")
        XCTAssertEqual(draft.publicKey, generated.publicKeyAuthorizedLine)
        XCTAssertEqual(draft.fingerprint, generated.fingerprintSHA256)

        // Clearing the field clears the derived material and the error.
        XCTAssertNil(draft.applyPrivateKey(""))
        XCTAssertFalse(draft.hasKey)
        XCTAssertEqual(draft.publicKey, "")
    }

    func testDraftDecryptsEditableKindsAndPreservesOthers() throws {
        let session = try makeSession()
        func enc(_ value: String) throws -> String {
            try session.userKey.encrypt(Data(value.utf8)).serialized
        }
        let item = VaultItem(
            id: "i1", type: .login, name: "Item", username: nil, uri: nil, notes: nil,
            encryptedPassword: nil, favorite: false, folderId: nil, revisionDate: nil,
            encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: nil,
            customFields: [
                CustomField(type: 0, name: try enc("api key"), value: try enc("abc")),
                CustomField(type: 1, name: try enc("pin"), value: try enc("1234")),
                CustomField(type: 3, name: try enc("linked"), value: nil, linkedId: 100),
            ],
            reprompt: nil, organizationId: nil, card: nil, identity: nil,
            fido2Credentials: nil, attachments: nil, collectionIds: nil, tags: []
        )

        let draft = ItemDraft.from(item, session: session)
        XCTAssertEqual(draft.customFields.count, 3)
        XCTAssertEqual(draft.customFields[0].kind, .text)
        XCTAssertEqual(draft.customFields[0].name, "api key")
        XCTAssertEqual(draft.customFields[0].value, "abc")
        XCTAssertEqual(draft.customFields[1].kind, .hidden)
        XCTAssertEqual(draft.customFields[1].value, "1234")
        XCTAssertEqual(draft.customFields[2].preserved?.linkedId, 100)
    }
}

/// Accepts every write and keeps the last request body.
private final class RecordingURLProtocol: URLProtocol {
    static let body = Mutex<Data?>(nil)
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        var data = request.httpBody ?? Data()
        if let stream = request.httpBodyStream {
            stream.open()
            defer { stream.close() }
            var buffer = [UInt8](repeating: 0, count: 4096)
            while case let count = stream.read(&buffer, maxLength: buffer.count), count > 0 {
                data.append(contentsOf: buffer.prefix(count))
            }
        }
        if request.httpMethod == "PUT" { Self.body.withLock { [data] in $0 = data } }
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(#"{"id":"i1","type":1,"name":"n"}"#.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}
