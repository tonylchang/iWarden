import Foundation
import WardenAPI
import WardenCrypto
import WardenStore
import WardenVault
import XCTest
@testable import iWarden

/// An update replaces the whole item on the server, so whatever a write leaves
/// out is erased. These cover the parts that used to go missing.
@MainActor
final class ItemPreservationTests: XCTestCase {
    private func enc(_ key: SymmetricCryptoKey, _ value: String) throws -> String {
        try key.encrypt(Data(value.utf8)).serialized
    }
    private func dec(_ key: SymmetricCryptoKey, _ value: String?) throws -> String {
        try key.decryptUTF8(EncString(parsing: XCTUnwrap(value)))
    }
    private func cipher(_ json: [String: Any]) throws -> Cipher {
        try JSONDecoder().decode(Cipher.self, from: JSONSerialization.data(withJSONObject: json))
    }
    private func fixture() throws -> (store: VaultStore, session: VaultSession, org: SymmetricCryptoKey) {
        let store = try VaultStore(inMemory: true)
        var session = try ControlledHTTP().boundVaultSession(store: store, profileId: "p")
        let org = try SymmetricCryptoKey.generate()
        session.orgKeyring = OrgKeyring(keys: ["org1": org])
        return (store, session, org)
    }

    // MARK: Password history

    func testEditFromTheCacheKeepsPasswordHistory() throws {
        let (store, session, _) = try fixture()
        let key = session.userKey
        for type in [1, 3] {
            try store.upsertCipher(profileId: "p", cipher: cipher([
                "id": "c\(type)", "type": type, "name": enc(key, "Bank"),
                "login": ["password": enc(key, "current")], "card": ["code": enc(key, "123")],
                "passwordHistory": [["lastUsedDate": "2026-01-01T00:00:00.000Z", "password": enc(key, "old")]],
            ]))
        }
        let items = try VaultItem.items(fromStored: store.ciphers(profileId: "p"), userKey: key)
        XCTAssertEqual(items.count, 2)
        for item in items {
            var draft = ItemDraft.from(item, session: session)
            draft.favorite = true
            let request = try VaultService(store: store).makeWriteRequest(
                draft: draft, name: item.name, original: item, session: session)
            XCTAssertEqual(try request.passwordHistory?.map { try dec(key, $0.password) }, ["old"], "type \(request.type)")
        }
    }

    func testChangingAPasswordDropsTheOldestEntryWhicheverWayTheListRuns() throws {
        let (store, session, _) = try fixture()
        let key = session.userKey
        let oldestFirst = (1...5).map { ("2026-0\($0)-01T00:00:00.000Z", "p\($0)") }
        for stored in [oldestFirst, oldestFirst.reversed()] {
            let item = try XCTUnwrap(VaultItem.items(from: [cipher([
                "id": "c1", "type": 1, "name": enc(key, "Bank"), "login": ["password": enc(key, "current")],
                "passwordHistory": stored.map { ["lastUsedDate": $0.0, "password": try enc(key, $0.1)] },
            ])], userKey: key).first)
            var draft = ItemDraft.from(item, session: session)
            draft.password = "next"
            let request = try VaultService(store: store).makeWriteRequest(
                draft: draft, name: item.name, original: item, session: session)
            XCTAssertEqual(try request.passwordHistory?.map { try dec(key, $0.password) },
                           ["current", "p5", "p4", "p3", "p2"])
        }
    }

    // MARK: Changing owner

    func testCopyToPersonalVaultCarriesEverythingUnderTheUserKey() throws {
        let (store, session, org) = try fixture()
        let itemKey = try SymmetricCryptoKey.generate()
        let wrapped = try itemKey.withKeyMaterial { try org.encrypt($0).serialized }
        // One item under the org key directly, one under its own key.
        for (key, wrapping) in [(org, nil), (itemKey, wrapped)] as [(SymmetricCryptoKey, String?)] {
            var login: [String: Any] = try ["id": "o1", "type": 1, "name": enc(key, "Shared"), "organizationId": "org1",
                "revisionDate": "2026-01-01T00:00:00.000Z",
                "login": ["password": enc(key, "pw"), "fido2Credentials": [[
                    "credentialId": enc(key, "cid"), "keyValue": enc(key, "PRIVATE"), "rpId": enc(key, "x.com"),
                    "creationDate": "2026-01-01T00:00:00Z"]]],
                "fields": [["type": 2, "name": enc(key, "flag"), "value": enc(key, "true")]],
                "passwordHistory": [["lastUsedDate": "2026-01-01T00:00:00.000Z", "password": enc(key, "old")]]]
            var ssh: [String: Any] = try ["id": "o2", "type": 5, "name": enc(key, "Deploy key"), "organizationId": "org1",
                "sshKey": ["privateKey": enc(key, "PEM"), "publicKey": enc(key, "pub"), "keyFingerprint": enc(key, "fp")]]
            if let wrapping { login["key"] = wrapping; ssh["key"] = wrapping }
            let items = try VaultItem.items(from: [cipher(login), cipher(ssh)], userKey: session.userKey, keyring: session.orgKeyring)
            func request(_ id: String) throws -> CipherWriteRequest {
                let item = try XCTUnwrap(items.first { $0.id == id })
                return try VaultService(store: store).makeWriteRequest(draft: ItemDraft.from(item, session: session),
                    name: item.name, original: item, session: session, toPersonalVault: true)
            }
            let user = session.userKey
            let copy = try request("o1")
            XCTAssertNil(copy.organizationId)
            XCTAssertNil(copy.key)
            XCTAssertEqual(try dec(user, copy.name), "Shared")
            XCTAssertEqual(try dec(user, copy.login?.password), "pw")
            XCTAssertEqual(try dec(user, copy.login?.fido2Credentials?.first?.keyValue), "PRIVATE")
            XCTAssertEqual(copy.login?.fido2Credentials?.first?.creationDate, "2026-01-01T00:00:00Z")
            XCTAssertEqual(try dec(user, copy.fields?.first?.name), "flag")
            XCTAssertEqual(try dec(user, copy.passwordHistory?.first?.password), "old")
            XCTAssertEqual(try dec(user, request("o2").sshKey?.privateKey), "PEM")
        }
    }

    func testCopyToPersonalVaultIsACreateNotAnUpdate() async throws {
        let store = try VaultStore(inMemory: true); let server = ControlledHTTP()
        var session = try server.boundVaultSession(store: store, profileId: "p")
        let org = try SymmetricCryptoKey.generate()
        session.orgKeyring = OrgKeyring(keys: ["org1": org])
        let item = try XCTUnwrap(VaultItem.items(from: [cipher(["id": "o1", "type": 1, "name": enc(org, "Shared"),
            "organizationId": "org1", "revisionDate": "2026-01-01T00:00:00.000Z", "login": [String: String]()])],
            userKey: session.userKey, keyring: session.orgKeyring).first)
        server.respondAutomatically("/api/ciphers", data: Data(#"{"id":"new","type":1}"#.utf8))
        try await VaultService(store: store).copyToPersonalVault(item, session: session)
        let sent = try JSONDecoder().decode(CipherWriteRequest.self, from: XCTUnwrap(server.body("/api/ciphers")))
        XCTAssertNil(sent.lastKnownRevisionDate)
        XCTAssertNil(sent.organizationId)
    }

    func testSharingReencryptsAttachmentsForTheOrganization() async throws {
        let store = try VaultStore(inMemory: true); let server = ControlledHTTP()
        var session = try server.boundVaultSession(store: store, profileId: "p")
        let org = try SymmetricCryptoKey.generate()
        session.orgKeyring = OrgKeyring(keys: ["org1": org])
        let user = session.userKey, fileKey = try SymmetricCryptoKey.generate()
        let file = try fileKey.encrypt(Data("contents".utf8))
        let wrapped = try fileKey.withKeyMaterial { try user.encrypt($0).serialized }
        func item(key: String?) throws -> VaultItem {
            var attachment = try ["id": "a1", "fileName": enc(user, "scan.pdf"), "size": "10"]
            attachment["key"] = key
            return try XCTUnwrap(VaultItem.items(from: [cipher(["id": "m1", "type": 1, "name": enc(user, "Mine"),
                "login": [String: String](), "attachments": [attachment]])], userKey: user).first)
        }
        let service = VaultService(store: store)

        // A legacy file is encrypted under the user key itself. Refuse before sending.
        for key in [nil, "2.unreadable"] as [String?] {
            do {
                try await service.shareItemToOrganization(item(key: key), organizationId: "org1", collectionIds: ["c"], session: session)
                XCTFail("must refuse")
            } catch AppError.attachmentCannotMove {}
        }
        XCTAssertEqual(server.requestCount, 0)

        server.respondAutomatically("/api/ciphers/m1/share", data: Data(#"{"id":"m1","type":1}"#.utf8))
        try await service.shareItemToOrganization(item(key: wrapped), organizationId: "org1", collectionIds: ["c"], session: session)
        struct Body: Decodable { let cipher: CipherWriteRequest }
        let sent = try JSONDecoder().decode(Body.self, from: XCTUnwrap(server.body("/api/ciphers/m1/share"))).cipher
        let moved = try XCTUnwrap(sent.attachments2?["a1"])
        XCTAssertEqual(try dec(org, moved.fileName), "scan.pdf")
        let key = try SymmetricCryptoKey(keyMaterial: org.decrypt(EncString(parsing: moved.key)))
        XCTAssertEqual(try key.decrypt(file), Data("contents".utf8), "the org key now opens the stored file")
    }

    // MARK: Unknown types

    func testAnItemOfAnUnknownTypeIsReadOnly() throws {
        let (store, session, _) = try fixture()
        let item = try XCTUnwrap(VaultItem.items(from: [cipher(["id": "c1", "type": 6, "name": enc(session.userKey, "New kind")])],
                                                 userKey: session.userKey).first)
        XCTAssertFalse(session.canEdit(item))
        XCTAssertThrowsError(try VaultService(store: store).makeWriteRequest(
            draft: ItemDraft.from(item, session: session), name: item.name, original: item, session: session)) {
            guard case AppError.unsupportedItemType = $0 else { return XCTFail("\($0)") }
        }
    }
}
