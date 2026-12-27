import Foundation
import WardenAPI
import WardenCrypto
import XCTest
@testable import WardenPortability

final class CipherDecoderTests: XCTestCase {
    private var key: SymmetricCryptoKey!

    override func setUpWithError() throws {
        key = try SymmetricCryptoKey.generate()
    }

    /// Encrypts a plaintext string to a serialized EncString under the test key.
    private func enc(_ value: String) throws -> String {
        try key.encrypt(Data(value.utf8)).serialized
    }

    /// Builds a `Cipher` by JSON-decoding — the type is `Decodable`-only, so
    /// this mirrors how real ciphers arrive from `/sync`.
    private func makeCipher(_ json: [String: Any]) throws -> Cipher {
        let data = try JSONSerialization.data(withJSONObject: json)
        return try JSONDecoder().decode(Cipher.self, from: data)
    }

    private func makeFolder(id: String, name: String) throws -> Folder {
        let data = try JSONSerialization.data(withJSONObject: ["id": id, "name": name])
        return try JSONDecoder().decode(Folder.self, from: data)
    }

    func testDecodesLoginWithUrisTotpFieldsAndHistory() throws {
        let cipher = try makeCipher([
            "id": "c1",
            "type": 1,
            "name": try enc("GitHub"),
            "notes": try enc("note body"),
            "favorite": true,
            "reprompt": 1,
            "folderId": "f1",
            "login": [
                "username": try enc("octocat"),
                "password": try enc("hunter2"),
                "totp": try enc("JBSWY3DPEHPK3PXP"),
                "uris": [
                    ["uri": try enc("https://github.com"), "match": 0],
                    ["uri": try enc("https://gist.github.com"), "match": NSNull()],
                ],
            ],
            "fields": [
                ["type": 0, "name": try enc("q"), "value": try enc("a"), "linkedId": NSNull()],
                ["type": 2, "name": try enc("flag"), "value": try enc("false"), "linkedId": NSNull()],
                ["type": 3, "name": try enc("linked"), "value": NSNull(), "linkedId": 101],
            ],
            "passwordHistory": [
                ["lastUsedDate": "2024-01-01T00:00:00.000Z", "password": try enc("oldpass")],
            ],
        ])

        let folder = try makeFolder(id: "f1", name: try enc("Work"))
        let decoder = CipherDecoder(userKey: key)
        let vault = try decoder.decode(ciphers: [cipher], folders: [folder])

        XCTAssertEqual(vault.folders, [PortableFolder(name: "Work")])
        XCTAssertEqual(vault.items.count, 1)
        let item = try XCTUnwrap(vault.items.first)

        XCTAssertEqual(item.type, .login)
        XCTAssertEqual(item.name, "GitHub")
        XCTAssertEqual(item.notes, "note body")
        XCTAssertTrue(item.favorite)
        XCTAssertTrue(item.reprompt)
        XCTAssertEqual(item.folderName, "Work")

        let login = try XCTUnwrap(item.login)
        XCTAssertEqual(login.username, "octocat")
        XCTAssertEqual(login.password, "hunter2")
        XCTAssertEqual(login.totp, "JBSWY3DPEHPK3PXP")
        XCTAssertEqual(login.uris, [
            PortableURI(uri: "https://github.com", match: 0),
            PortableURI(uri: "https://gist.github.com", match: nil),
        ])

        XCTAssertEqual(item.customFields, [
            PortableCustomField(name: "q", value: "a", kind: .text),
            PortableCustomField(name: "flag", value: "false", kind: .boolean),
            PortableCustomField(name: "linked", value: nil, kind: .linked, linkedId: 101),
        ])

        XCTAssertEqual(item.passwordHistory, [
            PortablePasswordHistoryEntry(lastUsedDate: "2024-01-01T00:00:00.000Z", password: "oldpass"),
        ])
    }

    func testDecodesCardAndIdentity() throws {
        let card = try makeCipher([
            "id": "c2",
            "type": 3,
            "name": try enc("Visa"),
            "card": [
                "cardholderName": try enc("Octo Cat"),
                "number": try enc("4111111111111111"),
                "code": try enc("123"),
            ],
        ])
        let identity = try makeCipher([
            "id": "c3",
            "type": 4,
            "name": try enc("Home"),
            "identity": [
                "firstName": try enc("Octo"),
                "lastName": try enc("Cat"),
                "email": try enc("octo@example.com"),
            ],
        ])

        let decoder = CipherDecoder(userKey: key)
        let vault = try decoder.decode(ciphers: [card, identity], folders: [])

        let decodedCard = try XCTUnwrap(vault.items.first { $0.type == .card }?.card)
        XCTAssertEqual(decodedCard.cardholderName, "Octo Cat")
        XCTAssertEqual(decodedCard.number, "4111111111111111")
        XCTAssertEqual(decodedCard.code, "123")
        XCTAssertNil(decodedCard.brand)

        let decodedIdentity = try XCTUnwrap(vault.items.first { $0.type == .identity }?.identity)
        XCTAssertEqual(decodedIdentity.firstName, "Octo")
        XCTAssertEqual(decodedIdentity.lastName, "Cat")
        XCTAssertEqual(decodedIdentity.email, "octo@example.com")
        XCTAssertNil(decodedIdentity.company)
    }

    func testSkipsTrashedCiphers() throws {
        let trashed = try makeCipher([
            "id": "c4",
            "type": 1,
            "name": try enc("gone"),
            "deletedDate": "2024-03-01T00:00:00.000Z",
        ])
        let decoder = CipherDecoder(userKey: key)
        XCTAssertNil(try decoder.decodeItem(trashed, folderNames: [:]))
        XCTAssertTrue(try decoder.decode(ciphers: [trashed], folders: []).items.isEmpty)
    }

    func testUndecryptableFieldsAbortExport() throws {
        // Encrypt a name under a *different* key; the decoder must not crash.
        let otherKey = try SymmetricCryptoKey.generate()
        let foreignName = try otherKey.encrypt(Data("secret".utf8)).serialized
        let cipher = try makeCipher([
            "id": "c5",
            "type": 1,
            "name": foreignName,
            "login": ["username": foreignName],
        ])
        let decoder = CipherDecoder(userKey: key)
        XCTAssertThrowsError(try decoder.decodeItem(cipher, folderNames: [:])) { error in
            XCTAssertEqual(error as? PortabilityError, .decryptionFailed)
        }
    }

    func testPerItemKeyPreservesLoginOnExport() throws {
        let itemKey = try SymmetricCryptoKey.generate()
        let cipher = try makeCipher([
            "id": "cipher-key", "type": 1,
            "key": try key.encrypt(itemKey.keyMaterial).serialized,
            "name": try itemKey.encrypt(Data("Cipher Key Login".utf8)).serialized,
            "login": ["password": try itemKey.encrypt(Data("preserved-secret".utf8)).serialized],
        ])
        let item = try XCTUnwrap(CipherDecoder(userKey: key).decodeItem(cipher, folderNames: [:]))
        XCTAssertEqual(item.name, "Cipher Key Login")
        XCTAssertEqual(item.login?.password, "preserved-secret")
    }

    func testOrganizationAndPerItemKeysResolveTogether() throws {
        let orgKey = try SymmetricCryptoKey.generate()
        let itemKey = try SymmetricCryptoKey.generate()
        let cipher = try makeCipher([
            "id": "org-cipher", "type": 1, "organizationId": "org",
            "key": try orgKey.encrypt(itemKey.keyMaterial).serialized,
            "name": try itemKey.encrypt(Data("Shared Login".utf8)).serialized,
            "login": ["password": try itemKey.encrypt(Data("shared-secret".utf8)).serialized],
        ])
        let decoder = CipherDecoder(userKey: key, organizationKeys: ["org": orgKey])
        let item = try XCTUnwrap(decoder.decodeItem(cipher, folderNames: [:]))
        XCTAssertEqual(item.name, "Shared Login")
        XCTAssertEqual(item.login?.password, "shared-secret")
        XCTAssertThrowsError(try CipherDecoder(userKey: key).decodeItem(cipher, folderNames: [:]))
    }

    func testPresentCorruptOrWrongWrappedKeyNeverFallsBackToUserKey() throws {
        let otherKey = try SymmetricCryptoKey.generate()
        for wrapped in ["not-an-encstring", try otherKey.encrypt(key.keyMaterial).serialized] {
            let cipher = try makeCipher(["id": "bad-key", "type": 1,
                "name": try enc("Name"), "key": wrapped])
            XCTAssertThrowsError(try CipherDecoder(userKey: key).decodeItem(cipher, folderNames: [:]))
        }
    }

    func testAbsentOptionalFieldsRemainAbsent() throws {
        let cipher = try makeCipher(["id": "empty-login", "type": 1,
            "name": try enc("Name"), "login": [:]])
        let item = try XCTUnwrap(CipherDecoder(userKey: key).decodeItem(cipher, folderNames: [:]))
        XCTAssertNil(item.notes)
        XCTAssertNil(item.login?.password)
        XCTAssertTrue(item.login?.uris.isEmpty == true)
    }

    func testCorruptOptionalFieldsAbortInsteadOfBecomingEmpty() throws {
        let cases: [[String: Any]] = [
            ["notes": "bad"], ["login": ["password": "bad"]],
            ["login": ["uris": [["uri": "bad"]]]], ["card": ["code": "bad"]],
            ["identity": ["ssn": "bad"]], ["fields": [["name": try enc("Field"), "value": "bad", "type": 1]]],
            ["passwordHistory": [["lastUsedDate": "2026-01-01", "password": "bad"]]],
        ]
        for fields in cases {
            var object: [String: Any] = ["id": "corrupt", "type": 1, "name": try enc("Name")]
            object.merge(fields) { _, new in new }
            let cipher = try makeCipher(object)
            XCTAssertThrowsError(try CipherDecoder(userKey: key).decodeItem(cipher, folderNames: [:]))
        }
    }

    func testUnknownTypesAndUnreadableFoldersCannotProduceApparentlyCompleteBackup() throws {
        let cipher = try makeCipher(["id": "unknown", "type": 99, "name": try enc("Name")])
        XCTAssertThrowsError(try CipherDecoder(userKey: key).decodeItem(cipher, folderNames: [:]))
        let folder = try makeFolder(id: "bad", name: "not-an-encstring")
        XCTAssertThrowsError(try CipherDecoder(userKey: key).decode(ciphers: [], folders: [folder]))
    }

    /// End-to-end: encrypted cipher -> IR -> Bitwarden JSON -> re-parse.
    func testDecoderOutputExportsAsUnencryptedJSON() throws {
        let cipher = try makeCipher([
            "id": "c6",
            "type": 1,
            "name": try enc("Example"),
            "login": ["password": try enc("pw")],
        ])
        let vault = try CipherDecoder(userKey: key).decode(ciphers: [cipher], folders: [])
        let data = try BitwardenJSONExporter(mode: .unencrypted).serialize(vault)
        let root = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        let items = try XCTUnwrap(root["items"] as? [[String: Any]])
        XCTAssertEqual(items.first?["name"] as? String, "Example")
        let login = try XCTUnwrap(items.first?["login"] as? [String: Any])
        XCTAssertEqual(login["password"] as? String, "pw")
    }
}
