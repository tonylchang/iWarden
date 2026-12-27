import Foundation
import WardenAPI
import WardenCrypto
import XCTest
@testable import WardenPortability

final class BitwardenJSONExporterTests: XCTestCase {

    // MARK: Fixture

    /// A vault exercising every item type plus the awkward fields: a login
    /// with two URIs (one with a match type) and a TOTP seed, a secure note,
    /// a card, an identity, custom fields of every kind (incl. boolean and
    /// linked), a folder, a favorite, and password history.
    private func makeVault() -> PortableVault {
        var login = PortableItem(
            type: .login,
            name: "GitHub",
            notes: "personal account",
            favorite: true,
            reprompt: true,
            folderName: "Work"
        )
        login.login = PortableLogin(
            username: "octocat",
            password: "hunter2",
            totp: "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP",
            uris: [
                PortableURI(uri: "https://github.com", match: 0),
                PortableURI(uri: "https://gist.github.com", match: nil),
            ]
        )
        login.customFields = [
            PortableCustomField(name: "security question", value: "first pet", kind: .text),
            PortableCustomField(name: "recovery code", value: "abc-123", kind: .hidden),
            PortableCustomField(name: "is primary", value: "true", kind: .boolean),
            PortableCustomField(name: "linked username", value: nil, kind: .linked, linkedId: 100),
        ]
        login.passwordHistory = [
            PortablePasswordHistoryEntry(lastUsedDate: "2024-01-01T00:00:00.000Z", password: "oldpass1"),
            PortablePasswordHistoryEntry(lastUsedDate: "2024-02-01T00:00:00.000Z", password: "oldpass2"),
        ]

        let note = PortableItem(type: .secureNote, name: "Wifi", notes: "SSID + key")

        var card = PortableItem(type: .card, name: "Visa")
        card.card = PortableCard(
            cardholderName: "Octo Cat",
            brand: "Visa",
            number: "4111111111111111",
            expMonth: "12",
            expYear: "2030",
            code: "123"
        )

        var identity = PortableItem(type: .identity, name: "Home ID", folderName: "Work")
        var id = PortableIdentity()
        id.firstName = "Octo"
        id.lastName = "Cat"
        id.email = "octo@example.com"
        id.city = "San Francisco"
        identity.identity = id

        return PortableVault(
            folders: [PortableFolder(name: "Work")],
            items: [login, note, card, identity]
        )
    }

    private func parse(_ data: Data) throws -> [String: Any] {
        try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    private func items(in root: [String: Any]) throws -> [[String: Any]] {
        try XCTUnwrap(root["items"] as? [[String: Any]])
    }

    private func item(named name: String, in items: [[String: Any]]) throws -> [String: Any] {
        try XCTUnwrap(items.first { $0["name"] as? String == name })
    }

    // MARK: Unencrypted

    func testUnencryptedExportMatchesSchema() throws {
        let data = try BitwardenJSONExporter(mode: .unencrypted).serialize(makeVault())
        let root = try parse(data)

        XCTAssertEqual(root["encrypted"] as? Bool, false)
        XCTAssertNil(root["encKeyValidation_DO_NOT_EDIT"])

        let folders = try XCTUnwrap(root["folders"] as? [[String: Any]])
        XCTAssertEqual(folders.count, 1)
        XCTAssertEqual(folders[0]["name"] as? String, "Work")
        let folderId = try XCTUnwrap(folders[0]["id"] as? String)

        let allItems = try items(in: root)
        XCTAssertEqual(allItems.count, 4)

        // Login
        let login = try item(named: "GitHub", in: allItems)
        XCTAssertEqual(login["type"] as? Int, 1)
        XCTAssertEqual(login["favorite"] as? Bool, true)
        XCTAssertEqual(login["reprompt"] as? Int, 1)
        XCTAssertEqual(login["notes"] as? String, "personal account")
        XCTAssertEqual(login["folderId"] as? String, folderId)

        let loginPayload = try XCTUnwrap(login["login"] as? [String: Any])
        XCTAssertEqual(loginPayload["username"] as? String, "octocat")
        XCTAssertEqual(loginPayload["password"] as? String, "hunter2")
        XCTAssertEqual(loginPayload["totp"] as? String, "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP")
        let uris = try XCTUnwrap(loginPayload["uris"] as? [[String: Any]])
        XCTAssertEqual(uris.count, 2)
        XCTAssertEqual(uris[0]["uri"] as? String, "https://github.com")
        XCTAssertEqual(uris[0]["match"] as? Int, 0)
        XCTAssertEqual(uris[1]["uri"] as? String, "https://gist.github.com")
        XCTAssertTrue(uris[1]["match"] is NSNull)

        // Custom fields incl. boolean + linked
        let fields = try XCTUnwrap(login["fields"] as? [[String: Any]])
        XCTAssertEqual(fields.count, 4)
        XCTAssertEqual(fields[0]["type"] as? Int, 0)
        XCTAssertEqual(fields[1]["type"] as? Int, 1)
        XCTAssertEqual(fields[2]["type"] as? Int, 2)
        XCTAssertEqual(fields[2]["value"] as? String, "true")
        XCTAssertEqual(fields[3]["type"] as? Int, 3)
        XCTAssertEqual(fields[3]["linkedId"] as? Int, 100)
        XCTAssertTrue(fields[3]["value"] is NSNull)

        // Password history
        let history = try XCTUnwrap(login["passwordHistory"] as? [[String: Any]])
        XCTAssertEqual(history.count, 2)
        XCTAssertEqual(history[0]["password"] as? String, "oldpass1")
        XCTAssertEqual(history[0]["lastUsedDate"] as? String, "2024-01-01T00:00:00.000Z")

        // Secure note
        let note = try item(named: "Wifi", in: allItems)
        XCTAssertEqual(note["type"] as? Int, 2)
        let secureNote = try XCTUnwrap(note["secureNote"] as? [String: Any])
        XCTAssertEqual(secureNote["type"] as? Int, 0)

        // Card
        let card = try item(named: "Visa", in: allItems)
        XCTAssertEqual(card["type"] as? Int, 3)
        let cardPayload = try XCTUnwrap(card["card"] as? [String: Any])
        XCTAssertEqual(cardPayload["number"] as? String, "4111111111111111")
        XCTAssertEqual(cardPayload["code"] as? String, "123")

        // Identity
        let identity = try item(named: "Home ID", in: allItems)
        XCTAssertEqual(identity["type"] as? Int, 4)
        let identityPayload = try XCTUnwrap(identity["identity"] as? [String: Any])
        XCTAssertEqual(identityPayload["firstName"] as? String, "Octo")
        XCTAssertEqual(identityPayload["email"] as? String, "octo@example.com")
        XCTAssertEqual(identity["folderId"] as? String, folderId)
    }

    // MARK: Account-encrypted

    func testAccountEncryptedExportRoundTripsThroughDecrypt() throws {
        let key = try SymmetricCryptoKey.generate()
        let data = try BitwardenJSONExporter(mode: .accountEncrypted(key)).serialize(makeVault())
        let root = try parse(data)

        XCTAssertEqual(root["encrypted"] as? Bool, true)
        XCTAssertEqual(root["passwordProtected"] as? Bool, false)

        // encKeyValidation must be a decryptable EncString under the key.
        let validation = try XCTUnwrap(root["encKeyValidation_DO_NOT_EDIT"] as? String)
        XCTAssertNoThrow(try key.decryptUTF8(try EncString(parsing: validation)))

        // Folder name is now ciphertext that decrypts back.
        let folders = try XCTUnwrap(root["folders"] as? [[String: Any]])
        XCTAssertEqual(try decrypt(folders[0]["name"], key), "Work")

        let allItems = try items(in: root)
        let login = try item(named: nil, encryptedNamePlaintext: "GitHub", in: allItems, key: key)

        // Name is an EncString; structural fields stay plaintext.
        XCTAssertEqual(login["type"] as? Int, 1)
        XCTAssertEqual(login["favorite"] as? Bool, true)
        XCTAssertEqual(login["reprompt"] as? Int, 1)

        let loginPayload = try XCTUnwrap(login["login"] as? [String: Any])
        XCTAssertEqual(try decrypt(loginPayload["username"], key), "octocat")
        XCTAssertEqual(try decrypt(loginPayload["password"], key), "hunter2")
        XCTAssertEqual(try decrypt(loginPayload["totp"], key), "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP")

        let uris = try XCTUnwrap(loginPayload["uris"] as? [[String: Any]])
        XCTAssertEqual(try decrypt(uris[0]["uri"], key), "https://github.com")
        XCTAssertEqual(uris[0]["match"] as? Int, 0)  // match stays plaintext

        let fields = try XCTUnwrap(login["fields"] as? [[String: Any]])
        XCTAssertEqual(try decrypt(fields[0]["name"], key), "security question")
        XCTAssertEqual(try decrypt(fields[0]["value"], key), "first pet")
        XCTAssertEqual(try decrypt(fields[2]["value"], key), "true")  // boolean value encrypted
        XCTAssertEqual(fields[3]["type"] as? Int, 3)  // linked
        XCTAssertEqual(fields[3]["linkedId"] as? Int, 100)
        XCTAssertTrue(fields[3]["value"] is NSNull)

        let history = try XCTUnwrap(login["passwordHistory"] as? [[String: Any]])
        XCTAssertEqual(try decrypt(history[0]["password"], key), "oldpass1")
        XCTAssertEqual(history[0]["lastUsedDate"] as? String, "2024-01-01T00:00:00.000Z")
    }

    // MARK: Password-protected

    func testPasswordProtectedExportDecryptsLikeBitwarden() throws {
        let password = "correct horse battery staple"
        let data = try BitwardenJSONExporter(mode: .passwordProtected(password: password)).serialize(makeVault())
        let root = try parse(data)

        XCTAssertEqual(root["encrypted"] as? Bool, true)
        XCTAssertEqual(root["passwordProtected"] as? Bool, true)
        XCTAssertEqual(root["kdfType"] as? Int, 0)
        XCTAssertEqual(root["kdfIterations"] as? Int, 600_000)
        XCTAssertTrue(root["kdfMemory"] is NSNull)

        let salt = try XCTUnwrap(root["salt"] as? String)
        let encKeyValidation = try XCTUnwrap(root["encKeyValidation_DO_NOT_EDIT"] as? String)
        let blob = try XCTUnwrap(root["data"] as? String)

        // Re-derive exactly as BitwardenDecrypt does: PBKDF2(password, UTF-8 of
        // the salt string) then HKDF-stretch. Both EncStrings must decrypt.
        let key = try MasterKey
            .derive(masterPassword: password, pbkdf2Salt: salt, iterations: 600_000)
            .stretched()
        XCTAssertNoThrow(try key.decryptUTF8(try EncString(parsing: encKeyValidation)))

        // The decrypted `data` blob is a full unencrypted Bitwarden export.
        let plaintext = try key.decrypt(try EncString(parsing: blob))
        let inner = try parse(plaintext)
        XCTAssertEqual(inner["encrypted"] as? Bool, false)
        let innerItems = try XCTUnwrap(inner["items"] as? [[String: Any]])
        XCTAssertEqual(innerItems.count, 4)
        XCTAssertNotNil(innerItems.first { $0["name"] as? String == "GitHub" })
        XCTAssertEqual(try XCTUnwrap(inner["folders"] as? [[String: Any]]).count, 1)
    }

    func testPasswordProtectedExportRejectsWrongPassword() throws {
        let data = try BitwardenJSONExporter(mode: .passwordProtected(password: "right")).serialize(makeVault())
        let root = try parse(data)
        let salt = try XCTUnwrap(root["salt"] as? String)
        let blob = try XCTUnwrap(root["data"] as? String)

        let wrongKey = try MasterKey
            .derive(masterPassword: "wrong", pbkdf2Salt: salt, iterations: 600_000)
            .stretched()
        // A wrong password derives a different key; the EncString's HMAC fails.
        XCTAssertThrowsError(try wrongKey.decrypt(try EncString(parsing: blob)))
    }

    // MARK: Adversarial / edge

    func testEmptyVaultDoesNotCrash() throws {
        let unencrypted = try BitwardenJSONExporter(mode: .unencrypted).serialize(PortableVault())
        let root = try parse(unencrypted)
        XCTAssertEqual((root["items"] as? [[String: Any]])?.count, 0)
        XCTAssertEqual((root["folders"] as? [[String: Any]])?.count, 0)

        let key = try SymmetricCryptoKey.generate()
        XCTAssertNoThrow(try BitwardenJSONExporter(mode: .accountEncrypted(key)).serialize(PortableVault()))
    }

    func testItemWithNoPayloadsAndUnknownFolderDoesNotCrash() throws {
        // A login with a nil login payload, empty custom fields, no history,
        // and a folder name absent from the folder list.
        let item = PortableItem(type: .login, name: "bare", folderName: "Nonexistent")
        let data = try BitwardenJSONExporter(mode: .unencrypted).serialize(PortableVault(items: [item]))
        let root = try parse(data)
        let only = try XCTUnwrap((root["items"] as? [[String: Any]])?.first)
        XCTAssertTrue(only["folderId"] is NSNull)
        XCTAssertTrue(only["fields"] is NSNull)
        XCTAssertTrue(only["passwordHistory"] is NSNull)
        // login sub-object is present (empty) for a login-typed item.
        let login = try XCTUnwrap(only["login"] as? [String: Any])
        XCTAssertTrue(login["username"] is NSNull)
        XCTAssertTrue(login["uris"] is NSNull)
    }

    // MARK: Helpers

    private func decrypt(_ value: Any?, _ key: SymmetricCryptoKey) throws -> String {
        let serialized = try XCTUnwrap(value as? String)
        return try key.decryptUTF8(try EncString(parsing: serialized))
    }

    /// Finds an encrypted item by decrypting each `name` field and matching
    /// the requested plaintext.
    private func item(
        named _: String?,
        encryptedNamePlaintext plaintext: String,
        in items: [[String: Any]],
        key: SymmetricCryptoKey
    ) throws -> [String: Any] {
        for candidate in items {
            if let name = candidate["name"] as? String,
               let decrypted = try? key.decryptUTF8(try EncString(parsing: name)),
               decrypted == plaintext {
                return candidate
            }
        }
        throw PortabilityError.malformedData("no item named \(plaintext)")
    }
}
