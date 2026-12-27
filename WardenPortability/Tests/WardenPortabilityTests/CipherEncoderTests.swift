import Foundation
import WardenAPI
import WardenCrypto
import XCTest
@testable import WardenPortability

final class CipherEncoderTests: XCTestCase {

    private func decrypt(_ serialized: String?, _ key: SymmetricCryptoKey) throws -> String {
        let value = try XCTUnwrap(serialized)
        return try key.decryptUTF8(try EncString(parsing: value))
    }

    func testEncodesLoginWithEveryField() throws {
        let key = try SymmetricCryptoKey.generate()
        var item = PortableItem(type: .login, name: "GitHub", notes: "notes", favorite: true, reprompt: true)
        item.login = PortableLogin(
            username: "octocat",
            password: "hunter2",
            totp: "seed",
            uris: [
                PortableURI(uri: "https://github.com", match: 0),
                PortableURI(uri: "https://gist.github.com", match: nil),
            ]
        )
        item.customFields = [
            PortableCustomField(name: "text f", value: "tv", kind: .text),
            PortableCustomField(name: "hidden f", value: "hv", kind: .hidden),
            PortableCustomField(name: "bool f", value: "true", kind: .boolean),
            PortableCustomField(name: "linked f", value: nil, kind: .linked, linkedId: 100),
        ]
        item.passwordHistory = [
            PortablePasswordHistoryEntry(lastUsedDate: "2024-01-01T00:00:00.000Z", password: "old"),
        ]

        let request = try CipherEncoder(userKey: key).encode(item)

        XCTAssertEqual(request.type, 1)
        XCTAssertEqual(request.favorite, true)
        XCTAssertEqual(request.reprompt, 1)
        XCTAssertNil(request.folderId)  // folder assignment is the caller's job
        XCTAssertEqual(try decrypt(request.name, key), "GitHub")
        XCTAssertEqual(try decrypt(request.notes, key), "notes")

        let login = try XCTUnwrap(request.login)
        XCTAssertEqual(try decrypt(login.username, key), "octocat")
        XCTAssertEqual(try decrypt(login.password, key), "hunter2")
        XCTAssertEqual(try decrypt(login.totp, key), "seed")
        let uris = try XCTUnwrap(login.uris)
        XCTAssertEqual(uris.count, 2)
        XCTAssertEqual(try decrypt(uris[0].uri, key), "https://github.com")
        XCTAssertEqual(uris[0].match, 0)
        XCTAssertNil(uris[1].match)

        let fields = try XCTUnwrap(request.fields)
        XCTAssertEqual(fields.count, 4)
        XCTAssertEqual(fields[0].type, 0)
        XCTAssertEqual(try decrypt(fields[0].value, key), "tv")
        XCTAssertEqual(fields[1].type, 1)
        XCTAssertEqual(try decrypt(fields[1].value, key), "hv")
        XCTAssertEqual(fields[2].type, 2)
        XCTAssertEqual(try decrypt(fields[2].value, key), "true")
        XCTAssertEqual(fields[3].type, 3)
        XCTAssertEqual(fields[3].linkedId, 100)
        XCTAssertNil(fields[3].value)
        XCTAssertEqual(try decrypt(fields[3].name, key), "linked f")

        let history = try XCTUnwrap(request.passwordHistory)
        XCTAssertEqual(history.count, 1)
        XCTAssertEqual(try decrypt(history[0].password, key), "old")
        XCTAssertEqual(history[0].lastUsedDate, "2024-01-01T00:00:00.000Z")
    }

    func testEncodesCardNoteAndIdentity() throws {
        let key = try SymmetricCryptoKey.generate()

        var card = PortableItem(type: .card, name: "Visa")
        card.card = PortableCard(
            cardholderName: "Octo", brand: "Visa", number: "4111",
            expMonth: "12", expYear: "2030", code: "123"
        )
        let cardRequest = try CipherEncoder(userKey: key).encode(card)
        XCTAssertEqual(cardRequest.type, 3)
        XCTAssertEqual(try decrypt(cardRequest.card?.number, key), "4111")
        XCTAssertEqual(try decrypt(cardRequest.card?.code, key), "123")

        let note = PortableItem(type: .secureNote, name: "note")
        let noteRequest = try CipherEncoder(userKey: key).encode(note)
        XCTAssertEqual(noteRequest.type, 2)
        XCTAssertNotNil(noteRequest.secureNote)

        var identity = PortableItem(type: .identity, name: "id")
        var portableIdentity = PortableIdentity()
        portableIdentity.firstName = "Octo"
        portableIdentity.email = "o@e.com"
        identity.identity = portableIdentity
        let identityRequest = try CipherEncoder(userKey: key).encode(identity)
        XCTAssertEqual(identityRequest.type, 4)
        XCTAssertEqual(try decrypt(identityRequest.identity?.firstName, key), "Octo")
        XCTAssertEqual(try decrypt(identityRequest.identity?.email, key), "o@e.com")
    }

    func testEmptyAndMissingFieldsMapToNil() throws {
        let key = try SymmetricCryptoKey.generate()
        let item = PortableItem(type: .login, name: "bare")
        let request = try CipherEncoder(userKey: key).encode(item)
        XCTAssertNil(request.notes)
        XCTAssertNil(request.fields)
        XCTAssertNil(request.passwordHistory)
        let login = try XCTUnwrap(request.login)
        XCTAssertNil(login.username)
        XCTAssertNil(login.uris)
    }
}
