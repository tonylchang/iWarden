import Foundation
import WardenCrypto
import XCTest
@testable import WardenPortability

final class OnePassword1puxImporterTests: XCTestCase {

    /// Builds a `.1pux`-shaped ZIP from in-memory files via `/usr/bin/zip`.
    private func makeZip(_ files: [String: Data]) throws -> Data {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        for (name, data) in files {
            try data.write(to: directory.appendingPathComponent(name))
        }
        let output = directory.appendingPathComponent("export.1pux")
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/zip")
        process.currentDirectoryURL = directory
        process.arguments = ["-q", "export.1pux"] + Array(files.keys)
        try process.run()
        process.waitUntilExit()
        return try Data(contentsOf: output)
    }

    func testImportsLoginsNotesAndFields() throws {
        let json = """
        {"accounts":[{"vaults":[{"attrs":{"name":"Personal"},"items":[
          {"item":{"categoryUuid":"001","state":"active",
            "overview":{"title":"GitHub","url":"https://github.com"},
            "details":{"notesPlain":"n",
              "loginFields":[{"designation":"username","value":"octo"},{"designation":"password","value":"pw"}],
              "sections":[{"fields":[
                {"title":"one-time password","value":{"totp":"otpauth://x"}},
                {"title":"PIN","value":{"concealed":"1234"}},
                {"title":"note","value":{"string":"hi"}}
              ]}]}}},
          {"item":{"categoryUuid":"003","state":"active",
            "overview":{"title":"Secret"},"details":{"notesPlain":"a secret note"}}},
          {"item":{"categoryUuid":"001","state":"trashed",
            "overview":{"title":"Deleted"},"details":{}}}
        ]}]}]}
        """
        let zip = try makeZip(["export.data": Data(json.utf8)])
        let vault = try OnePassword1puxImporter().parse(zip)

        XCTAssertEqual(vault.folders.map(\.name), ["Personal"])
        XCTAssertEqual(vault.items.count, 2)  // trashed item skipped

        let login = try XCTUnwrap(vault.items.first { $0.name == "GitHub" })
        XCTAssertEqual(login.type, .login)
        XCTAssertEqual(login.folderName, "Personal")
        XCTAssertEqual(login.notes, "n")
        XCTAssertEqual(login.login?.username, "octo")
        XCTAssertEqual(login.login?.password, "pw")
        XCTAssertEqual(login.login?.totp, "otpauth://x")
        XCTAssertEqual(login.login?.uris.first?.uri, "https://github.com")
        XCTAssertTrue(login.customFields.contains { $0.name == "PIN" && $0.value == "1234" && $0.kind == .hidden })
        XCTAssertTrue(login.customFields.contains { $0.name == "note" && $0.value == "hi" && $0.kind == .text })
        // The TOTP field is pulled into login.totp, not left as a custom field.
        XCTAssertFalse(login.customFields.contains { $0.name == "one-time password" })

        let note = try XCTUnwrap(vault.items.first { $0.name == "Secret" })
        XCTAssertEqual(note.type, .secureNote)
        XCTAssertEqual(note.notes, "a secret note")
        XCTAssertNil(note.login)
    }

    private func importItems(_ items: String) throws -> [PortableItem] {
        let json = #"{"accounts":[{"vaults":[{"attrs":{"name":"P"},"items":["# + items + "]}]}]}"
        return try OnePassword1puxImporter().parse(makeZip(["export.data": Data(json.utf8)])).items
    }

    private func value(_ name: String, in item: PortableItem) -> String? {
        item.customFields.first { $0.name == name }?.value
    }

    func testCardMapsToCardAndKeepsOtherFields() throws {
        let item = try XCTUnwrap(importItems(#"""
        {"categoryUuid":"002","state":"active","favIndex":1,"overview":{"title":"Visa","tags":["Bank","Travel"]},
         "details":{"loginFields":[],"sections":[{"title":"","fields":[
          {"title":"cardholder name","id":"cardholder","value":{"string":"A B"}},
          {"title":"type","id":"type","value":{"creditCardType":"mc"}},
          {"title":"number","id":"ccnum","value":{"creditCardNumber":"5555555555554444"}},
          {"title":"verification number","id":"cvv","value":{"concealed":"123"}},
          {"title":"expiry date","id":"expiry","value":{"monthYear":202903}},
          {"title":"valid from","id":"validFrom","value":{"monthYear":202401}},
          {"title":"PIN","id":"pin","value":{"concealed":"9876"}}]}]}}
        """#).first)
        XCTAssertEqual(item.type, .card)
        XCTAssertTrue(item.favorite)
        XCTAssertEqual(item.card, PortableCard(cardholderName: "A B", brand: "Mastercard", number: "5555555555554444",
                                               expMonth: "3", expYear: "2029", code: "123"))
        XCTAssertEqual(value("valid from", in: item), "01/2024")
        XCTAssertEqual(item.customFields.first { $0.name == "PIN" }?.kind, .hidden)
        XCTAssertEqual(value("tags", in: item), "Bank, Travel")
        XCTAssertEqual(item.customFields.count, 3, "mapped values are not duplicated as fields")
    }

    func testIdentityMapsNameEmailAndAddress() throws {
        let item = try XCTUnwrap(importItems(#"""
        {"categoryUuid":"004","state":"active","overview":{"title":"Me"},"details":{"sections":[{"title":"","fields":[
          {"title":"first name","id":"firstname","value":{"string":"Ada"}},
          {"title":"last name","id":"lastname","value":{"string":"L"}},
          {"title":"birth date","id":"birthdate","value":{"date":1577880060}},
          {"title":"address","id":"address","value":{"address":{"street":"1 Main","city":"X","country":"us","zip":"12345","state":"CA"}}},
          {"title":"email","id":"email","value":{"email":{"email_address":"ada@example.com","provider":null}}},
          {"title":"icq","id":"icq","value":{"string":""}}]}]}}
        """#).first)
        XCTAssertEqual(item.type, .identity)
        XCTAssertEqual(item.identity?.firstName, "Ada")
        XCTAssertEqual(item.identity?.lastName, "L")
        XCTAssertEqual(item.identity?.email, "ada@example.com")
        XCTAssertEqual(item.identity?.address1, "1 Main")
        XCTAssertEqual(item.identity?.postalCode, "12345")
        XCTAssertEqual(item.identity?.country, "US")
        XCTAssertEqual(item.customFields.map(\.name), ["birth date"])
        XCTAssertEqual(value("birth date", in: item), "2020-01-01")
    }

    func testPasswordCategoryKeepsPasswordAndHistory() throws {
        let item = try XCTUnwrap(importItems(#"""
        {"categoryUuid":"005","state":"active","overview":{"title":"Bare"},"details":{"password":"s3cret","loginFields":[],
         "sections":[],"passwordHistory":[{"value":"old","time":1577880000},{"value":"newer","time":1600000000}]}}
        """#).first)
        XCTAssertEqual(item.type, .login)
        XCTAssertEqual(item.login?.password, "s3cret")
        XCTAssertEqual(item.passwordHistory?.map(\.password), ["newer", "old"])
        XCTAssertEqual(item.passwordHistory?.last?.lastUsedDate, "2020-01-01T12:00:00Z")
    }

    func testUndesignatedAndUnknownValuesBecomeFields() throws {
        let item = try XCTUnwrap(importItems(#"""
        {"categoryUuid":"001","state":"active","overview":{"title":"Site"},"details":{
         "loginFields":[{"designation":"username","value":"u","name":"user","fieldType":"T"},
          {"designation":"password","value":"p","name":"pass","fieldType":"P"},
          {"designation":"","value":"1234","name":"branch","fieldType":"T"},
          {"designation":"","value":"answer","name":"secret","fieldType":"P"},
          {"designation":"","value":"\u2713","name":"remember","fieldType":"C"}],
         "sections":[{"fields":[
          {"title":"first code","id":"a","value":{"totp":"otpauth://one"}},
          {"title":"second code","id":"b","value":{"totp":"otpauth://two"}},
          {"title":"scan","id":"c","value":{"file":{"fileName":"scan.pdf","documentId":"d","decryptedSize":4}}},
          {"title":"future","id":"d","value":{"someNewType":{"a":"b"}}}]}]}}
        """#).first)
        XCTAssertEqual(item.login?.username, "u")
        XCTAssertEqual(item.login?.password, "p")
        XCTAssertEqual(item.login?.totp, "otpauth://one")
        XCTAssertEqual(value("second code", in: item), "otpauth://two")
        XCTAssertEqual(value("branch", in: item), "1234")
        XCTAssertEqual(item.customFields.first { $0.name == "secret" }?.kind, .hidden)
        XCTAssertEqual(value("remember", in: item), "true")
        XCTAssertEqual(value("scan (file not imported)", in: item), "scan.pdf")
        XCTAssertEqual(value("future", in: item), #"{"a":"b"}"#)
        XCTAssertEqual(item.customFields.first { $0.name == "future" }?.kind, .hidden)
    }

    func testSshKeyConvertsEd25519AndKeepsAnyOtherKeyInFields() throws {
        // RFC 8410 section 10.3's example key.
        let ed25519 = "-----BEGIN PRIVATE KEY-----\\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\\n-----END PRIVATE KEY-----\\n"
        func item(_ pem: String) throws -> PortableItem {
            try XCTUnwrap(importItems("""
            {"categoryUuid":"114","state":"active","overview":{"title":"Key"},"details":{"sections":[{"title":"","fields":[
              {"title":"private key","id":"private_key","value":{"sshKey":{"privateKey":"\(pem)",
               "metadata":{"publicKey":"ssh-x AAAA","fingerprint":"SHA256:abc","keyType":"x"}}}}]}]}}
            """).first)
        }
        let converted = try item(ed25519)
        XCTAssertEqual(converted.type, .sshKey)
        let key = try SshKey(openSSHPrivateKey: XCTUnwrap(converted.sshKey?.privateKey))
        XCTAssertEqual(key.publicKeyAuthorizedLine, converted.sshKey?.publicKey)
        // The public half published with that example.
        XCTAssertEqual(key.publicKeyBlob.suffix(32).base64EncodedString(), "Gb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=")
        XCTAssertTrue(converted.customFields.isEmpty)

        let kept = try item("-----BEGIN PRIVATE KEY-----\\nAAAA\\n-----END PRIVATE KEY-----\\n")
        XCTAssertEqual(kept.type, .login)
        XCTAssertEqual(kept.customFields.first { $0.name == "private key" }?.kind, .hidden)
        XCTAssertEqual(value("private key", in: kept)?.contains("AAAA"), true)
        XCTAssertEqual(value("public key", in: kept), "ssh-x AAAA")
        XCTAssertEqual(value("fingerprint", in: kept), "SHA256:abc")
    }

    func testNotAZipThrows() {
        XCTAssertThrowsError(try OnePassword1puxImporter().parse(Data("not a zip".utf8)))
    }

    func testZipWithoutExportDataThrows() throws {
        let zip = try makeZip(["readme.txt": Data("hello".utf8)])
        XCTAssertThrowsError(try OnePassword1puxImporter().parse(zip))
    }
}
