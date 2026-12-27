import Foundation
import WardenAPI
import XCTest
@testable import WardenPortability

final class CSVFormatsTests: XCTestCase {

    // MARK: Bitwarden CSV

    func testBitwardenCSVRoundTrip() throws {
        var login = PortableItem(
            type: .login, name: "GitHub", notes: "n", favorite: true, reprompt: true, folderName: "Work"
        )
        login.login = PortableLogin(
            username: "octo", password: "pw", totp: "seed",
            uris: [PortableURI(uri: "https://github.com", match: nil)]
        )
        login.customFields = [PortableCustomField(name: "q", value: "a", kind: .text)]
        let note = PortableItem(type: .secureNote, name: "Wifi", notes: "ssid")
        let vault = PortableVault(folders: [PortableFolder(name: "Work")], items: [login, note])

        let exporter = BitwardenCSVExporter()
        let data = try exporter.serialize(vault)
        XCTAssertEqual(exporter.skippedCount, 0)

        let imported = try BitwardenCSVImporter().parse(data)
        XCTAssertEqual(imported.items.count, 2)

        let gh = try XCTUnwrap(imported.items.first { $0.name == "GitHub" })
        XCTAssertEqual(gh.type, .login)
        XCTAssertEqual(gh.favorite, true)
        XCTAssertEqual(gh.reprompt, true)
        XCTAssertEqual(gh.folderName, "Work")
        XCTAssertEqual(gh.notes, "n")
        XCTAssertEqual(gh.login?.username, "octo")
        XCTAssertEqual(gh.login?.password, "pw")
        XCTAssertEqual(gh.login?.totp, "seed")
        XCTAssertEqual(gh.login?.uris.first?.uri, "https://github.com")
        XCTAssertEqual(gh.customFields.first?.name, "q")
        XCTAssertEqual(gh.customFields.first?.value, "a")

        let wifi = try XCTUnwrap(imported.items.first { $0.name == "Wifi" })
        XCTAssertEqual(wifi.type, .secureNote)
        XCTAssertEqual(wifi.notes, "ssid")
        XCTAssertEqual(imported.folders.map(\.name), ["Work"])
    }

    func testBitwardenCSVSkipsCardsAndIdentities() throws {
        var card = PortableItem(type: .card, name: "Visa")
        card.card = PortableCard(
            cardholderName: nil, brand: nil, number: "4111", expMonth: nil, expYear: nil, code: nil
        )
        let exporter = BitwardenCSVExporter()
        let data = try exporter.serialize(PortableVault(items: [card]))
        XCTAssertEqual(exporter.skippedCount, 1)
        XCTAssertTrue(try BitwardenCSVImporter().parse(data).items.isEmpty)
    }

    // MARK: LastPass

    func testLastPassCSVImport() throws {
        let csv = """
        url,username,password,totp,extra,name,grouping,fav
        https://example.com,alice,secret,,note text,Example,Personal,1
        http://sn,,,,secure note body,My Note,Personal,0
        """
        let vault = try LastPassCSVImporter().parse(Data(csv.utf8))
        XCTAssertEqual(vault.items.count, 2)

        let login = try XCTUnwrap(vault.items.first { $0.name == "Example" })
        XCTAssertEqual(login.type, .login)
        XCTAssertEqual(login.login?.username, "alice")
        XCTAssertEqual(login.login?.uris.first?.uri, "https://example.com")
        XCTAssertEqual(login.notes, "note text")
        XCTAssertEqual(login.folderName, "Personal")
        XCTAssertEqual(login.favorite, true)

        let note = try XCTUnwrap(vault.items.first { $0.name == "My Note" })
        XCTAssertEqual(note.type, .secureNote)
        XCTAssertEqual(note.notes, "secure note body")
        XCTAssertNil(note.login)
        XCTAssertEqual(vault.folders.map(\.name), ["Personal"])
    }

    // MARK: Apple Passwords

    func testApplePasswordsCSVImport() throws {
        let csv = """
        Title,URL,Username,Password,Notes,OTPAuth
        Example,https://example.com,bob,pw,my note,otpauth://totp/Example:bob?secret=ABC
        """
        let vault = try ApplePasswordsCSVImporter().parse(Data(csv.utf8))
        let item = try XCTUnwrap(vault.items.first)
        XCTAssertEqual(item.name, "Example")
        XCTAssertEqual(item.type, .login)
        XCTAssertEqual(item.login?.username, "bob")
        XCTAssertEqual(item.login?.uris.first?.uri, "https://example.com")
        XCTAssertEqual(item.login?.totp, "otpauth://totp/Example:bob?secret=ABC")
        XCTAssertEqual(item.notes, "my note")
    }

    // MARK: 1Password

    func testOnePasswordCSVImportPreservesUnmappedColumns() throws {
        let csv = """
        Title,Username,Password,URL,Notes,Type,PIN
        Bank,carol,pw,https://bank.com,notes,Login,1234
        """
        let vault = try OnePasswordCSVImporter().parse(Data(csv.utf8))
        let item = try XCTUnwrap(vault.items.first)
        XCTAssertEqual(item.name, "Bank")
        XCTAssertEqual(item.login?.username, "carol")
        XCTAssertEqual(item.login?.uris.first?.uri, "https://bank.com")
        // Unmapped "PIN" is preserved; mapped "Type" is not.
        let pin = try XCTUnwrap(item.customFields.first { $0.name == "PIN" })
        XCTAssertEqual(pin.value, "1234")
        XCTAssertFalse(item.customFields.contains { $0.name.lowercased() == "type" })
    }

    func testMalformedCSVThrows() {
        // An unterminated quoted field is malformed.
        XCTAssertThrowsError(try BitwardenCSVImporter().parse(Data("a,b\n\"unterminated".utf8)))
    }

    // MARK: Format-signature validation (Round 4 E.5)

    func testImportersRejectMismatchedFormats() throws {
        let lastpass = Data("url,username,password,totp,extra,name,grouping,fav\nhttps://x,a,b,,,X,Group,0\n".utf8)
        let bitwarden = Data("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,X,,,0,https://x,a,b,\n".utf8)
        let apple = Data("Title,URL,Username,Password,Notes,OTPAuth\nX,https://x,a,b,,\n".utf8)

        // The E.5 defect: a LastPass CSV under the Bitwarden source must be rejected.
        XCTAssertThrowsError(try BitwardenCSVImporter().parse(lastpass))
        // And the symmetric mismatches.
        XCTAssertThrowsError(try LastPassCSVImporter().parse(bitwarden))
        XCTAssertThrowsError(try ApplePasswordsCSVImporter().parse(lastpass))
        XCTAssertThrowsError(try OnePasswordCSVImporter().parse(bitwarden))

        // Each still accepts its own format.
        XCTAssertNoThrow(try BitwardenCSVImporter().parse(bitwarden))
        XCTAssertNoThrow(try LastPassCSVImporter().parse(lastpass))
        XCTAssertNoThrow(try ApplePasswordsCSVImporter().parse(apple))
    }
}
