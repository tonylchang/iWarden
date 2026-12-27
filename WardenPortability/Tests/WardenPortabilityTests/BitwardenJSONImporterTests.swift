import Foundation
import WardenAPI
import WardenCrypto
import XCTest
@testable import WardenPortability

final class BitwardenJSONImporterTests: XCTestCase {

    /// A vault where every item carries its type payload, so an export →
    /// import round trip is an exact identity (no nil-vs-empty ambiguity).
    private func makeVault() -> PortableVault {
        var login = PortableItem(
            type: .login, name: "GitHub", notes: "personal", favorite: true, reprompt: true, folderName: "Work"
        )
        login.login = PortableLogin(
            username: "octocat", password: "hunter2",
            totp: "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP",
            uris: [PortableURI(uri: "https://github.com", match: 0), PortableURI(uri: "https://gist.github.com", match: nil)]
        )
        login.customFields = [
            PortableCustomField(name: "text f", value: "tv", kind: .text),
            PortableCustomField(name: "hidden f", value: "hv", kind: .hidden),
            PortableCustomField(name: "bool f", value: "true", kind: .boolean),
            PortableCustomField(name: "linked f", value: nil, kind: .linked, linkedId: 100),
        ]
        login.passwordHistory = [
            PortablePasswordHistoryEntry(lastUsedDate: "2024-01-01T00:00:00.000Z", password: "old1"),
        ]

        var note = PortableItem(type: .secureNote, name: "Wifi", notes: "SSID + key")
        note.login = nil

        var card = PortableItem(type: .card, name: "Visa")
        card.card = PortableCard(
            cardholderName: "Octo Cat", brand: "Visa", number: "4111111111111111",
            expMonth: "12", expYear: "2030", code: "123"
        )

        var identity = PortableItem(type: .identity, name: "Home", folderName: "Work")
        var id = PortableIdentity()
        id.firstName = "Octo"
        id.lastName = "Cat"
        id.email = "octo@example.com"
        identity.identity = id

        return PortableVault(folders: [PortableFolder(name: "Work")], items: [login, note, card, identity])
    }

    func testUnencryptedRoundTrip() throws {
        let vault = makeVault()
        let data = try BitwardenJSONExporter(mode: .unencrypted).serialize(vault)
        XCTAssertEqual(try BitwardenJSONImporter.inspect(data), .unencrypted)
        let imported = try BitwardenJSONImporter().parse(data, unlock: .none)
        XCTAssertEqual(imported, vault)
    }

    func testAccountEncryptedRoundTrip() throws {
        let key = try SymmetricCryptoKey.generate()
        let vault = makeVault()
        let data = try BitwardenJSONExporter(mode: .accountEncrypted(key)).serialize(vault)
        XCTAssertEqual(try BitwardenJSONImporter.inspect(data), .accountEncrypted)
        let imported = try BitwardenJSONImporter().parse(data, unlock: .userKey(key))
        XCTAssertEqual(imported, vault)
    }

    func testAccountEncryptedWrongKeyThrows() throws {
        let data = try BitwardenJSONExporter(mode: .accountEncrypted(try SymmetricCryptoKey.generate())).serialize(makeVault())
        let otherKey = try SymmetricCryptoKey.generate()
        XCTAssertThrowsError(try BitwardenJSONImporter().parse(data, unlock: .userKey(otherKey)))
    }

    func testPasswordProtectedRoundTrip() throws {
        let vault = makeVault()
        let data = try BitwardenJSONExporter(mode: .passwordProtected(password: "s3cret")).serialize(vault)
        XCTAssertEqual(try BitwardenJSONImporter.inspect(data), .passwordProtected)
        let imported = try BitwardenJSONImporter().parse(data, unlock: .password("s3cret"))
        XCTAssertEqual(imported, vault)
    }

    func testPasswordProtectedWrongPasswordThrows() throws {
        let data = try BitwardenJSONExporter(mode: .passwordProtected(password: "right")).serialize(makeVault())
        XCTAssertThrowsError(try BitwardenJSONImporter().parse(data, unlock: .password("wrong")))
    }

    func testEncryptedFileWithoutUnlockThrows() throws {
        let key = try SymmetricCryptoKey.generate()
        let account = try BitwardenJSONExporter(mode: .accountEncrypted(key)).serialize(makeVault())
        XCTAssertThrowsError(try BitwardenJSONImporter().parse(account, unlock: .none))

        let password = try BitwardenJSONExporter(mode: .passwordProtected(password: "p")).serialize(makeVault())
        XCTAssertThrowsError(try BitwardenJSONImporter().parse(password, unlock: .none))
    }

    func testMalformedInputThrowsNotCrashes() throws {
        XCTAssertThrowsError(try BitwardenJSONImporter().parse(Data("not json".utf8)))
        XCTAssertThrowsError(try BitwardenJSONImporter().parse(Data("[1,2,3]".utf8)))  // array, not object
        // A wrong-typed items field is tolerated (parsed as empty), not a crash.
        let odd = try BitwardenJSONImporter().parse(Data(#"{"encrypted":false,"items":"nope"}"#.utf8))
        XCTAssertTrue(odd.items.isEmpty)
    }

    func testUnencryptedWithNoItemsOrFolders() throws {
        let data = Data(#"{"encrypted":false}"#.utf8)
        let vault = try BitwardenJSONImporter().parse(data)
        XCTAssertTrue(vault.items.isEmpty)
        XCTAssertTrue(vault.folders.isEmpty)
    }

    // MARK: Hostile KDF parameters

    /// An import file is untrusted, and the key derivation runs *before* the
    /// password is checked — so an unbounded iteration count is a free hang
    /// (2^32-1 rounds is roughly 24 minutes of pegged CPU, with no cancel).
    /// The bound must be rejected up front, not survived.
    func testOutOfRangeKdfIterationsAreRejectedBeforeDeriving() throws {
        for iterations in [UInt32.max, KdfBounds.maxPbkdf2Iterations + 1, 1, 0] {
            let json = """
            {"encrypted":true,"passwordProtected":true,"kdfType":0,
             "kdfIterations":\(iterations),"salt":"c2FsdA==",
             "encKeyValidation_DO_NOT_EDIT":"2.AAAA|AAAA|AAAA","data":"2.AAAA|AAAA|AAAA"}
            """
            let data = Data(json.utf8)
            XCTAssertThrowsError(
                try BitwardenJSONImporter().parse(data, unlock: .password("hunter2")),
                "kdfIterations \(iterations) must be refused"
            ) { error in
                guard case PortabilityError.malformedData(let reason) = error else {
                    return XCTFail("expected malformedData, got \(error)")
                }
                XCTAssertTrue(reason.contains("KDF iterations"), reason)
            }
        }
    }

    /// The bound must not reject a real export: Bitwarden writes 600,000.
    func testInRangeKdfIterationsAreAccepted() throws {
        let json = """
        {"encrypted":true,"passwordProtected":true,"kdfType":0,
         "kdfIterations":600000,"salt":"c2FsdA==",
         "encKeyValidation_DO_NOT_EDIT":"2.AAAA|AAAA|AAAA","data":"2.AAAA|AAAA|AAAA"}
        """
        // The blobs are junk, so this still fails — but on decryption, which
        // means the parameters themselves were accepted and the KDF ran.
        XCTAssertThrowsError(try BitwardenJSONImporter().parse(Data(json.utf8), unlock: .password("hunter2"))) { error in
            if case PortabilityError.malformedData(let reason) = error {
                XCTAssertFalse(reason.contains("KDF iterations"), "600k must be in range, got: \(reason)")
            }
        }
    }
}
