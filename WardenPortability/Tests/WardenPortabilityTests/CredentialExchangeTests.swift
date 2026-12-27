import AuthenticationServices
import CryptoKit
import Foundation
import WardenCrypto
import XCTest
@testable import WardenPortability

final class CredentialExchangeTests: XCTestCase {
    private func payload(_ items: [ASImportableItem], collections: [ASImportableCollection] = []) -> ASExportedCredentialData {
        .init(accounts: [.init(id: Data([1]), userName: "fixture", email: "fixture@example.test",
            collections: collections, items: items)], formatVersion: .v1,
            exporterRelyingPartyIdentifier: "example.test", exporterDisplayName: "Fixture", timestamp: Date(timeIntervalSince1970: 0))
    }
    private func item(_ credentials: [ASImportableCredential]) -> ASImportableItem {
        var item = ASImportableItem(id: Data([2]), created: Date(), lastModified: Date(), title: "日本語 🔑",
            favorite: true, credentials: credentials)
        item.created = nil; item.lastModified = nil
        return item
    }
    private func field(_ text: String) -> ASImportableEditableField { .init(id: nil, fieldType: .string, value: text) }
    private func b64(_ value: Data) -> String {
        value.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    func testExactUnicodePasswordNotesAndFoldersRoundTrip() throws {
        let original = PortableVault(folders: [.init(name: "旅行 / Work")], items: [
            .init(type: .login, name: "日本語 🔑", notes: "\n Secret note\t", favorite: true, folderName: "旅行 / Work",
                login: .init(username: "  é@example.test ", password: " \t密碼\n", uris: [.init(uri: "https://example.test/path")])),
            .init(type: .secureNote, name: "Note", notes: ""),
        ])
        let exported = try CredentialExchangeAdapter.write(original, accountID: "fixture", email: "fixture@example.test")
        XCTAssertEqual(exported.omissions.count, 1)
        XCTAssertTrue(exported.omissions[0].contains("match settings"))
        let restored = try CredentialExchangeAdapter.read(exported.data)
        XCTAssertTrue(restored.omissions.isEmpty)
        XCTAssertEqual(restored.vault, original)
        XCTAssertNil(exported.data.accounts[0].items[0].created)
    }

    func testRFC6238VectorsAcrossNativeMapping() throws {
        for (algorithm, secret, expected) in [
            (ASImportableCredential.TOTP.Algorithm.sha1, "12345678901234567890", "94287082"),
            (.sha256, "12345678901234567890123456789012", "46119246"),
            (.sha512, "1234567890123456789012345678901234567890123456789012345678901234", "90693936"),
        ] {
            let totp = ASImportableCredential.TOTP(secret: Data(secret.utf8), period: 30, digits: 8,
                userName: "é:+/?", algorithm: algorithm, issuer: "Example & Co")
            let native = payload([item([.totp(totp)])])
            let imported = try CredentialExchangeAdapter.read(native)
            let text = try XCTUnwrap(imported.vault.items.first?.login?.totp)
            let generator = try XCTUnwrap(TotpGenerator(bitwardenField: text))
            XCTAssertEqual(generator.code(at: Date(timeIntervalSince1970: 59)), expected)
            let exported = try CredentialExchangeAdapter.write(imported.vault, accountID: "fixture", email: "fixture@example.test")
            guard case .totp(let restored) = exported.data.accounts[0].items[0].credentials[0] else { return XCTFail() }
            XCTAssertEqual(restored, totp)
        }
    }

    func testRestoredPKCS8PasskeySignsAgainstKnownP256GeneratorPoint() throws {
        // Independent SEC 2 generator: private scalar 1, public point G.
        let der = Data(hex: "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104200000000000000000000000000000000000000000000000000000000000000001a144034200046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
        let publicKey = try P256.Signing.PublicKey(x963Representation: Data(hex: "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"))
        let passkey = ASImportableCredential.Passkey(credentialID: Data([0, 255, 128]), relyingPartyIdentifier: "example.test",
            userName: "é", userDisplayName: "Fixture", userHandle: Data([255, 0]), key: der)
        let imported = try CredentialExchangeAdapter.read(payload([item([.passkey(passkey)])]), importedAt: Date(timeIntervalSince1970: 0))
        XCTAssertEqual(imported.vault.items[0].login?.passkeys[0].keyValue, b64(der))
        XCTAssertEqual(imported.vault.items[0].login?.passkeys[0].creationDate, "1970-01-01T00:00:00.000Z")
        let exported = try CredentialExchangeAdapter.write(imported.vault, accountID: "fixture", email: "fixture@example.test")
        guard case .passkey(let restored) = exported.data.accounts[0].items[0].credentials[0] else { return XCTFail() }
        XCTAssertEqual(restored, passkey)
        let key = try P256.Signing.PrivateKey(derRepresentation: restored.key)
        let assertion = Data(repeating: 42, count: 69)
        XCTAssertTrue(publicKey.isValidSignature(try key.signature(for: assertion), for: assertion))
    }

    func testMalformedPasskeyFailsClosedWithoutLeakingData() throws {
        let bad = ASImportableCredential.Passkey(credentialID: Data([1]), relyingPartyIdentifier: "example.test",
            userName: "fixture", userDisplayName: "Fixture", userHandle: Data([1]), key: Data("invalid-private-secret".utf8))
        XCTAssertThrowsError(try CredentialExchangeAdapter.read(payload([item([.passkey(bad)])]))) { error in
            XCTAssertEqual(error as? CredentialExchangeAdapter.Failure, .invalidPasskey)
            XCTAssertFalse(error.localizedDescription.contains("invalid-private-secret"))
        }
    }

    func testBareSEC1AndTrailingGarbageCannotMasqueradeAsCEFPrivateKeys() throws {
        let der = P256.Signing.PrivateKey().derRepresentation
        for invalid in [Data(der.suffix(109)), der + Data([0])] {
            let passkey = ASImportableCredential.Passkey(credentialID: Data([1]), relyingPartyIdentifier: "example.test",
                userName: "fixture", userDisplayName: "Fixture", userHandle: Data([1]), key: invalid)
            XCTAssertThrowsError(try CredentialExchangeAdapter.read(payload([item([.passkey(passkey)])])))
        }
    }

    func testUnsupportedPoliciesAlgorithmsAndCountersAreDisclosed() throws {
        var login = PortableLogin(username: "fixture", totp: "otpauth://totp/test?secret=MY&algorithm=MD5",
            uris: [.init(uri: "https://example.test", match: 4), .init(uri: "https://never.test", match: 5)])
        login.passkeys = [.init(credentialId: "AQ", keyValue: "AQ", rpId: "example.test", counter: "7")]
        let exported = try CredentialExchangeAdapter.write(.init(items: [
            .init(type: .login, name: "Fixture", reprompt: true, login: login,
                customFields: [.init(name: "secret field", value: "secret value", kind: .hidden)]),
            .init(type: .sshKey, name: "SSH", sshKey: .init(privateKey: "secret key")),
        ]), accountID: "fixture", email: "fixture@example.test")
        XCTAssertEqual(exported.data.accounts[0].items.count, 1)
        XCTAssertEqual(exported.data.accounts[0].items[0].credentials.count, 1)
        XCTAssertNil(exported.data.accounts[0].items[0].scope)
        XCTAssertEqual(exported.omissions.count, 7)
        XCTAssertFalse(exported.omissions.joined().contains("secret value"))
    }

    func testDuplicateAndCrossAccountCollectionLinksNeverMisfile() throws {
        let one = item([.note(.init(content: field("note")))])
        XCTAssertThrowsError(try CredentialExchangeAdapter.read(payload([one, one])))
        let foreign = ASImportableCollection(id: Data([3]), created: nil, lastModified: nil, title: "Foreign",
            items: [.init(item: one.id, account: Data([99]))])
        let imported = try CredentialExchangeAdapter.read(payload([one], collections: [foreign]))
        XCTAssertNil(imported.vault.items[0].folderName)
        XCTAssertTrue(imported.omissions.contains { $0.contains("cross-account") })
        let duplicateName = ASImportableCollection(id: Data([4]), created: nil, lastModified: nil, title: "Foreign", items: [])
        let combined = try CredentialExchangeAdapter.read(payload([one], collections: [foreign, duplicateName]))
        XCTAssertEqual(combined.vault.folders.count, 1)
        XCTAssertTrue(combined.omissions.contains { $0.contains("same-named") })
    }

    func testInputBudgetsIncludeUnsupportedCredentialsAndNesting() throws {
        let enormous = item([.note(.init(content: field(String(repeating: "a", count: 2 * 1024 * 1024 + 1))))])
        XCTAssertThrowsError(try CredentialExchangeAdapter.read(payload([enormous]))) { error in
            XCTAssertEqual(error as? CredentialExchangeAdapter.Failure, .tooLarge)
        }
        var collection = ASImportableCollection(id: Data([1]), created: nil, lastModified: nil, title: "Leaf", items: [])
        for i in 2...12 { collection = .init(id: Data([UInt8(i)]), created: nil, lastModified: nil, title: "Folder", items: [], subcollections: [collection]) }
        XCTAssertThrowsError(try CredentialExchangeAdapter.read(payload([], collections: [collection])))
    }

    func testNativeCodableRejectsUnknownFormatVersion() throws {
        let data = try JSONEncoder().encode(payload([]))
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        // Native Codable owns schema decoding; unknown future versions are
        // rejected before reaching the typed adapter.
        let versionKey = try XCTUnwrap(object.keys.first { $0.lowercased().contains("version") })
        object[versionKey] = ["major": 999, "minor": 0]
        XCTAssertThrowsError(try JSONDecoder().decode(ASExportedCredentialData.self, from: JSONSerialization.data(withJSONObject: object)))
    }

    func testIndependentFIDO10VectorThroughNativeDecoder() throws {
        // Generated fixture following the March 2026 FIDO CXF 1.0 errata,
        // sections 3.1, 3.2, 3.3.3, 3.3.9 and 3.3.16. No writer under test
        // constructs these bytes. Dates use the spec's Unix epoch convention.
        let json = Data(#"""
        {"version":{"major":1,"minor":0},"exporterRpId":"example.test",
         "exporterDisplayName":"Fixture","timestamp":1794268800,
         "accounts":[{"id":"AQ","username":"fixture","email":"fixture@example.test","collections":[],
          "items":[{"id":"Ag","title":"Independent","credentials":[
           {"type":"basic-auth","username":{"fieldType":"string","value":" é "},
            "password":{"fieldType":"concealed-string","value":" pass\t\n"}},
           {"type":"note","content":{"fieldType":"string","value":"Private note"}},
           {"type":"totp","secret":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ","period":30,"digits":8,"algorithm":"sha1"}
          ]}]}]}
        """#.utf8)
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .secondsSince1970
        let native = try decoder.decode(ASExportedCredentialData.self, from: json)
        let imported = try CredentialExchangeAdapter.read(native)
        let login = try XCTUnwrap(imported.vault.items.first?.login)
        XCTAssertEqual(login.username, " é "); XCTAssertEqual(login.password, " pass\t\n")
        XCTAssertEqual(imported.vault.items.first?.notes, "Private note")
        XCTAssertEqual(TotpGenerator(bitwardenField: try XCTUnwrap(login.totp))?.code(at: Date(timeIntervalSince1970: 59)), "94287082")
    }
}

private extension Data {
    init(hex: String) {
        self.init(stride(from: 0, to: hex.count, by: 2).map { offset in
            let start = hex.index(hex.startIndex, offsetBy: offset)
            return UInt8(hex[start..<hex.index(start, offsetBy: 2)], radix: 16)!
        })
    }
}
