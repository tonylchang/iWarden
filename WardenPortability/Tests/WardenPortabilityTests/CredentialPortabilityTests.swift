import Foundation
import WardenAPI
import WardenCrypto
import XCTest
@testable import WardenPortability

final class CredentialPortabilityTests: XCTestCase {
    private let date = "2026-11-09T12:34:56.000Z"

    private func vault() -> PortableVault {
        let passkeys = [
            PortablePasskey(credentialId: "credential-1", keyValue: "private-key-1", rpId: "example.test",
                userHandle: "AQIDBA", userName: "alice", userDisplayName: "Alice", counter: "17",
                rpName: "Example", discoverable: "true", creationDate: date),
            PortablePasskey(credentialId: "credential-2", keyValue: "private-key-2", rpId: "example.test",
                userHandle: nil, userName: "", counter: "0", discoverable: "false", creationDate: date),
        ]
        return PortableVault(items: [
            PortableItem(type: .login, name: "Passkeys", login: PortableLogin(password: "password", passkeys: passkeys)),
            PortableItem(type: .sshKey, name: "SSH", sshKey: PortableSshKey(privateKey: "OPENSSH-PRIVATE",
                publicKey: "ssh-ed25519 public", keyFingerprint: "SHA256:fingerprint")),
        ])
    }

    func testAllJSONModesPreservePasskeysAndSshMaterial() throws {
        let key = try SymmetricCryptoKey.generate()
        let original = vault()
        for (mode, unlock) in [
            (BitwardenJSONExporter.Mode.unencrypted, BitwardenJSONImporter.Unlock.none),
            (.accountEncrypted(key), .userKey(key)),
            (.passwordProtected(password: "export password"), .password("export password")),
        ] {
            let data = try BitwardenJSONExporter(mode: mode).serialize(original)
            XCTAssertEqual(try BitwardenJSONImporter().parse(data, unlock: unlock), original)
        }
    }

    func testDateMetadataStaysPlainWhileAllCredentialSecretsEncrypt() throws {
        let key = try SymmetricCryptoKey.generate()
        let data = try BitwardenJSONExporter(mode: .accountEncrypted(key)).serialize(vault())
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let items = try XCTUnwrap(root["items"] as? [[String: Any]])
        let login = try XCTUnwrap(items[0]["login"] as? [String: Any])
        let passkey = try XCTUnwrap((login["fido2Credentials"] as? [[String: Any]])?.first)
        XCTAssertEqual(passkey["creationDate"] as? String, date)
        for field in ["credentialId", "keyType", "keyAlgorithm", "keyCurve", "keyValue", "rpId",
                      "userHandle", "userName", "userDisplayName", "counter", "rpName", "discoverable"] {
            let encrypted = try XCTUnwrap(passkey[field] as? String)
            XCTAssertNotNil(try key.decryptUTF8(EncString(parsing: encrypted)), field)
        }
        XCTAssertFalse(String(decoding: data, as: UTF8.self).contains("OPENSSH-PRIVATE"))
    }

    func testCipherMappingPreservesCredentialsUnderAPerItemKey() throws {
        let userKey = try SymmetricCryptoKey.generate()
        let itemKey = try SymmetricCryptoKey.generate()
        for original in vault().items {
            let request = try CipherEncoder(userKey: itemKey).encode(original)
            XCTAssertEqual(request.login?.fido2Credentials?.first?.creationDate, original.login?.passkeys.first?.creationDate)
            var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(request)) as? [String: Any])
            object["id"] = "item"
            object["key"] = try userKey.encrypt(itemKey.keyMaterial).serialized
            let cipher = try JSONDecoder().decode(Cipher.self, from: JSONSerialization.data(withJSONObject: object))
            XCTAssertEqual(try CipherDecoder(userKey: userKey).decodeItem(cipher, folderNames: [:]), original)
        }
    }

    func testCorruptOrIncompleteCredentialMaterialAbortsImportAndExport() throws {
        let key = try SymmetricCryptoKey.generate()
        let data = try BitwardenJSONExporter(mode: .accountEncrypted(key)).serialize(vault())
        var root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        var items = try XCTUnwrap(root["items"] as? [[String: Any]])
        var login = try XCTUnwrap(items[0]["login"] as? [String: Any])
        var passkeys = try XCTUnwrap(login["fido2Credentials"] as? [[String: Any]])
        passkeys[0]["keyValue"] = "corrupt"
        login["fido2Credentials"] = passkeys
        items[0]["login"] = login
        root["items"] = items
        XCTAssertThrowsError(try BitwardenJSONImporter().parse(JSONSerialization.data(withJSONObject: root), unlock: .userKey(key)))
        let incomplete = PortableVault(items: [PortableItem(type: .sshKey, name: "Missing")])
        XCTAssertThrowsError(try BitwardenJSONExporter(mode: .unencrypted).serialize(incomplete))
        XCTAssertThrowsError(try CipherEncoder(userKey: key).encode(incomplete.items[0]))
        let missing = Data(#"{"encrypted":false,"items":[{"type":5,"name":"Missing","sshKey":{}}]}"#.utf8)
        XCTAssertThrowsError(try BitwardenJSONImporter().parse(missing))
        let malformed = Data(#"{"encrypted":false,"items":[{"type":1,"name":"Bad","login":{"fido2Credentials":"not-an-array"}}]}"#.utf8)
        XCTAssertThrowsError(try BitwardenJSONImporter().parse(malformed))
    }

    func testLegacyEncryptedDateIsRecoveredAndCorruptPrivateKeyStopsExport() throws {
        let key = try SymmetricCryptoKey.generate()
        let original = vault().items[0]
        var request = try CipherEncoder(userKey: key).encode(original)
        request.login?.fido2Credentials?[0].creationDate = try key.encrypt(Data(date.utf8)).serialized
        func cipher(_ request: CipherWriteRequest) throws -> Cipher {
            var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(request)) as? [String: Any])
            object["id"] = "legacy"
            return try JSONDecoder().decode(Cipher.self, from: JSONSerialization.data(withJSONObject: object))
        }
        XCTAssertEqual(try CipherDecoder(userKey: key).decodeItem(cipher(request), folderNames: [:]), original)
        request.login?.fido2Credentials?[0].keyValue = "corrupt"
        XCTAssertThrowsError(try CipherDecoder(userKey: key).decodeItem(cipher(request), folderNames: [:])) { error in
            XCTAssertEqual(error as? PortabilityError, .decryptionFailed)
        }
    }
}
