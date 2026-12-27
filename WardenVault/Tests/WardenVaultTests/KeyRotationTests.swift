import Foundation
import WardenCrypto
import XCTest
@testable import WardenVault

final class KeyRotationTests: XCTestCase {
    private func enc(_ value: String, _ key: SymmetricCryptoKey) throws -> String {
        try key.encrypt(Data(value.utf8)).serialized
    }

    func testBuildPayloadReencryptsPersonalItemsUnderNewKey() throws {
        let oldKey = try SymmetricCryptoKey.generate()
        let newKey = try SymmetricCryptoKey.generate()

        let rawSync: [String: Any] = [
            "ciphers": [
                ["id": "c1", "organizationId": NSNull(), "type": 1,
                 "name": try enc("Personal Login", oldKey),
                 "login": ["password": try enc("s3cret", oldKey)]],
                ["id": "c2", "organizationId": "org1", "type": 1,
                 "name": try enc("Org Item", oldKey)], // must be excluded — stays under org key
            ],
            "folders": [["id": "f1", "name": try enc("Work", oldKey)]],
            "sends": [],
            "profile": ["id": "p1"],
        ]
        let payloadData = try KeyRotation.buildPayload(
            rawSync: JSONSerialization.data(withJSONObject: rawSync),
            oldUserKey: oldKey, newUserKey: newKey,
            masterPasswordUnlock: .init(
                kdfType: 0, kdfIterations: 600_000, kdfMemory: nil, kdfParallelism: nil,
                email: "u@e.c", masterKeyAuthenticationHash: "hash", masterKeyEncryptedUserKey: "2.newprotected"
            ),
            accountPublicKey: "pub", userKeyEncryptedAccountPrivateKey: "2.priv",
            oldMasterKeyAuthenticationHash: "hash"
        )
        let payload = try XCTUnwrap(JSONSerialization.jsonObject(with: payloadData) as? [String: Any])
        let accountData = try XCTUnwrap(payload["accountData"] as? [String: Any])
        let ciphers = try XCTUnwrap(accountData["ciphers"] as? [[String: Any]])

        // Only the personal cipher survives; the org-owned one is excluded.
        XCTAssertEqual(ciphers.count, 1)
        XCTAssertEqual(ciphers[0]["id"] as? String, "c1")
        XCTAssertEqual(ciphers[0]["encryptedFor"] as? String, "p1", "sync read objects omit the write-side owner binding")

        // Its fields now decrypt under the NEW key and no longer under the old.
        let name = try XCTUnwrap(ciphers[0]["name"] as? String)
        XCTAssertEqual(try newKey.decryptUTF8(EncString(parsing: name)), "Personal Login")
        XCTAssertThrowsError(try oldKey.decryptUTF8(EncString(parsing: name)))
        let login = try XCTUnwrap(ciphers[0]["login"] as? [String: Any])
        XCTAssertEqual(try newKey.decryptUTF8(EncString(parsing: try XCTUnwrap(login["password"] as? String))), "s3cret")

        let folders = try XCTUnwrap(accountData["folders"] as? [[String: Any]])
        XCTAssertEqual(try newKey.decryptUTF8(EncString(parsing: try XCTUnwrap(folders[0]["name"] as? String))), "Work")

        // Key blocks carried through verbatim.
        XCTAssertEqual((payload["accountKeys"] as? [String: Any])?["accountPublicKey"] as? String, "pub")
        let unlockData = try XCTUnwrap(payload["accountUnlockData"] as? [String: Any])
        let unlock = unlockData["masterPasswordUnlockData"] as? [String: Any]
        XCTAssertEqual(unlock?["masterKeyEncryptedUserKey"] as? String, "2.newprotected")

        // Vaultwarden 1.38.0 refuses the request if any of these is missing.
        for list in ["emergencyAccessUnlockData", "organizationAccountRecoveryUnlockData",
                     "passkeyUnlockData", "deviceKeyUnlockData"] {
            XCTAssertEqual((unlockData[list] as? [Any])?.count, 0, list)
        }
    }

    func testReencryptLeavesNonUserKeyStringsUntouched() throws {
        let oldKey = try SymmetricCryptoKey.generate()
        let newKey = try SymmetricCryptoKey.generate()
        // A plaintext id, an RSA (type-4) string, and a number must pass through.
        let input: [String: Any] = ["id": "plain-id", "rsa": "4.abcdef", "count": 42]
        let output = try XCTUnwrap(KeyRotation.reencrypt(input, old: oldKey, new: newKey) as? [String: Any])
        XCTAssertEqual(output["id"] as? String, "plain-id")
        XCTAssertEqual(output["rsa"] as? String, "4.abcdef")
        XCTAssertEqual(output["count"] as? Int, 42)
    }

    func testRotationRefusesMissingProfileOrConflictingPersonalOwner() throws {
        let old = try SymmetricCryptoKey.generate(), new = try SymmetricCryptoKey.generate()
        for profile in [[:], ["id": ""], ["id": "   "], ["id": 123]] as [[String: Any]] {
            XCTAssertThrowsError(try payload(["profile": profile, "ciphers": []], old: old, new: new))
        }
        for owner in ["other-account", "", 123] as [Any] {
            XCTAssertThrowsError(try payload(["profile": ["id": "p1"],
                "ciphers": [["id": "c1", "encryptedFor": owner]]], old: old, new: new))
        }
    }

    func testRotationPreservesMatchingOwnerUnknownFieldsAndOrganizationExclusion() throws {
        let old = try SymmetricCryptoKey.generate(), new = try SymmetricCryptoKey.generate()
        for owner in ["p1", NSNull()] as [Any] {
            let value = try payload(["profile": ["id": "p1"], "ciphers": [
                ["id": "c1", "encryptedFor": owner, "name": try enc("generated", old),
                 "futureMetadata": ["version": 42]],
                ["id": "org-cipher", "organizationId": "org1", "encryptedFor": "another-owner"],
            ]], old: old, new: new)
            let account = try XCTUnwrap(value["accountData"] as? [String: Any])
            let ciphers = try XCTUnwrap(account["ciphers"] as? [[String: Any]])
            XCTAssertEqual(ciphers.count, 1)
            XCTAssertEqual(ciphers[0]["encryptedFor"] as? String, "p1")
            XCTAssertEqual((ciphers[0]["futureMetadata"] as? [String: Int])?["version"], 42)
            XCTAssertEqual(try new.decryptUTF8(EncString(parsing: XCTUnwrap(ciphers[0]["name"] as? String))), "generated")
        }
    }

    func testRotationPreservesCipherScopedAttachmentsAndSendContents() throws {
        let old = try SymmetricCryptoKey.generate()
        let new = try SymmetricCryptoKey.generate()
        let cipherKey = try SymmetricCryptoKey.generate()
        let attachmentKey = try SymmetricCryptoKey.generate()
        let attachmentBytes = Data("generated file bytes".utf8)
        let keyedBlob = try attachmentKey.encrypt(attachmentBytes).bufferRepresentation
        let keylessBlob = try cipherKey.encrypt(attachmentBytes).bufferRepresentation
        let originalAttachment: [String: Any] = ["id": "att-1", "fileName": try enc("generated.txt", cipherKey),
            "key": try cipherKey.encrypt(attachmentKey.keyMaterial).serialized]
        let keylessAttachment: [String: Any] = ["id": "att-2", "fileName": try enc("legacy.txt", cipherKey), "key": NSNull()]
        let originalLogin: [String: Any] = ["password": try enc("generated password", cipherKey),
            "fido2Credentials": [["keyValue": try enc("generated passkey fixture", cipherKey)]]]
        let sendMaterial = try SendKey.generateMaterial()
        let sendKey = try SendKey.deriveKey(fromMaterial: sendMaterial)
        let sendText = try enc("generated share text", sendKey)
        let sendFileName = try enc("generated share.txt", sendKey)
        let sendBlob = try sendKey.encrypt(attachmentBytes).bufferRepresentation
        let sendWrapping = try old.encrypt(sendMaterial).serialized
        let result = try payload(["profile": ["id": "p1"], "ciphers": [[
            "id": "c1", "type": 1, "name": try enc("Generated login", cipherKey),
            "key": try old.encrypt(cipherKey.keyMaterial).serialized, "login": originalLogin,
            "attachments": [originalAttachment, keylessAttachment],
        ]], "sends": [
            ["id": "s1", "type": 0, "key": sendWrapping, "name": try enc("Text", sendKey), "text": ["text": sendText]],
            ["id": "s2", "type": 1, "key": sendWrapping, "name": try enc("File", sendKey), "file": ["fileName": sendFileName]],
        ]], old: old, new: new)
        let data = try XCTUnwrap(result["accountData"] as? [String: Any])
        let cipher = try XCTUnwrap((data["ciphers"] as? [[String: Any]])?.first)
        let rotatedCipherKey = try new.unwrapKey(EncString(parsing: XCTUnwrap(cipher["key"] as? String)))
        XCTAssertEqual(rotatedCipherKey, cipherKey)
        XCTAssertEqual(cipher["login"] as? NSDictionary, originalLogin as NSDictionary)
        XCTAssertNil(cipher["attachments"], "The rotation request does not send sync read objects")
        XCTAssertNil(cipher["attachments2"], "The server keeps stable cipher-key attachment metadata")
        let wrap = try EncString(parsing: XCTUnwrap(originalAttachment["key"] as? String))
        XCTAssertEqual(try rotatedCipherKey.unwrapKey(wrap).decrypt(EncString(parsingBuffer: keyedBlob)), attachmentBytes)
        XCTAssertEqual(try rotatedCipherKey.decrypt(EncString(parsingBuffer: keylessBlob)), attachmentBytes)
        let sends = try XCTUnwrap(data["sends"] as? [[String: Any]])
        XCTAssertEqual((sends[0]["text"] as? [String: String])?["text"], sendText)
        XCTAssertEqual((sends[1]["file"] as? [String: String])?["fileName"], sendFileName)
        for send in sends {
            let wrap = try EncString(parsing: XCTUnwrap(send["key"] as? String))
            XCTAssertThrowsError(try old.decrypt(wrap))
            let newSendKey = try SendKey.deriveKey(fromMaterial: new.decrypt(wrap))
            XCTAssertEqual(try newSendKey.decryptUTF8(EncString(parsing: sendText)), "generated share text")
            XCTAssertEqual(try newSendKey.decrypt(EncString(parsingBuffer: sendBlob)), attachmentBytes)
        }
    }

    func testRotationRefusesUnverifiableEnvelopesAndUnwrappedAccountAttachments() throws {
        let old = try SymmetricCryptoKey.generate()
        let new = try SymmetricCryptoKey.generate()
        let name = try enc("generated", old)
        let shortWrapping = try old.encrypt(Data(repeating: 1, count: 12)).serialized
        let foreignWrapping = try new.encrypt(old.keyMaterial).serialized
        let direct: [String: Any] = ["id": "c1", "type": 1, "name": name]
        let roots: [[String: Any]] = [
            ["ciphers": [direct.merging(["key": shortWrapping], uniquingKeysWith: { _, new in new })]],
            ["ciphers": [direct.merging(["key": foreignWrapping], uniquingKeysWith: { _, new in new })]],
            ["ciphers": [direct.merging(["attachments": [["id": "a1", "fileName": name]]], uniquingKeysWith: { _, new in new })]],
            ["ciphers": [direct.merging(["attachments": [["id": "a1", "fileName": name, "key": foreignWrapping]]], uniquingKeysWith: { _, new in new })]],
            ["sends": [["id": "s1", "type": 0, "key": shortWrapping]]],
            ["sends": "unexpected envelope shape"],
            ["folders": [["id": "f1", "name": try enc("unreadable folder", new)]]],
        ]
        for (index, input) in roots.enumerated() {
            var root = input
            root["profile"] = ["id": "p1"]
            XCTAssertThrowsError(try payload(root, old: old, new: new), "Invalid envelope \(index)")
        }
    }

    func testRotationRefusesAnUnauthenticatedSourceAccountKey() throws {
        let old = try SymmetricCryptoKey(keyMaterial: Data(repeating: 1, count: 32))
        let new = try SymmetricCryptoKey.generate()
        XCTAssertThrowsError(try payload(["profile": ["id": "p1"], "ciphers": [], "folders": []], old: old, new: new))
    }

    func testRotationUsesTheWriteSideAttachmentMapForDirectCipher() throws {
        let old = try SymmetricCryptoKey.generate()
        let new = try SymmetricCryptoKey.generate()
        let attachmentKey = try SymmetricCryptoKey.generate()
        let bytes = Data("generated detached file".utf8)
        let blob = try attachmentKey.encrypt(bytes).bufferRepresentation
        let result = try payload(["profile": ["id": "p1"], "ciphers": [["id": "c1", "type": 1,
            "name": try enc("Generated item", old), "attachments": [["id": "a1",
                "fileName": try enc("generated.txt", old), "key": try old.encrypt(attachmentKey.keyMaterial).serialized,
                "url": "https://vault.example.test/temporary-download",
            ]],
        ]]], old: old, new: new)
        let data = try XCTUnwrap(result["accountData"] as? [String: Any])
        let cipher = try XCTUnwrap((data["ciphers"] as? [[String: Any]])?.first)
        XCTAssertNil(cipher["attachments"], "Sync's attachment array is a read object")
        let updates = try XCTUnwrap(cipher["attachments2"] as? [String: [String: String]])
        let update = try XCTUnwrap(updates["a1"])
        XCTAssertEqual(Set(update.keys), ["fileName", "key"])
        XCTAssertEqual(try new.decryptUTF8(EncString(parsing: XCTUnwrap(update["fileName"]))), "generated.txt")
        let wrap = try EncString(parsing: XCTUnwrap(update["key"]))
        XCTAssertThrowsError(try old.decrypt(wrap))
        XCTAssertEqual(try new.unwrapKey(wrap).decrypt(EncString(parsingBuffer: blob)), bytes)
    }

    func testRecoveryRequiresRecordedInventoryAndPermitsAdditionalRecords() throws {
        let key = try SymmetricCryptoKey.generate()
        let fileKey = try SymmetricCryptoKey.generate()
        let sendMaterial = try SendKey.generateMaterial()
        let original = try JSONSerialization.data(withJSONObject: ["profile": ["id": "p1"],
            "ciphers": [["id": "c1", "attachments": [["id": "a1"]]]],
            "folders": [["id": "f1"]], "sends": [["id": "s1"]],
        ])
        let current: [String: Any] = ["profile": ["id": "p1"], "ciphers": [
            ["id": "c1", "name": try enc("generated item", key), "attachments": [["id": "a1",
                "fileName": try enc("generated attachment", key), "key": try key.encrypt(fileKey.keyMaterial).serialized]]],
            ["id": "later-item", "name": try enc("later edit", key)],
        ], "folders": [["id": "f1", "name": try enc("generated folder", key)]],
            "sends": [["id": "s1", "key": try key.encrypt(sendMaterial).serialized]],
        ]
        func verify(_ snapshot: [String: Any]) throws {
            try KeyRotation.validateRecoverySnapshot(original: original,
                current: JSONSerialization.data(withJSONObject: snapshot), userKey: key)
        }
        XCTAssertNoThrow(try verify(current))
        for section in ["ciphers", "folders", "sends"] {
            var missing = current
            missing[section] = [] as [[String: Any]]
            XCTAssertThrowsError(try verify(missing), section)
        }
        var missingAttachment = current
        missingAttachment["ciphers"] = [["id": "c1", "name": try enc("generated item", key)]]
        XCTAssertThrowsError(try verify(missingAttachment))
    }

    private func payload(_ root: [String: Any], old: SymmetricCryptoKey, new: SymmetricCryptoKey) throws -> [String: Any] {
        let data = try KeyRotation.buildPayload(rawSync: JSONSerialization.data(withJSONObject: root),
            oldUserKey: old, newUserKey: new,
            masterPasswordUnlock: .init(kdfType: 0, kdfIterations: 600_000,
                kdfMemory: nil, kdfParallelism: nil, email: "generated@example.test",
                masterKeyAuthenticationHash: "generated", masterKeyEncryptedUserKey: "generated"),
            accountPublicKey: "generated", userKeyEncryptedAccountPrivateKey: "generated",
            oldMasterKeyAuthenticationHash: "generated")
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }
}
