import Foundation
import WardenAPI
import XCTest
@testable import WardenStore

final class StoredCipherFieldsTests: XCTestCase {
    /// Custom fields (EncString ciphertext inside) must survive the cache
    /// round trip so offline unlocks and edits keep them.
    func testCustomFieldsPersistRoundTrip() throws {
        let json = #"""
        {"id":"c1","type":1,"name":"2.a|a|a",
         "fields":[
            {"type":0,"name":"2.n|n|n","value":"2.v|v|v","linkedId":null},
            {"type":3,"name":"2.l|l|l","value":null,"linkedId":100}
         ]}
        """#
        let cipher = try JSONDecoder().decode(Cipher.self, from: Data(json.utf8))
        let stored = StoredCipher(accountProfileId: "p1", cipher: cipher)

        let fields = try XCTUnwrap(stored.fields)
        XCTAssertEqual(fields.count, 2)
        XCTAssertEqual(fields[0].type, 0)
        XCTAssertEqual(fields[0].name, "2.n|n|n")
        XCTAssertEqual(fields[0].value, "2.v|v|v")
        XCTAssertEqual(fields[1].linkedId, 100)
    }

    func testAbsentFieldsStayNil() throws {
        let cipher = try JSONDecoder().decode(
            Cipher.self,
            from: Data(#"{"id":"c2","type":2,"name":"2.a|a|a"}"#.utf8)
        )
        XCTAssertNil(StoredCipher(accountProfileId: "p1", cipher: cipher).fields)
    }

    /// Passkeys (EncString ciphertext inside) must survive the cache round trip
    /// so offline unlocks and edits keep them.
    func testPasskeysPersistRoundTrip() throws {
        let json = #"""
        {"id":"c3","type":1,"name":"2.a|a|a",
         "login":{"username":"2.u|u|u",
           "fido2Credentials":[
             {"credentialId":"2.c|c|c","keyType":"2.kt|kt|kt","keyAlgorithm":"2.ka|ka|ka",
              "keyCurve":"2.kc|kc|kc","keyValue":"2.kv|kv|kv","rpId":"2.rp|rp|rp",
              "userHandle":"2.uh|uh|uh","userName":"2.un|un|un","userDisplayName":"2.ud|ud|ud",
              "counter":"2.z|z|z","rpName":"2.rn|rn|rn","discoverable":"2.d|d|d","creationDate":"2.cd|cd|cd"}
           ]}}
        """#
        let cipher = try JSONDecoder().decode(Cipher.self, from: Data(json.utf8))
        let stored = StoredCipher(accountProfileId: "p1", cipher: cipher)

        let passkeys = try XCTUnwrap(stored.fido2Credentials)
        XCTAssertEqual(passkeys.count, 1)
        XCTAssertEqual(passkeys[0].credentialId, "2.c|c|c")
        XCTAssertEqual(passkeys[0].keyValue, "2.kv|kv|kv")
        XCTAssertEqual(passkeys[0].rpId, "2.rp|rp|rp")
        XCTAssertEqual(passkeys[0].userName, "2.un|un|un")
        XCTAssertEqual(passkeys[0].discoverable, "2.d|d|d")
    }

    func testAbsentPasskeysStayNil() throws {
        let cipher = try JSONDecoder().decode(
            Cipher.self,
            from: Data(#"{"id":"c4","type":1,"name":"2.a|a|a","login":{"username":"2.u|u|u"}}"#.utf8)
        )
        XCTAssertNil(StoredCipher(accountProfileId: "p1", cipher: cipher).fido2Credentials)
    }

    /// Attachment metadata (EncString name/key inside) must survive the cache
    /// round trip so an item's attachments are listed offline. `size` decodes
    /// from a string and re-encodes as one.
    func testAttachmentsPersistRoundTrip() throws {
        let json = #"""
        {"id":"c5","type":1,"name":"2.a|a|a",
         "attachments":[
           {"id":"att1","url":"https://host/attachments/c5/att1?token=t",
            "fileName":"2.f|f|f","key":"2.k|k|k","size":"1234","sizeName":"1.21 KB"}
         ]}
        """#
        let cipher = try JSONDecoder().decode(Cipher.self, from: Data(json.utf8))
        let stored = StoredCipher(accountProfileId: "p1", cipher: cipher)

        let attachments = try XCTUnwrap(stored.attachments)
        XCTAssertEqual(attachments.count, 1)
        XCTAssertEqual(attachments[0].id, "att1")
        XCTAssertEqual(attachments[0].fileName, "2.f|f|f")
        XCTAssertEqual(attachments[0].key, "2.k|k|k")
        XCTAssertEqual(attachments[0].sizeBytes, 1234)
        XCTAssertEqual(attachments[0].sizeName, "1.21 KB")
    }

    func testAbsentAttachmentsStayNil() throws {
        let cipher = try JSONDecoder().decode(
            Cipher.self,
            from: Data(#"{"id":"c6","type":1,"name":"2.a|a|a"}"#.utf8)
        )
        XCTAssertNil(StoredCipher(accountProfileId: "p1", cipher: cipher).attachments)
    }
}
