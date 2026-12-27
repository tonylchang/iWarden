import Foundation
import XCTest
@testable import WardenAPI

final class AttachmentDecodingTests: XCTestCase {
    func testCipherDecodesAttachments() throws {
        let json = """
        {"id":"c1","type":1,"name":"2.a|b|c",
         "attachments":[
           {"id":"att1","url":"https://host/attachments/c1/att1?token=t",
            "fileName":"2.n|n|n","key":"2.k|k|k","size":"1234","sizeName":"1.21 KB",
            "object":"attachment"}
         ]}
        """
        let cipher = try JSONDecoder().decode(Cipher.self, from: Data(json.utf8))
        let attachment = try XCTUnwrap(cipher.attachments?.first)
        XCTAssertEqual(attachment.id, "att1")
        XCTAssertEqual(attachment.fileName, "2.n|n|n")
        XCTAssertEqual(attachment.key, "2.k|k|k")
        XCTAssertEqual(attachment.sizeBytes, 1234)
        XCTAssertEqual(attachment.sizeName, "1.21 KB")
    }

    func testCipherWithoutAttachmentsDecodesNil() throws {
        let cipher = try JSONDecoder().decode(
            Cipher.self, from: Data(#"{"id":"c1","type":1}"#.utf8)
        )
        XCTAssertNil(cipher.attachments)
    }

    func testSizeToleratesNumberAndAbsence() throws {
        // Bitwarden serializes size as a string, but tolerate a bare number.
        let numeric = try JSONDecoder().decode(
            Attachment.self, from: Data(#"{"id":"a","size":42}"#.utf8)
        )
        XCTAssertEqual(numeric.sizeBytes, 42)

        let absent = try JSONDecoder().decode(
            Attachment.self, from: Data(#"{"id":"a"}"#.utf8)
        )
        XCTAssertNil(absent.size)
        XCTAssertNil(absent.sizeBytes)

        let garbage = try JSONDecoder().decode(
            Attachment.self, from: Data(#"{"id":"a","size":"lots"}"#.utf8)
        )
        XCTAssertNil(garbage.sizeBytes)
    }

    func testUploadTicketDecodes() throws {
        // Shape returned by POST ciphers/{id}/attachment/v2 (Vaultwarden:
        // direct upload; Bitwarden cloud: azure with an absolute URL).
        let direct = try JSONDecoder().decode(
            AttachmentUploadTicket.self,
            from: Data(#"{"attachmentId":"att1","url":"/ciphers/c1/attachment/att1","fileUploadType":0}"#.utf8)
        )
        XCTAssertEqual(direct.attachmentId, "att1")
        XCTAssertEqual(direct.fileUploadType, 0)

        let azure = try JSONDecoder().decode(
            AttachmentUploadTicket.self,
            from: Data(#"{"attachmentId":"att2","url":"https://x.blob.core.windows.net/y?sas","fileUploadType":1}"#.utf8)
        )
        XCTAssertEqual(azure.fileUploadType, 1)
    }
}
