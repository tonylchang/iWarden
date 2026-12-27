import WardenAPI
import XCTest
@testable import iWarden

final class ItemTemplateTests: XCTestCase {
    func testCaptureKeepsStructureNotSecrets() {
        var draft = ItemDraft()
        draft.type = .login
        draft.folderId = "folder-1"
        draft.reprompt = true
        draft.favorite = true
        draft.username = "secret-user"      // must NOT be captured
        draft.password = "secret-pw"        // must NOT be captured
        draft.customFields = [
            .init(kind: .text, name: "Host", value: "example.com"),
            .init(kind: .hidden, name: "API Key", value: "sk-123"),
            .init(kind: .text, name: "  ", value: "blank-name-dropped"),
        ]

        let template = ItemTemplate(name: "Server", draft: draft)
        XCTAssertEqual(template.type, .login)
        XCTAssertEqual(template.folderId, "folder-1")
        XCTAssertTrue(template.reprompt)
        XCTAssertTrue(template.favorite)
        // Only non-empty field names, and no values.
        XCTAssertEqual(template.customFieldNames, ["Host", "API Key"])
        let mirror = "\(template)"
        XCTAssertFalse(mirror.contains("secret-user"))
        XCTAssertFalse(mirror.contains("secret-pw"))
        XCTAssertFalse(mirror.contains("example.com"))
    }

    func testApplyScaffoldsEmptyFields() {
        let template = ItemTemplate(
            name: "Server",
            draft: {
                var d = ItemDraft()
                d.type = .card
                d.folderId = "f1"
                d.reprompt = true
                d.customFields = [.init(kind: .text, name: "Host", value: "x")]
                return d
            }()
        )
        let draft = ItemDraft(template: template)
        XCTAssertEqual(draft.type, .card)
        XCTAssertEqual(draft.folderId, "f1")
        XCTAssertTrue(draft.reprompt)
        XCTAssertEqual(draft.customFields.map(\.name), ["Host"])
        XCTAssertEqual(draft.customFields.map(\.value), [""], "template fields start empty")
        XCTAssertTrue(draft.username.isEmpty)
        XCTAssertTrue(draft.password.isEmpty)
    }

    func testDraftHasContent() {
        XCTAssertFalse(ItemDraft().hasContent, "a blank draft has no content")
        var named = ItemDraft(); named.name = "X"
        XCTAssertTrue(named.hasContent)
        var pw = ItemDraft(); pw.password = "p"
        XCTAssertTrue(pw.hasContent)
        var field = ItemDraft(); field.customFields = [.init(kind: .text, name: "Host", value: "")]
        XCTAssertTrue(field.hasContent, "a named custom field counts as content")
        var uri = ItemDraft(); uri.uris = [.init(uri: "")]
        XCTAssertFalse(uri.hasContent, "an empty URI row is not content")
    }

    func testCodableRoundTrip() throws {
        var d = ItemDraft(); d.type = .identity; d.customFields = [.init(kind: .text, name: "Note", value: "")]
        let template = ItemTemplate(name: "T", draft: d)
        let data = try JSONEncoder().encode([template])
        let decoded = try JSONDecoder().decode([ItemTemplate].self, from: data)
        XCTAssertEqual(decoded, [template])
    }
}
