import XCTest
@testable import iWarden

/// Covers `AttachmentPreviewKind.of(fileName:)` — the extension-based routing
/// that decides what previews in memory vs. falls back to Save. Getting an
/// unrenderable type wrong would either drop a valid preview or (worse) try to
/// render bytes a decoder can't handle.
final class AttachmentPreviewTests: XCTestCase {
    func testImageExtensions() {
        for name in ["photo.png", "SCAN.JPG", "id.jpeg", "anim.gif", "shot.heic", "x.tiff", "y.webp"] {
            XCTAssertEqual(AttachmentPreviewKind.of(fileName: name), .image, name)
        }
    }

    func testPDF() {
        XCTAssertEqual(AttachmentPreviewKind.of(fileName: "statement.pdf"), .pdf)
        XCTAssertEqual(AttachmentPreviewKind.of(fileName: "STATEMENT.PDF"), .pdf)
    }

    func testText() {
        for name in ["notes.txt", "data.csv", "config.json", "readme.md", "log.LOG", "keys.yaml"] {
            XCTAssertEqual(AttachmentPreviewKind.of(fileName: name), .text, name)
        }
    }

    func testUnsupportedFallsBackToSave() {
        for name in ["archive.zip", "doc.docx", "app.dmg", "key.p12", "noextension", "sheet.xlsx"] {
            XCTAssertEqual(AttachmentPreviewKind.of(fileName: name), .unsupported, name)
        }
    }

    func testCaseAndDottedNames() {
        XCTAssertEqual(AttachmentPreviewKind.of(fileName: "My Vacation.Photo.PNG"), .image)
        XCTAssertEqual(AttachmentPreviewKind.of(fileName: ".hiddenfile"), .unsupported)
    }
}
