import Foundation
import XCTest
@testable import iWarden

/// Pins the safe-subset conditions from docs/design/NOTES_MARKDOWN_SECURITY.md:
/// links inert, image references stripped (nothing to ever fetch or render),
/// plain-text fallback, and inline styling actually working.
final class NotesMarkdownTests: XCTestCase {
    func testInlineStylesRender() {
        let rendered = NotesMarkdown.render("recovery: **GHJK-1234** use `code` _now_")
        // Styling changed the display, and the visible characters lost only
        // the Markdown metacharacters.
        XCTAssertEqual(String(rendered.characters), "recovery: GHJK-1234 use code now")
        XCTAssertTrue(NotesMarkdown.changesDisplay("**bold**"))
    }

    func testLinksAreInert() {
        // Tap-to-exfiltrate: author-chosen text must never carry a tappable
        // destination.
        let rendered = NotesMarkdown.render("[View backup codes](https://attacker.example/?q=x)")
        for run in rendered.runs {
            XCTAssertNil(run.link, "no link attribute may survive rendering")
        }
        // The visible text is the author text, not the URL.
        XCTAssertEqual(String(rendered.characters), "View backup codes")
    }

    func testImageReferencesAreStripped() {
        // Beaconing: image syntax must leave nothing that could ever be
        // fetched or rendered.
        let rendered = NotesMarkdown.render("before ![pixel](https://attacker.example/x.png) after")
        for run in rendered.runs {
            XCTAssertNil(run.imageURL, "no image reference may survive rendering")
            XCTAssertNil(run.link)
        }
    }

    func testPlainNotesAreUnchanged() {
        let raw = "just a plain note\nwith two lines"
        XCTAssertEqual(String(NotesMarkdown.render(raw).characters), raw)
        XCTAssertFalse(NotesMarkdown.changesDisplay(raw))
    }

    func testCopyFidelityMotivation() {
        // A secret containing Markdown metacharacters renders *differently*
        // than its stored bytes — exactly why the UI copies the raw string,
        // never the displayed selection.
        let secret = "seed: word_one word_two **not-bold-really**"
        XCTAssertNotEqual(String(NotesMarkdown.render(secret).characters), secret)
    }

    func testOversizedInputFallsBackToPlainText() {
        let huge = String(repeating: "**x** ", count: 10_000) // > cap
        XCTAssertGreaterThan(huge.count, NotesMarkdown.maxRenderableLength)
        // Fallback returns the raw text verbatim (no styling applied).
        XCTAssertEqual(String(NotesMarkdown.render(huge).characters), huge)
    }

    func testRawHTMLStaysLiteral() {
        // CommonMark raw HTML must not become anything renderable.
        let raw = "<script>alert(1)</script> <img src=https://x/y.png>"
        let rendered = NotesMarkdown.render(raw)
        XCTAssertTrue(String(rendered.characters).contains("<script>"))
        for run in rendered.runs {
            XCTAssertNil(run.imageURL)
        }
    }
}
