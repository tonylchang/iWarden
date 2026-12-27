import Foundation

/// Markdown rendering for the Notes field, implementing the safe subset from
/// `docs/design/NOTES_MARKDOWN_SECURITY.md` (accepted 2026-07-17):
///
/// - Apple's `AttributedString(markdown:)` inline pipeline only — no
///   third-party renderer, no web view, no network, no script.
/// - **Links are inert**: the `.link` attribute is stripped after parsing, so
///   author-chosen text can never hide a tappable destination
///   (tap-to-exfiltrate). Image syntax is doubly inert: the parser performs
///   no fetches and SwiftUI `Text` never renders `imageURL` attributes — the
///   attribute is stripped anyway, belt and suspenders.
/// - Display-only: the stored payload and the editor stay raw text; callers
///   keep a byte-exact raw copy path.
/// - Oversized or unparseable input falls back to plain text — rendering can
///   degrade, never fail or block.
enum NotesMarkdown {
    /// Above this, skip parsing entirely (the server caps notes at 10k
    /// characters; anything bigger is hostile or corrupt).
    static let maxRenderableLength = 20_000

    /// Renders `raw` as inline Markdown per the safe subset. Pure and
    /// `nonisolated` so callers can run it off the main actor.
    nonisolated static func render(_ raw: String) -> AttributedString {
        guard raw.count <= maxRenderableLength else { return AttributedString(raw) }
        guard var rendered = try? AttributedString(
            markdown: raw,
            options: AttributedString.MarkdownParsingOptions(
                allowsExtendedAttributes: false,
                interpretedSyntax: .inlineOnlyPreservingWhitespace,
                failurePolicy: .returnPartiallyParsedIfPossible
            )
        ) else {
            return AttributedString(raw)
        }
        // Inert by construction: no destination survives to be tapped, no
        // image reference survives to be (never) loaded.
        for run in rendered.runs {
            if run.link != nil {
                rendered[run.range].link = nil
            }
            if run.imageURL != nil {
                rendered[run.range].imageURL = nil
            }
        }
        return rendered
    }

    /// Whether rendering would change anything — lets the UI skip the
    /// raw/rendered toggle for notes with no Markdown in them.
    nonisolated static func changesDisplay(_ raw: String) -> Bool {
        String(render(raw).characters) != raw
    }
}
