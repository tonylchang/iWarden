import SwiftUI

/// A large, color-coded display of a secret for reading aloud or typing into
/// another device (a TV, a game console, a second computer). Characters are
/// tinted by class — letters, digits, symbols — so lookalikes (`O`/`0`,
/// `l`/`1`) are easy to tell apart.
///
/// It is presented only from an already-unlocked, re-prompt-satisfied context
/// and is fed the value already decrypted by the caller; it holds the string
/// only while on screen (`.sheet(item:)` releases it on dismiss), persists
/// nothing, and — like every other secret surface — is covered by the app's
/// capture shield. No `.textSelection`: the system Copy it enables would
/// bypass the expiring clipboard.
struct LargeTypeView: View {
    /// Identifiable wrapper so `.sheet(item:)` owns the value's lifetime and
    /// clears it on dismiss.
    struct Payload: Identifiable {
        let id = UUID()
        let title: String
        let value: String
    }

    let payload: Payload
    var copyValue: @MainActor (String) -> Void = Clipboard.copyExpiring
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                Text(coloredValue)
                    .font(.system(size: 40, weight: .medium, design: .monospaced))
                    .lineSpacing(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textCase(nil)
                    .accessibilityLabel("Large type")
                    .accessibilityValue(payload.value)
                    .padding(24)
            }
            .safeAreaInset(edge: .bottom) { legend }
            .sheetTitle(payload.title)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") { dismiss() }
                        .keyboardShortcut(.cancelAction)
                }
                ToolbarItem(placement: .primaryAction) {
                    Button("Copy", systemImage: "doc.on.doc") {
                        copyValue(payload.value)
                    }
                    .help("Copy (clipboard clears after 60 seconds)")
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 460, minHeight: 320)
        #endif
    }

    private var coloredValue: AttributedString {
        var result = AttributedString()
        for character in payload.value {
            var piece = AttributedString(String(character))
            piece.foregroundColor = Self.color(for: character)
            result += piece
        }
        return result
    }

    /// Digits blue, symbols orange, letters (and anything else) the label
    /// color — the familiar password-manager convention, and legible on both
    /// light and dark grounds.
    static func color(for character: Character) -> Color {
        if character.isNumber { return .blue }
        if character.isLetter { return .primary }
        return .orange
    }

    private var legend: some View {
        HStack(spacing: 18) {
            legendItem("Letters", .primary)
            legendItem("Digits", .blue)
            legendItem("Symbols", .orange)
        }
        .font(.footnote)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity)
        .background(.regularMaterial)
    }

    private func legendItem(_ label: String, _ color: Color) -> some View {
        HStack(spacing: 5) {
            Circle().fill(color).frame(width: 9, height: 9)
            Text(label).foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
    }
}
