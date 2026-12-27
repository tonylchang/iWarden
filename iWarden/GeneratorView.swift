import SwiftUI
import WardenCrypto

/// Password and passphrase generator. Standalone (copy-only) or presented
/// from the item editor with an `onUse` action. Options persist; generated
/// values never leave the device except through an explicit copy or use.
struct GeneratorView: View {
    var onUse: ((String) -> Void)?
    /// True when hosted directly in the compact-width tab bar, where there is
    /// nothing to dismiss — suppresses the Done button.
    var isTabHosted = false

    @Environment(\.dismiss) private var dismiss

    @State private var showingHistory = false

    @AppStorage("generator.mode") private var mode = 0 // 0 = password, 1 = passphrase, 2 = pronounceable, 3 = template
    @AppStorage("generator.length") private var length = 16
    @AppStorage("generator.uppercase") private var includeUppercase = true
    @AppStorage("generator.lowercase") private var includeLowercase = true
    @AppStorage("generator.numbers") private var includeNumbers = true
    @AppStorage("generator.special") private var includeSpecial = true
    @AppStorage("generator.avoidAmbiguous") private var avoidAmbiguous = false
    @AppStorage("generator.wordCount") private var wordCount = 6
    @AppStorage("generator.separator") private var separator = "-"
    @AppStorage("generator.capitalize") private var capitalize = false
    @AppStorage("generator.includeNumber") private var includeNumber = false
    @AppStorage("generator.syllableCount") private var syllableCount = 5
    @AppStorage("generator.pattern") private var pattern = "Aaaa-9999"

    @State private var generated = ""
    /// Whether the currently displayed value has been recorded into history.
    @State private var currentRecorded = true
    /// The generated value shown at large type, if any.
    @State private var largeType: LargeTypeView.Payload?

    /// Single change signal so any option tweak regenerates. A field per
    /// stored option; the memberwise construction below is what ties a new
    /// `@AppStorage` option into regeneration.
    private struct Options: Equatable {
        var mode: Int
        var length: Int
        var includeUppercase: Bool
        var includeLowercase: Bool
        var includeNumbers: Bool
        var includeSpecial: Bool
        var avoidAmbiguous: Bool
        var wordCount: Int
        var separator: String
        var capitalize: Bool
        var includeNumber: Bool
        var syllableCount: Int
        var pattern: String
    }

    private var options: Options {
        Options(
            mode: mode,
            length: length,
            includeUppercase: includeUppercase,
            includeLowercase: includeLowercase,
            includeNumbers: includeNumbers,
            includeSpecial: includeSpecial,
            avoidAmbiguous: avoidAmbiguous,
            wordCount: wordCount,
            separator: separator,
            capitalize: capitalize,
            includeNumber: includeNumber,
            syllableCount: syllableCount,
            pattern: pattern
        )
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    HStack(alignment: .top) {
                        Text(generated)
                            .font(.body.monospaced())
                            // No .textSelection here: the system Copy it enables bypasses
                            // Clipboard.copyExpiring, so the value would be written with no
                            // expiry, no .localOnly, and no concealed type. Use the copy button.
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .accessibilityLabel("Generated password")
                            .accessibilityValue(generated)
                        Button("Regenerate", systemImage: "arrow.clockwise") { regenerate() }
                            .labelStyle(.iconOnly)
                            .buttonStyle(.borderless)
                            .help("Generate a new value")
                        Button("Copy", systemImage: "doc.on.doc") {
                            recordIfUnrecorded()
                            Clipboard.copyExpiring(generated)
                        }
                            .labelStyle(.iconOnly)
                            .buttonStyle(.borderless)
                            .help("Copy the value (clipboard clears after 60 seconds)")
                        // Same glyph fix as the detail's password row: .larger
                        // renders as a lone "A"; the size pair reads as type size.
                        Button("Large Type", systemImage: "textformat.size") {
                            recordIfUnrecorded()
                            largeType = .init(title: "Generated Password", value: generated)
                        }
                            .labelStyle(.iconOnly)
                            .buttonStyle(.borderless)
                            .help("Show at large size")
                            .disabled(generated.isEmpty)
                    }
                } footer: {
                    VStack(alignment: .leading, spacing: 4) {
                        if !generated.isEmpty {
                            Text(strengthText)
                        }
                        Text("Generated on-device. Copies clear from the clipboard after 60 seconds.")
                    }
                }

                Section {
                    Picker("Mode", selection: $mode) {
                        Text("Password").tag(0)
                        Text("Passphrase").tag(1)
                        Text("Pronounceable").tag(2)
                        Text("Template").tag(3)
                    }
                    // A menu rather than a segmented control: four modes —
                    // one with a long label — don't fit segmented on iPhone.
                    .pickerStyle(.menu)
                }

                if mode == 0 {
                    Section("Options") {
                        HStack {
                            Text("Length")
                            Slider(
                                value: Binding(
                                    get: { Double(length) },
                                    set: { length = Int($0) }
                                ),
                                in: 8...64,
                                step: 1
                            )
                            Text("\(length)")
                                .monospacedDigit()
                                .frame(minWidth: 32, alignment: .trailing)
                        }
                        Toggle("Uppercase (A–Z)", isOn: $includeUppercase)
                        Toggle("Lowercase (a–z)", isOn: $includeLowercase)
                        Toggle("Numbers (0–9)", isOn: $includeNumbers)
                        Toggle("Special (!@#$%^&*)", isOn: $includeSpecial)
                        Toggle("Avoid ambiguous characters", isOn: $avoidAmbiguous)
                    }
                } else if mode == 1 {
                    Section("Options") {
                        Stepper("Words: \(wordCount)", value: $wordCount, in: 3...10)
                        HStack {
                            Text("Separator")
                            Spacer()
                            TextField("Separator", text: $separator, prompt: Text("-"))
                                .labelsHidden()
                                .frame(width: 60)
                                .multilineTextAlignment(.trailing)
                                .fieldRole(.plain)
                        }
                        Toggle("Capitalize", isOn: $capitalize)
                        Toggle("Include number", isOn: $includeNumber)
                    }
                } else if mode == 2 {
                    Section {
                        Stepper("Syllables: \(syllableCount)", value: $syllableCount, in: 2...12)
                        HStack {
                            Text("Separator")
                            Spacer()
                            TextField("Separator", text: $separator, prompt: Text("none"))
                                .labelsHidden()
                                .frame(width: 60)
                                .multilineTextAlignment(.trailing)
                                .fieldRole(.plain)
                        }
                        Toggle("Capitalize", isOn: $capitalize)
                        Toggle("Include number", isOn: $includeNumber)
                    } header: {
                        Text("Options")
                    } footer: {
                        Text("Readable syllables: easier to say and type, but weaker than a password or passphrase of the same length. Use more syllables for sensitive logins.")
                    }
                } else {
                    Section {
                        HStack {
                            Text("Pattern")
                            Spacer(minLength: 12)
                            TextField("Pattern", text: $pattern, prompt: Text("Aaaa-9999"))
                                .labelsHidden()
                                .multilineTextAlignment(.trailing)
                                .fieldRole(.plain)
                                .font(.body.monospaced())
                                .autocorrectionDisabled()
                                #if os(iOS)
                                .textInputAutocapitalization(.never)
                                #endif
                        }
                    } header: {
                        Text("Options")
                    } footer: {
                        // The token legend, spelled out so the field is usable
                        // without leaving the screen. Literals pass through.
                        VStack(alignment: .leading, spacing: 3) {
                            Text("Each token becomes a random character; anything else is literal.")
                            Text("A uppercase · a lowercase · 9 digit · # symbol · x letter/digit · * any")
                                .font(.footnote.monospaced())
                            Text("Use \\ to make the next character literal (\\A → “A”). Great for sites with strict format rules.")
                        }
                    }
                }
            }
            .harborScreen()
            .harborSectionSpacing()
            // iOS shows the title in the nav bar (normal there). On a macOS
            // modal sheet the title renders as a thick white band above the
            // content — and since every toolbar item below is a
            // confirmation/cancellation action (which land in the bottom bar),
            // the title is the *only* thing creating that top band. Dropping it
            // on macOS leaves just the standard bottom action bar.
            .sheetTitle("Generator")
            .toolbar {
                if let onUse {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { dismiss() }
                            .keyboardShortcut(.cancelAction)
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Use") {
                            recordIfUnrecorded()
                            onUse(generated)
                            dismiss()
                        }
                        .keyboardShortcut(.defaultAction)
                        .disabled(generated.isEmpty)
                    }
                } else if !isTabHosted {
                    ToolbarItem(placement: .confirmationAction) {
                        // UX-39: Done only dismisses, so it takes Escape.
                        Button("Done") { dismiss() }
                            .keyboardShortcut(.cancelAction)
                    }
                }
                // Cancellation placement: reliably renders inside macOS
                // sheets, where primary/automatic items may not (Round 13
                // A.2), and lands on the leading edge on iOS.
                ToolbarItem(placement: .cancellationAction) {
                    Button("History", systemImage: "clock.arrow.circlepath") { showingHistory = true }
                        .help("Recently generated values")
                        .accessibilityIdentifier("generator-history")
                }
            }
            .sheet(isPresented: $showingHistory) {
                GeneratorHistorySheet(history: .shared).formStyle(.grouped)
            }
            .sheet(item: $largeType) { LargeTypeView(payload: $0) }
            .onAppear { regenerate(recording: false) }
            .onChange(of: options) { regenerate() }
        }
    }

    // MARK: Strength (UX-28)

    /// The generator's true output entropy for the current options, in bits.
    /// Password mode is length × log2(pool size) — the same formula
    /// `PasswordStrength` applies. The word/syllable modes use their source
    /// entropy (~12.9 bits per EFF word, ~8.8 bits per CV/CVC syllable); a
    /// character-pool estimate would overstate a passphrase several-fold.
    private var estimatedBits: Double {
        switch mode {
        case 0:
            // Pool sizes mirror PasswordGenerator's character sets.
            var pool = 0
            if includeLowercase { pool += avoidAmbiguous ? 25 : 26 }
            if includeUppercase { pool += avoidAmbiguous ? 24 : 26 }
            if includeNumbers { pool += avoidAmbiguous ? 8 : 10 }
            if includeSpecial { pool += 8 }
            return Double(length) * log2(Double(max(pool, 1)))
        case 1:
            // 7776-word EFF list; the appended digit adds position + value.
            var bits = Double(wordCount) * log2(7776)
            if includeNumber { bits += log2(Double(wordCount * 10)) }
            return bits
        case 2:
            // 18 consonants × 5 vowels per syllable, one in three gaining a
            // trailing consonant; the two-digit suffix adds log2(100).
            var bits = Double(syllableCount) * 8.8
            if includeNumber { bits += log2(100) }
            return bits
        default:
            // Template: each placeholder contributes log2(class size); literals
            // and escaped characters add nothing.
            var bits = 0.0
            var escaped = false
            for character in pattern {
                if escaped { escaped = false; continue }
                switch character {
                case "\\": escaped = true
                case "A", "a": bits += log2(26)
                case "9": bits += log2(10)
                case "#": bits += log2(8)
                case "x": bits += log2(62)
                case "*": bits += log2(70)
                default: break
                }
            }
            return bits
        }
    }

    /// "Strength: strong (~92 bits)" — the entropy buckets and vocabulary
    /// mirror `PasswordStrength`, so the wording lines up with the Security
    /// Report and Create Account.
    private var strengthText: String {
        let bits = estimatedBits
        let rating: PasswordStrength.Rating = switch bits {
        case ..<28: .veryWeak
        case ..<36: .weak
        case ..<60: .fair
        case ..<128: .strong
        default: .veryStrong
        }
        let word = switch rating {
        case .veryWeak: "very weak"
        case .weak: "weak"
        case .fair: "fair"
        case .strong: "strong"
        case .veryStrong: "very strong"
        }
        return "Strength: \(word) (~\(Int(bits.rounded())) bits)"
    }

    /// Regenerates the displayed value. The automatic on-appear generation
    /// passes `recording: false` so merely opening the generator can't pollute
    /// the history (Round 23 F.3); the value is recorded lazily if the user
    /// actually copies or uses it.
    private func regenerate(recording: Bool = true) {
        if mode == 0 {
            // Never leave the user with nothing to generate from.
            if !includeUppercase && !includeLowercase && !includeNumbers && !includeSpecial {
                includeLowercase = true
            }
            var options = PasswordGenerator.PasswordOptions()
            options.length = length
            options.includeUppercase = includeUppercase
            options.includeLowercase = includeLowercase
            options.includeNumbers = includeNumbers
            options.includeSpecial = includeSpecial
            options.avoidAmbiguous = avoidAmbiguous
            generated = (try? PasswordGenerator.password(options: options)) ?? ""
        } else if mode == 1 {
            var options = PasswordGenerator.PassphraseOptions()
            options.wordCount = wordCount
            options.separator = separator
            options.capitalize = capitalize
            options.includeNumber = includeNumber
            generated = (try? PasswordGenerator.passphrase(options: options)) ?? ""
        } else if mode == 2 {
            var options = PasswordGenerator.PronounceableOptions()
            options.syllableCount = syllableCount
            options.separator = separator
            options.capitalize = capitalize
            options.includeNumber = includeNumber
            generated = (try? PasswordGenerator.pronounceable(options: options)) ?? ""
        } else {
            var options = PasswordGenerator.TemplateOptions()
            options.pattern = pattern
            // An empty result (no placeholder / invalid pattern) leaves the
            // value blank, so the strength line and copy have nothing to act on.
            generated = (try? PasswordGenerator.template(options: options)) ?? ""
        }
        if recording {
            GeneratorHistory.shared.record(generated)
            currentRecorded = true
        } else {
            currentRecorded = false
        }
    }

    /// Records the on-appear value the moment the user takes it.
    private func recordIfUnrecorded() {
        guard !currentRecorded else { return }
        GeneratorHistory.shared.record(generated)
        currentRecorded = true
    }
}

/// UX-27: the recently generated values, with copy and clear. In-memory only —
/// see ``GeneratorHistory`` for the lifetime guarantees.
private struct GeneratorHistorySheet: View {
    let history: GeneratorHistory

    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            content
                .sheetTitle("Generator History")
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        // UX-39: Done only dismisses, so it takes Escape.
                        // Clear is destructive and stays off ⏎.
                        Button("Done") { dismiss() }
                            .keyboardShortcut(.cancelAction)
                    }
                    if !history.entries.isEmpty {
                        ToolbarItem(placement: .destructiveAction) {
                            Button("Clear", role: .destructive) { history.clear() }
                                .accessibilityIdentifier("generator-history-clear")
                        }
                    }
                }
        }
    }

    @ViewBuilder
    private var content: some View {
        if history.entries.isEmpty {
            ContentUnavailableView(
                "No History",
                systemImage: "clock.arrow.circlepath",
                description: Text("Values you generate appear here until the vault locks.")
            )
        } else {
            Form {
                Section {
                    ForEach(history.entries) { entry in
                        GeneratorHistoryRow(entry: entry)
                    }
                } footer: {
                    Text("Kept in memory only; cleared when the vault locks.")
                }
            }
        }
    }
}

private struct GeneratorHistoryRow: View {
    let entry: GeneratorHistory.Entry

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(entry.value)
                    .font(.body.monospaced())
                    // No .textSelection here: the system Copy it enables bypasses
                    // Clipboard.copyExpiring, so the value would be written with no
                    // expiry, no .localOnly, and no concealed type. Use the copy button.
                    .lineLimit(1)
                    .privacySensitive()
                Spacer(minLength: 8)
                Button("Copy", systemImage: "doc.on.doc") { Clipboard.copyExpiring(entry.value) }
                    .labelStyle(.iconOnly)
                    .buttonStyle(.borderless)
                    .help("Copy this value (clipboard clears after 60 seconds)")
                    .accessibilityLabel("Copy")
                    .accessibilityIdentifier("generator-history-copy")
            }
            Text(entry.date, format: .relative(presentation: .named))
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
        .padding(.vertical, 2)
    }
}

#Preview {
    GeneratorView()
}
