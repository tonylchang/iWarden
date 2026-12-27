import Combine
import SwiftUI
import WardenCrypto

/// An authenticator-style screen: every login that carries a one-time-code
/// (TOTP) seed, with its live code and a countdown ring, tap-to-copy — so the
/// codes you reach for are all in one place instead of one item at a time.
///
/// Each seed is decrypted **once** when the sheet opens (into a `TotpGenerator`
/// held only while it's on screen); the per-second tick only recomputes codes
/// (a cheap HMAC), never re-decrypts. Codes go to the 60-second expiring
/// clipboard, and the whole surface is behind the unlock gate + capture shield
/// like every other secret.
struct VerificationCodesView: View {
    let model: AppModel
    let session: VaultSession
    @Environment(\.dismiss) private var dismiss

    private struct Entry: Identifiable {
        let id: String
        let name: String
        let username: String
        let generator: TotpGenerator
    }

    @State private var entries: [Entry] = []
    @State private var now = Date()
    private let ticker = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        NavigationStack {
            content
                .sheetTitle("Verification Codes")
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Done") { dismiss() }
                            .keyboardShortcut(.cancelAction)
                    }
                }
        }
        // Decrypt seeds once; the ticker only advances `now`.
        .task { entries = buildEntries() }
        .onReceive(ticker) { now = $0 }
    }

    @ViewBuilder
    private var content: some View {
        if entries.isEmpty {
            ContentUnavailableView(
                "No Verification Codes",
                systemImage: "clock.badge.questionmark",
                description: Text("Logins set up with a one-time code (TOTP) show their live codes here.")
            )
        } else {
            Form {
                Section {
                    ForEach(entries) { row($0) }
                } footer: {
                    Text("Tap a code to copy it. The clipboard clears after 60 seconds.")
                }
            }
            .harborScreen()
            .harborSectionSpacing()
        }
    }

    private func row(_ entry: Entry) -> some View {
        let code = entry.generator.code(at: now)
        let remaining = entry.generator.secondsUntilRotation(at: now)
        return Button {
            if model.copyVaultValue(authorization: session.authorization, { _ in code }) {
                LastUsed.shared.record(entry.id, profileId: session.profileId)
            }
        } label: {
            HStack(spacing: 12) {
                CountdownRing(remaining: remaining, period: entry.generator.period)
                    .frame(width: 24, height: 24)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 1) {
                    Text(entry.name).lineLimit(1)
                    if !entry.username.isEmpty {
                        Text(entry.username)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 8)
                Text(formatted(code))
                    .font(.title3.monospaced())
                    .contentTransition(.numericText())
                    .foregroundStyle(.tint)
                Image(systemName: "doc.on.doc")
                    .font(.footnote)
                    .foregroundStyle(.tertiary)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        // Speak the digits individually and mark the countdown so VoiceOver
        // doesn't re-announce the whole row every tick. `children: .ignore`
        // drops the underlying Button's role, so re-declare `.isButton` — else
        // the collapsed element isn't exposed as a focusable control on macOS
        // and VoiceOver skips the row entirely (§5.2).
        .accessibilityElement(children: .ignore)
        .accessibilityAddTraits(.isButton)
        .accessibilityLabel(entry.username.isEmpty ? entry.name : "\(entry.name), \(entry.username)")
        .accessibilityValue("Code \(code.map(String.init).joined(separator: " ")), rotates in \(remaining) seconds")
        .accessibilityHint("Copies the verification code.")
        .accessibilityAddTraits(.updatesFrequently)
    }

    /// "123 456" reads better than "123456"; matches the item detail and
    /// authenticator apps. Splits even-length codes (6 or 8 digits) in half.
    private func formatted(_ code: String) -> String {
        guard code.count.isMultiple(of: 2), code.count >= 6 else { return code }
        let middle = code.index(code.startIndex, offsetBy: code.count / 2)
        return "\(code[..<middle]) \(code[middle...])"
    }

    private func buildEntries() -> [Entry] {
        session.items
            .filter { !$0.isArchived }
            .compactMap { item -> Entry? in
                guard let generator = session.totpGenerator(for: item) else { return nil }
                return Entry(id: item.id, name: item.name, username: item.username ?? "", generator: generator)
            }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }
}

/// A ring that empties over the code's period, with the seconds remaining in
/// the middle — the familiar authenticator countdown.
private struct CountdownRing: View {
    let remaining: Int
    let period: TimeInterval

    var body: some View {
        let fraction = period > 0 ? min(max(Double(remaining) / period, 0), 1) : 0
        ZStack {
            Circle().stroke(.tint.opacity(0.2), lineWidth: 2.5)
            Circle()
                .trim(from: 0, to: fraction)
                .stroke(.tint, style: StrokeStyle(lineWidth: 2.5, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .animation(.linear(duration: 0.9), value: fraction)
            Text("\(remaining)")
                .font(.system(size: 10, weight: .medium))
                .monospacedDigit()
                .foregroundStyle(.secondary)
        }
    }
}
