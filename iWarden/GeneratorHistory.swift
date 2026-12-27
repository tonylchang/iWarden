import Foundation
import Observation

/// In-memory record of recently generated values, shared by every generator
/// surface (the vault tab, the standalone sheet, and the editor's Use flow).
/// A recovery net for a value that was copied into a site but never saved to
/// an item (UX-27).
///
/// Generated values are secrets: entries live only in process memory — never
/// persisted or synced — and `AppModel` clears the list on every transition
/// away from the unlocked state, so nothing survives a lock, account switch,
/// or sign-out.
@MainActor
@Observable
final class GeneratorHistory {
    static let shared = GeneratorHistory()

    struct Entry: Identifiable {
        let id = UUID()
        let value: String
        let date: Date
    }

    /// Newest first, capped at ``limit``.
    private(set) var entries: [Entry] = []

    /// Ten is enough for the "generated it, pasted it, lost it" recovery this
    /// exists for, and keeps the amount of secret material in memory small.
    private let limit = 10

    private init() {}

    /// Records a newly generated value — every value shown, matching
    /// Bitwarden's generator history. Empty values (generator errors) are
    /// skipped.
    func record(_ value: String) {
        guard !value.isEmpty else { return }
        entries.insert(Entry(value: value, date: .now), at: 0)
        if entries.count > limit {
            entries.removeLast(entries.count - limit)
        }
    }

    /// Drops all entries. Called by `AppModel` when the session leaves the
    /// unlocked state, and by the History sheet's Clear button.
    func clear() {
        entries.removeAll()
    }
}
