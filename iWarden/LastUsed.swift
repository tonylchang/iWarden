import Foundation
import Observation

/// Local, per-profile record of when each vault item was last *used* — a
/// field copied, the password revealed, or its website opened — powering the
/// "Last Used" sort (UX-14).
///
/// Privacy: this is metadata only. The store holds item **ids and
/// timestamps**, keyed per profile in `UserDefaults` — never any item
/// content (no names, usernames, or secrets). Entries untouched for about a
/// year are pruned on save, so ids of long-deleted items don't accumulate.
///
/// AutoFill fills happen in the extension process and are **not** recorded —
/// last-used tracking is client-side (this app process) only.
@MainActor
@Observable
final class LastUsed {
    static let shared = LastUsed()

    /// Entries older than this are dropped on save: an item untouched for a
    /// year carries no meaningful recency signal, and pruning keeps the map
    /// bounded.
    private static let maxAge: TimeInterval = 365 * 24 * 60 * 60

    private static func key(_ profileId: String) -> String {
        "iwarden.last-used.\(profileId)"
    }

    /// Bumped on every recording. Reading it inside ``dates(profileId:)``
    /// registers observation, so a visible "Last Used"-sorted list re-sorts
    /// when a copy/reveal lands. The caches themselves are observation-
    /// ignored: they're filled lazily during view updates, and mutating
    /// tracked state mid-update would be unsound.
    private(set) var revision = 0
    /// In-memory mirror per profile, loaded on first access so sorting never
    /// re-reads `UserDefaults` per comparison.
    @ObservationIgnored private var cache: [String: [String: Date]] = [:]

    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    /// When each item of the profile was last used, keyed by item id. Empty
    /// when the profile is unknown or nothing has been recorded.
    func dates(profileId: String?) -> [String: Date] {
        guard let profileId else { return [:] }
        _ = revision // observation hook; see `revision`
        if let cached = cache[profileId] { return cached }
        let stored = (defaults.dictionary(forKey: Self.key(profileId)) as? [String: Double]) ?? [:]
        let dates = stored.mapValues { Date(timeIntervalSinceReferenceDate: $0) }
        cache[profileId] = dates
        return dates
    }

    /// Records that the item was just used (a copy, reveal, or website
    /// open). A nil profile id (a session with no stored profile) records
    /// nothing rather than pooling accounts under one key.
    func record(_ itemId: String, profileId: String?) {
        guard let profileId else { return }
        let cutoff = Date().addingTimeInterval(-Self.maxAge)
        var dates = dates(profileId: profileId).filter { $0.value > cutoff }
        dates[itemId] = Date()
        cache[profileId] = dates
        defaults.set(
            dates.mapValues(\.timeIntervalSinceReferenceDate),
            forKey: Self.key(profileId)
        )
        revision += 1
    }
}
