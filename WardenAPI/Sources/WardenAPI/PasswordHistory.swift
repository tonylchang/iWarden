import Foundation

extension PasswordHistoryEntry {
    /// How many previous passwords Bitwarden clients keep.
    public static let limit = 5

    /// Orders by date rather than position: earlier versions of this app
    /// appended entries, so stored lists can run either way. Entries with an
    /// unreadable date go last, so they are the first to be trimmed.
    public static func newestFirst(_ history: [PasswordHistoryEntry]) -> [PasswordHistoryEntry] {
        history.enumerated().map { (date: date(from: $0.element.lastUsedDate) ?? .distantPast, offset: $0.offset, entry: $0.element) }
            .sorted { ($0.date, $1.offset) > ($1.date, $0.offset) }
            .map(\.entry)
    }

    /// The newest entries of two copies of one item's history. Encryption is
    /// randomized, so equal ciphertext means the same entry, even when a
    /// server has rewritten its date in another format. Both lists must be
    /// encrypted under the same key.
    public static func merged(_ first: [PasswordHistoryEntry]?, _ second: [PasswordHistoryEntry]?) -> [PasswordHistoryEntry]? {
        var seen: Set<String> = []
        let all = ((first ?? []) + (second ?? [])).filter { seen.insert($0.password).inserted }
        return all.isEmpty ? nil : Array(newestFirst(all).prefix(limit))
    }

    /// Parses an ISO 8601 date with any number of fractional digits. Writers
    /// differ (none, three, or seven), and `ISO8601DateFormatter` keeps only
    /// milliseconds, so the fraction is added separately.
    public static func date(from text: String) -> Date? {
        var whole = text, fraction = 0.0
        if let range = text.range(of: #"\.\d+"#, options: .regularExpression) {
            fraction = Double("0" + text[range]) ?? 0
            whole.removeSubrange(range)
        }
        return lock.withLock { formatter.date(from: whole) }?.addingTimeInterval(fraction)
    }

    // One shared formatter, because creating them is slow and lists are parsed
    // while drawing. `nonisolated(unsafe)`: access is serialized by `lock`.
    private static let lock = NSLock()
    nonisolated(unsafe) private static let formatter = ISO8601DateFormatter()
}
