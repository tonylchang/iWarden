import Foundation

/// Shared parsing of the server's ISO8601 date strings.
///
/// Bitwarden's .NET backend serializes dates with varying fractional-second
/// precision, so parsing tries with fractional seconds first, then without.
/// The formatters are created once: constructing `ISO8601DateFormatter` is
/// expensive and these run inside view bodies. `ISO8601DateFormatter` isn't
/// documented as thread-safe, so calls serialize on a lock (parsing is fast,
/// and this keeps the helper usable from both view bodies and background
/// callers like the security report).
enum ISO8601Parsing {
    private static let lock = NSLock()
    // `nonisolated(unsafe)`: access is serialized by `lock` (see `date(from:)`).
    nonisolated(unsafe) private static let fractional: ISO8601DateFormatter = {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter
    }()

    nonisolated(unsafe) private static let plain: ISO8601DateFormatter = {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter
    }()

    /// The date `iso` represents, or nil when unparseable.
    static func date(from iso: String?) -> Date? {
        guard let iso else { return nil }
        lock.lock()
        defer { lock.unlock() }
        return fractional.date(from: iso) ?? plain.date(from: iso)
    }
}
