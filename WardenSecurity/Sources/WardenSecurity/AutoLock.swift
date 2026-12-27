import Foundation

/// How long an unlocked vault may sit in the background before it locks.
public enum VaultTimeout: Int, CaseIterable, Identifiable, Sendable {
    case immediately = 0
    case oneMinute = 60
    case fiveMinutes = 300
    case fifteenMinutes = 900
    case oneHour = 3600

    public var id: Int { rawValue }

    public var label: String {
        switch self {
        case .immediately: "Immediately"
        case .oneMinute: "After 1 minute"
        case .fiveMinutes: "After 5 minutes"
        case .fifteenMinutes: "After 15 minutes"
        case .oneHour: "After 1 hour"
        }
    }
}

/// What happens when the vault times out: lock (keep the encrypted cache so
/// it can be quick-unlocked) or fully log out (drop the cache, quick-unlock
/// keys, and tokens — a fresh sign-in is required).
public enum VaultTimeoutAction: Int, CaseIterable, Identifiable, Sendable {
    case lock = 0
    case logOut = 1

    public var id: Int { rawValue }

    public var label: String {
        switch self {
        case .lock: "Lock"
        case .logOut: "Log Out"
        }
    }
}

public enum AutoLockPolicy {
    /// Whether a vault that entered the background at `backgroundedAt`
    /// should be locked when returning to the foreground at `now`.
    ///
    /// A negative elapsed interval (the wall clock was moved backward while
    /// the app was suspended) is treated as "lock" so the clock cannot be used
    /// to keep the vault unlocked past its timeout. Callers that can should
    /// prefer ``shouldLock(timeout:elapsedSeconds:)`` with a monotonic clock,
    /// which is immune to wall-clock changes entirely.
    public static func shouldLock(backgroundedAt: Date?, timeout: VaultTimeout, now: Date) -> Bool {
        guard let backgroundedAt else { return false }
        if timeout == .immediately { return true }
        let elapsed = now.timeIntervalSince(backgroundedAt)
        if elapsed < 0 { return true }
        return elapsed >= Double(timeout.rawValue)
    }

    /// Whether the vault should lock given a monotonic elapsed interval (in
    /// seconds) since it was backgrounded. Use with `ContinuousClock`/
    /// `mach_continuous_time` so setting the device clock cannot defer the
    /// lock.
    public static func shouldLock(timeout: VaultTimeout, elapsedSeconds: Double) -> Bool {
        if timeout == .immediately { return true }
        return elapsedSeconds >= Double(timeout.rawValue)
    }
}
