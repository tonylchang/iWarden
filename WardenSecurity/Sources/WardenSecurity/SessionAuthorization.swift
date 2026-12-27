import Foundation

/// A revocable authorization shared by copies of one unlocked session.
/// Re-unlocking creates a new instance, even for the same account. Contains no
/// key material. The lock serializes revocation with short synchronous secret
/// operations; never hold it across an await or call back into session state.
public final class SessionAuthorization: @unchecked Sendable, Equatable {
    private let lock = NSLock()
    private var active = true

    public init() {}

    public var isActive: Bool { lock.withLock { active } }

    public func revoke() {
        lock.withLock { active = false }
    }

    public func check() throws {
        guard isActive, !Task.isCancelled else { throw CancellationError() }
    }

    /// Rechecks after authentication and makes secret use atomic with respect
    /// to revoke(). A completed revocation cannot be followed by a new use.
    public func withAuthorization<T>(_ body: () throws -> T) throws -> T {
        try lock.withLock {
            guard active, !Task.isCancelled else { throw CancellationError() }
            return try body()
        }
    }

    public static func == (lhs: SessionAuthorization, rhs: SessionAuthorization) -> Bool {
        lhs === rhs
    }
}
