import Foundation

/// Errors from local key custody and secure storage. Cases carry no key
/// material or credentials.
public enum WardenSecurityError: Error, Equatable, Sendable {
    case keychain(status: OSStatus)
    case userCancelled
    /// PIN did not authenticate the wrapped key (wrong PIN).
    case invalidPin
    /// Too many consecutive wrong PINs: PIN unlock has been disabled and the
    /// user must unlock with their master password.
    case pinLockedOut
    /// PIN unlock is not configured (no wrapped key present).
    case pinUnlockNotEnabled
    case biometricsUnavailable
    /// The stored wrapped key blob is missing or structurally malformed
    /// (distinct from a wrong PIN, so it never counts against the attempt
    /// limit).
    case corruptWrappedKey
    case keyWrappingFailed
}
