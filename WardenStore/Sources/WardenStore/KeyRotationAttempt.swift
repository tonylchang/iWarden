import Foundation
import WardenAPI
import WardenCrypto

/// Public and encrypted account metadata only. A recovery record never keeps a
/// plaintext user key, password, token or master-password authentication hash.
public struct KeyRotationAccount: Codable, Equatable, Sendable {
    public let profileId: String
    public let email: String
    public let apiBaseURL: URL
    public let identityBaseURL: URL
    public let protectedUserKey: String
    public let encryptedPrivateKey: String?
    public let unlockParameters: PreloginResponse
    public let authenticationParameters: PreloginResponse

    @MainActor
    public init(_ account: StoredAccount) throws {
        guard let environment = account.serverEnvironment else { throw KeyRotationRecoveryError.invalidRecord }
        profileId = account.profileId; email = account.email
        apiBaseURL = environment.apiBaseURL; identityBaseURL = environment.identityBaseURL
        protectedUserKey = account.protectedUserKey; encryptedPrivateKey = account.encryptedPrivateKey
        unlockParameters = try account.unlockParameters
        authenticationParameters = try account.authenticationParameters()
    }
}

public struct KeyRotationAttempt: Codable, Sendable {
    public let attemptId: String
    public let account: KeyRotationAccount
    public let candidateProtectedUserKey: String
    /// Original raw snapshot, authenticated-encrypted under the original user
    /// key. The mutation payload's authentication hashes are NOT stored here.
    public let encryptedRecoverySnapshot: String
    public let payloadSHA256: Data
    public let startedAt: Date
}

public enum KeyRotationRecoveryError: Error, LocalizedError, Sendable {
    case required, invalidRecord, accountChanged, pendingChanges, unavailable, notConfirmed, unexpectedKey, incompleteSnapshot
    public var errorDescription: String? {
        switch self {
        case .required:
            return "This account's key rotation needs an online check. Its encrypted recovery data is kept on this device."
        case .invalidRecord:
            return "The saved key-rotation recovery data couldn't be read. Keep this device's vault data and contact support."
        case .accountChanged:
            return "The account changed before key rotation could be saved. Unlock it again before continuing."
        case .pendingChanges:
            return "Sync or review pending vault changes before rotating the account key."
        case .unavailable:
            return "Key rotation requires a saved vault with working recovery storage."
        case .notConfirmed:
            return "The server still reports the old key. Rotation hasn't been confirmed. Keep the recovery data and check again later; don't repeat rotation."
        case .unexpectedKey:
            return "The server reports a different account key or unlock setup. Recovery data is kept; this rotation can't be resolved automatically."
        case .incompleteSnapshot:
            return "iWarden couldn't verify the server's vault after rotation. The vault stays locked and your encrypted recovery copy is kept."
        }
    }
}
