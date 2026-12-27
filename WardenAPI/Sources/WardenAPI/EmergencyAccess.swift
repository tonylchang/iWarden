import Foundation

/// A trusted emergency-access contact (grantee) as the grantor sees it —
/// `GET /emergency-access/trusted`. Wire shape verified against Vaultwarden
/// (docs/design/EMERGENCY_ACCESS.md).
public struct EmergencyAccessGrantee: Decodable, Sendable, Identifiable, Equatable {
    public let id: String
    /// The grantee's user id — needed to fetch their public key at confirm
    /// time. Nil for an invite to an email with no account yet.
    public let granteeId: String?
    public let email: String
    public let name: String?
    /// Raw status; see ``EmergencyAccessStatus``.
    public let status: Int
    /// Raw type; see ``EmergencyAccessType``.
    public let type: Int
    public let waitTimeDays: Int

    public var statusValue: EmergencyAccessStatus? { EmergencyAccessStatus(rawValue: status) }
    public var typeValue: EmergencyAccessType? { EmergencyAccessType(rawValue: type) }
}

/// A grantor who trusts *you* with emergency access — `GET
/// /emergency-access/granted` (the grantee's view of the relationship).
public struct EmergencyAccessGrantor: Decodable, Sendable, Identifiable, Equatable {
    public let id: String
    public let grantorId: String?
    public let name: String?
    public let email: String
    public let status: Int
    public let type: Int
    public let waitTimeDays: Int

    public var statusValue: EmergencyAccessStatus? { EmergencyAccessStatus(rawValue: status) }
    public var typeValue: EmergencyAccessType? { EmergencyAccessType(rawValue: type) }
}

/// The payload of `POST /emergency-access/{id}/view`: the grantor's ciphers
/// plus the grantor's user key RSA-encrypted to the grantee's public key. The
/// grantee unwraps `keyEncrypted` with their RSA private key, then decrypts
/// `ciphers` with it.
public struct EmergencyAccessViewData: Decodable, Sendable {
    public let ciphers: [Cipher]
    public let keyEncrypted: String
}

/// The payload of `POST /emergency-access/{id}/takeover`: the grantor's user
/// key (RSA-wrapped to the grantee) plus the grantor's KDF, so the grantee can
/// re-wrap it under a new master password of the grantor's account.
public struct EmergencyAccessTakeover: Decodable, Sendable {
    public let keyEncrypted: String
    public let kdf: Int
    // UInt32 (like PreloginResponse) so the decoder rejects a negative or
    // oversized server value up front, instead of a later UInt32(_:) force-cast
    // trapping. Validated against KdfBounds via KdfConfiguration.validated.
    public let kdfIterations: UInt32
    public let kdfMemory: UInt32?
    public let kdfParallelism: UInt32?
}

/// What a grantee may do once access is granted.
public enum EmergencyAccessType: Int, Sendable, CaseIterable {
    /// Read the grantor's vault.
    case view = 0
    /// Reset the grantor's master password (full takeover).
    case takeover = 1
}

/// Where an emergency-access relationship is in its lifecycle.
public enum EmergencyAccessStatus: Int, Sendable {
    case invited = 0
    case accepted = 1
    case confirmed = 2
    case recoveryInitiated = 3
    case recoveryApproved = 4
}
