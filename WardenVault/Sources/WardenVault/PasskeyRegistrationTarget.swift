import Foundation
import WardenCrypto

public struct PasskeyRegistrationTarget: Identifiable, Equatable, Sendable {
    public let id: String
    public let name: String
    public let username: String
}

extension VaultUnlocker {
    public func registrationTargets(account: VaultAccountContext, userKey: SymmetricCryptoKey) throws -> [PasskeyRegistrationTarget] {
        try validate(account)
        return try personalRegistrationTargets(profileId: account.profileId, userKey: userKey)
    }
}
