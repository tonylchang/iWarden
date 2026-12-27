import Foundation
import LocalAuthentication
import os
import Security

/// How a Keychain item is protected at rest and gated at read time.
public enum KeychainAccessPolicy: Sendable {
    /// Readable only while the device is unlocked; never leaves this device.
    case whenUnlockedThisDeviceOnly
    /// Readable after the first unlock since boot (background work);
    /// never leaves this device.
    case afterFirstUnlockThisDeviceOnly
    /// Requires the currently enrolled biometrics to read; invalidated when
    /// biometric enrollment changes; requires a device passcode.
    case biometryCurrentSet
}

public struct KeychainKey: Sendable {
    public let account: String
    public let policy: KeychainAccessPolicy

    public init(account: String, policy: KeychainAccessPolicy) {
        self.account = account
        self.policy = policy
    }
}

/// Minimal Keychain surface so key custody logic can be tested against a
/// fake. All items are generic passwords in the app's service namespace.
public protocol KeychainClient: Sendable {
    func set(_ data: Data, for key: KeychainKey) throws
    /// Returns nil when the item does not exist. A biometry-gated read
    /// prompts the user unless `context` is already authenticated.
    func data(for key: KeychainKey, context: LAContext?) throws -> Data?
    /// Presence check that never triggers a biometric prompt.
    func containsItem(for key: KeychainKey) throws -> Bool
    func removeItem(for key: KeychainKey) throws
}

/// The real Keychain, using the data-protection keychain so behavior matches
/// across iOS and future extension targets.
public struct SystemKeychain: KeychainClient {
    /// Status codes and fixed item names only — never key material.
    private static let logger = Logger(subsystem: "net.1x0.iWarden", category: "SystemKeychain")

    public let service: String
    /// Shared keychain access group; when set, items are readable by other
    /// targets (the AutoFill extension) that declare the same group.
    public let accessGroup: String?

    public init(service: String = "net.1x0.iWarden", accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
    }

    public func set(_ data: Data, for key: KeychainKey) throws {
        let protection = try protectionAttributes(for: key.policy)
        var addQuery = baseQuery(for: key)
        addQuery[kSecValueData as String] = data
        for (attribute, value) in protection { addQuery[attribute] = value }

        // Access-control items must be recreated, not updated:
        // `SecItemUpdate` cannot change `kSecAttrAccessControl` on an
        // existing item, and rewriting a biometry-gated item's value demands
        // user authentication — so the update path would either fail
        // (`errSecInteractionNotAllowed`), prompt unexpectedly, or silently
        // keep a stale ACL from before a biometric re-enrollment. The
        // delete/add window is acceptable here: these items hold re-derivable
        // quick-unlock wraps, and a crash in between leaves the item absent,
        // which fails safe (quick unlock disabled) rather than stale.
        if key.policy == .biometryCurrentSet {
            try removeItem(for: key)
            var status = SecItemAdd(addQuery as CFDictionary, nil)
            if status == errSecDuplicateItem {
                // A biometry-invalidated item can be invisible to queries
                // (delete reports not-found) while still colliding on add.
                // One more delete/add round trip clears the ghost.
                Self.logger.warning("biometry item add hit an invisible duplicate; retrying after delete")
                SecItemDelete(baseQuery(for: key) as CFDictionary)
                status = SecItemAdd(addQuery as CFDictionary, nil)
            }
            guard status == errSecSuccess else {
                // Status codes carry no key material; item names are fixed
                // non-secret identifiers.
                Self.logger.error("failed to recreate biometry-gated item \(key.account, privacy: .public): status \(status)")
                throw WardenSecurityError.keychain(status: status)
            }
            return
        }

        // Plain items use add-or-update: an interruption between a delete
        // and a re-add would destroy the item (e.g. lose the refresh token
        // mid-rotation). `SecItemAdd` followed by `SecItemUpdate` on a
        // duplicate leaves no window in which the item is absent.
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        switch addStatus {
        case errSecSuccess:
            return
        case errSecDuplicateItem:
            var attributes: [String: Any] = [kSecValueData as String: data]
            for (attribute, value) in protection { attributes[attribute] = value }
            let updateStatus = SecItemUpdate(baseQuery(for: key) as CFDictionary, attributes as CFDictionary)
            guard updateStatus == errSecSuccess else {
                throw WardenSecurityError.keychain(status: updateStatus)
            }
        default:
            throw WardenSecurityError.keychain(status: addStatus)
        }
    }

    /// The accessibility / access-control attributes for a policy, shared by
    /// the add and update paths so both agree on the item's protection.
    private func protectionAttributes(for policy: KeychainAccessPolicy) throws -> [String: Any] {
        switch policy {
        case .whenUnlockedThisDeviceOnly:
            return [kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
        case .afterFirstUnlockThisDeviceOnly:
            return [kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        case .biometryCurrentSet:
            var error: Unmanaged<CFError>?
            guard let accessControl = SecAccessControlCreateWithFlags(
                nil,
                kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                .biometryCurrentSet,
                &error
            ) else {
                throw WardenSecurityError.keychain(status: errSecParam)
            }
            return [kSecAttrAccessControl as String: accessControl]
        }
    }

    public func data(for key: KeychainKey, context: LAContext?) throws -> Data? {
        var query = baseQuery(for: key)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        if let context {
            query[kSecUseAuthenticationContext as String] = context
        }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            return result as? Data
        case errSecItemNotFound:
            return nil
        case errSecUserCanceled:
            throw WardenSecurityError.userCancelled
        default:
            throw WardenSecurityError.keychain(status: status)
        }
    }

    public func containsItem(for key: KeychainKey) throws -> Bool {
        var query = baseQuery(for: key)
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        // Attribute reads don't require user authentication; the
        // interaction-blocked context guarantees no prompt either way.
        query[kSecReturnAttributes as String] = true
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess, errSecInteractionNotAllowed:
            return true
        case errSecItemNotFound:
            return false
        default:
            throw WardenSecurityError.keychain(status: status)
        }
    }

    public func removeItem(for key: KeychainKey) throws {
        let status = SecItemDelete(baseQuery(for: key) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw WardenSecurityError.keychain(status: status)
        }
    }

    private func baseQuery(for key: KeychainKey) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key.account,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }
}
