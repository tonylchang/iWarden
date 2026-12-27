import Foundation
import Security

/// Resolves a shared keychain access group's full name at runtime.
///
/// The `keychain-access-groups` entitlement is written as
/// `$(AppIdentifierPrefix)net.1x0.iWarden.shared`, but `SecItem` queries
/// need the prefix-resolved value — e.g. `6S59K4Y6Z7.net.1x0.iWarden.shared`
/// on device, and a different seed in the simulator. Hardcoding a team id
/// would break one of the two, so instead we read the app's own
/// application-identifier access group and reuse its prefix. Both the app
/// and the AutoFill extension resolve to the same string because they share
/// the same app-identifier prefix.
public enum KeychainAccessGroup {
    public static func resolved(suffix: String) -> String? {
        guard let prefix = applicationIdentifierPrefix() else { return nil }
        return "\(prefix).\(suffix)"
    }

    /// Reads the leading app-identifier prefix by round-tripping a probe
    /// item through the keychain's default (application-identifier) access
    /// group, which every target is implicitly entitled to. The probe is
    /// deleted again once its access group has been read, so the resolution
    /// leaves nothing behind in the keychain.
    private static func applicationIdentifierPrefix() -> String? {
        let probe: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "net.1x0.iWarden.access-group-probe",
            // Resolution happens in both the app and extension, sometimes at
            // the same time. Each call owns its probe so another resolver's
            // defer cannot delete an item between our add and attribute read.
            kSecAttrAccount as String: UUID().uuidString,
            kSecUseDataProtectionKeychain as String: true,
            // This empty marker must remain usable wherever background token
            // custody is usable. It contains no vault key or credential.
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        defer { SecItemDelete(probe as CFDictionary) }
        var query = probe
        query[kSecReturnAttributes as String] = true
        var result: CFTypeRef?
        var status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            let addStatus = SecItemAdd(probe as CFDictionary, nil)
            guard addStatus == errSecSuccess || addStatus == errSecDuplicateItem else { return nil }
            status = SecItemCopyMatching(query as CFDictionary, &result)
        }
        guard status == errSecSuccess,
              let attributes = result as? [String: Any],
              let group = attributes[kSecAttrAccessGroup as String] as? String else {
            return nil
        }
        return group.split(separator: ".").first.map(String.init)
    }
}
