import Foundation
import WardenPasskey

/// User preference for the default passkey algorithm when registering new
/// passkeys through the AutoFill extension. Stored in the shared App Group
/// suite so the extension process reads the same value the app writes.
///
/// The setting is non-secret metadata (an algorithm name), safe to store in
/// plaintext UserDefaults alongside other app preferences.
public enum PasskeySettings {
    public static let algorithmKey = "iwarden.passkey-algorithm"
    public static let appGroup = "group.net.1x0.iWarden"

    public static var defaults: UserDefaults {
        UserDefaults(suiteName: appGroup) ?? .standard
    }

    /// The user's preferred algorithm for new passkeys. Defaults to `.es256`
    /// (P-256) — the WebAuthn default and Bitwarden's current default.
    public static var defaultAlgorithm: PasskeyAlgorithm {
        guard let raw = defaults.string(forKey: algorithmKey),
              let algorithm = PasskeyAlgorithm(rawValue: raw) else {
            return .es256
        }
        return algorithm
    }

    public static func setDefaultAlgorithm(_ algorithm: PasskeyAlgorithm) {
        defaults.set(algorithm.rawValue, forKey: algorithmKey)
    }
}
