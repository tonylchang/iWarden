import Foundation
import WardenAPI
import WardenCrypto
import WardenStore
import WardenVault

enum AppError: Error {
    case invalidServerURL
    case emptyFolderName
    case emergencyAccessKeyUnavailable
    /// Attempted to write an org-shared item whose organization key isn't
    /// held this session (so its fields can't be re-encrypted correctly).
    case organizationKeyUnavailable
    /// The item's type is newer than this app, so a write could not preserve it.
    case unsupportedItemType
    /// An attachment can't be re-encrypted for the item's new owner.
    case attachmentCannotMove
}

/// Snapshot of the cached account needed to show the lock screen and unlock
/// offline. Contains no plaintext key material.
struct LockedAccount: Sendable {
    let profileId: String
    let email: String
    let kdf: KdfConfiguration
    let derivationSalt: String
    let protectedUserKey: String
    let environment: ServerEnvironment?
    let serverRevisionMs: Int64?
    let accountContext: VaultAccountContext?

    @MainActor
    init?(stored: StoredAccount) {
        guard let kdf = try? stored.kdfConfiguration() else { return nil }
        self.profileId = stored.profileId
        self.email = stored.email
        self.kdf = kdf
        self.derivationSalt = stored.derivationSalt
        self.protectedUserKey = stored.protectedUserKey
        self.environment = stored.serverEnvironment
        self.serverRevisionMs = stored.serverRevisionMs
        self.accountContext = try? VaultAccountContext(stored)
    }
}

/// The second-factor methods iWarden can collect a code for at login. Raw
/// values are Bitwarden's provider ids (0 = authenticator TOTP, 1 = email;
/// 5, the remember-token bypass, is handled internally, and Duo/WebAuthn/
/// hardware keys are not supported yet).
enum TwoFactorMethod: Int, CaseIterable, Identifiable {
    case authenticator = 0
    case email = 1
    /// Yubico OTP — a hardware security key emits a 44-character one-time code
    /// (typed over USB/Lightning HID, or read over NFC). Submitted as an
    /// ordinary token, so it works with any server including self-hosted.
    case yubiKeyOTP = 3
    /// FIDO2/WebAuthn security key — a native assertion (no typed code). The
    /// server's relying-party id must be in the app's Associated Domains, so
    /// this covers Bitwarden cloud but not arbitrary self-hosted domains.
    case securityKey = 7

    var id: Int { rawValue }

    var label: String {
        switch self {
        case .authenticator: "Authenticator"
        case .email: "Email"
        case .yubiKeyOTP: "YubiKey OTP"
        case .securityKey: "Security Key"
        }
    }

    /// Whether this method is fulfilled by a native prompt rather than a typed
    /// code — the login screen swaps the code field for an action button.
    var usesNativePrompt: Bool { self == .securityKey }

    /// Human-readable instruction shown beneath the code field / button.
    var prompt: String {
        switch self {
        case .authenticator: "Enter the code from your authenticator app."
        case .email: "A verification code will be emailed to your account's address."
        case .yubiKeyOTP: "Insert your security key and tap it to enter its one-time code, or type the code."
        case .securityKey: "Insert your security key and follow the prompt to authenticate."
        }
    }
}

/// The server the user picks at login.
enum ServerChoice: String, CaseIterable, Identifiable {
    case bitwardenUS = "Bitwarden.com"
    case bitwardenEU = "Bitwarden.eu"
    case selfHosted = "Self-hosted"

    var id: String { rawValue }

    func environment(selfHostedURL: String) throws -> ServerEnvironment {
        switch self {
        case .bitwardenUS:
            return .bitwardenUS
        case .bitwardenEU:
            return .bitwardenEU
        case .selfHosted:
            // Rejects `http://` to a routable host (cleartext credentials);
            // loopback stays allowed for local development.
            do {
                return try ServerEnvironment.selfHosted(validating: selfHostedURL)
            } catch {
                throw AppError.invalidServerURL
            }
        }
    }
}
