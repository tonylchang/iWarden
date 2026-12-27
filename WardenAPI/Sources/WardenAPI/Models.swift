import Foundation
import WardenCrypto

/// Response to the prelogin call that tells the client which KDF to run
/// before it can authenticate.
public struct PreloginResponse: Codable, Equatable, Sendable {
    /// Server KDF identifiers: 0 = PBKDF2-SHA-256, 1 = Argon2id.
    public let kdf: Int
    public let kdfIterations: UInt32
    public let kdfMemory: UInt32?
    public let kdfParallelism: UInt32?
    public let masterPasswordSalt: String?

    private enum CodingKeys: String, CodingKey { case kdf, kdfIterations, kdfMemory, kdfParallelism, kdfSettings, salt }
    private struct Settings: Decodable {
        let kdfType: Int
        let iterations: UInt32
        let memory: UInt32?
        let parallelism: UInt32?
    }

    public init(configuration: KdfConfiguration, salt: String? = nil) {
        switch configuration {
        case .pbkdf2(let iterations):
            kdf = 0; kdfIterations = iterations; kdfMemory = nil; kdfParallelism = nil
        case .argon2id(let iterations, let memory, let parallelism):
            kdf = 1; kdfIterations = iterations; kdfMemory = memory; kdfParallelism = parallelism
        }
        masterPasswordSalt = salt
    }

    public func encode(to encoder: Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encode(kdf, forKey: .kdf)
        try values.encode(kdfIterations, forKey: .kdfIterations)
        try values.encodeIfPresent(kdfMemory, forKey: .kdfMemory)
        try values.encodeIfPresent(kdfParallelism, forKey: .kdfParallelism)
        try values.encodeIfPresent(masterPasswordSalt, forKey: .salt)
    }

    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        if values.contains(.kdfSettings) {
            // A present modern object is authoritative. Malformed/unsafe
            // settings must never be replaced by legacy fields in the body.
            let settings = try values.decode(Settings.self, forKey: .kdfSettings)
            kdf = settings.kdfType
            kdfIterations = settings.iterations
            kdfMemory = settings.memory
            kdfParallelism = settings.parallelism
        } else {
            kdf = try values.decode(Int.self, forKey: .kdf)
            kdfIterations = try values.decode(UInt32.self, forKey: .kdfIterations)
            kdfMemory = try values.decodeIfPresent(UInt32.self, forKey: .kdfMemory)
            kdfParallelism = try values.decodeIfPresent(UInt32.self, forKey: .kdfParallelism)
        }
        masterPasswordSalt = try values.decodeIfPresent(String.self, forKey: .salt)
        if masterPasswordSalt?.isEmpty == true {
            throw WardenAPIError.invalidServerResponse("empty password derivation salt")
        }
    }

    public func derivationSalt(email: String) -> String {
        masterPasswordSalt ?? email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    public func deriveMasterKey(masterPassword: String, email: String) throws -> MasterKey {
        try MasterKey.derive(masterPassword: masterPassword, salt: derivationSalt(email: email), kdf: kdfConfiguration())
    }

    public func kdfConfiguration() throws -> KdfConfiguration {
        try KdfConfiguration.validated(
            kdf: kdf, iterations: kdfIterations, memoryMiB: kdfMemory, parallelism: kdfParallelism
        )
    }
}

extension KdfConfiguration {
    /// Validates raw server-reported KDF parameters against ``KdfBounds`` and
    /// builds a configuration, or throws. Shared by prelogin **and**
    /// emergency-access takeover so every server-driven KDF is bounds-checked
    /// the same way — a hostile server can't downgrade key derivation (or, in
    /// the takeover path, force a trapping out-of-range value) on either route.
    public static func validated(
        kdf: Int, iterations: UInt32, memoryMiB: UInt32?, parallelism: UInt32?
    ) throws -> KdfConfiguration {
        switch kdf {
        case 0:
            guard iterations >= KdfBounds.minPbkdf2Iterations else {
                throw WardenAPIError.insecureKdfParameters(
                    reason: "PBKDF2 iterations \(iterations) below the minimum \(KdfBounds.minPbkdf2Iterations)"
                )
            }
            guard iterations <= KdfBounds.maxPbkdf2Iterations else {
                throw WardenAPIError.insecureKdfParameters(
                    reason: "PBKDF2 iterations \(iterations) above the maximum \(KdfBounds.maxPbkdf2Iterations)"
                )
            }
            return .pbkdf2(iterations: iterations)
        case 1:
            guard let memoryMiB, let parallelism else {
                throw WardenAPIError.invalidServerResponse("Argon2id KDF missing memory or parallelism")
            }
            guard KdfBounds.argon2Iterations.contains(iterations) else {
                throw WardenAPIError.insecureKdfParameters(
                    reason: "Argon2id iterations \(iterations) outside \(KdfBounds.argon2Iterations)"
                )
            }
            guard KdfBounds.argon2MemoryMiB.contains(memoryMiB) else {
                throw WardenAPIError.insecureKdfParameters(
                    reason: "Argon2id memory \(memoryMiB) MiB outside \(KdfBounds.argon2MemoryMiB)"
                )
            }
            guard KdfBounds.argon2Parallelism.contains(parallelism) else {
                throw WardenAPIError.insecureKdfParameters(
                    reason: "Argon2id parallelism \(parallelism) outside \(KdfBounds.argon2Parallelism)"
                )
            }
            return .argon2id(iterations: iterations, memoryMiB: memoryMiB, parallelism: parallelism)
        default:
            throw WardenAPIError.invalidServerResponse("unknown KDF type \(kdf)")
        }
    }
}

/// Accepted ranges for server-reported KDF parameters. Lower bounds defend
/// against a hostile server downgrading key derivation to a brute-forceable
/// cost; upper bounds defend against memory-exhaustion. The upper bounds and
/// Argon2 ranges match the limits enforced by the official Bitwarden clients.
///
/// The PBKDF2 floor is deliberately *stricter* than Bitwarden's legacy
/// absolute minimum (5,000): prelogin is unauthenticated, so a MITM can lie
/// about the iteration count to capture a cheap-to-crack authorization hash.
/// 100,000 was Bitwarden's client default from 2018 until the 600,000 bump
/// in 2023, so any genuine account should be at or above it; anything lower
/// is either a hostile downgrade or a server configuration dangerous enough
/// to refuse. Note this floor applies at login only — an already-cached
/// account (`StoredAccount`) keeps unlocking offline regardless.
public enum KdfBounds {
    public static let minPbkdf2Iterations: UInt32 = 100_000
    public static let maxPbkdf2Iterations: UInt32 = 10_000_000
    public static let argon2Iterations: ClosedRange<UInt32> = 2...10
    public static let argon2MemoryMiB: ClosedRange<UInt32> = 16...1024
    public static let argon2Parallelism: ClosedRange<UInt32> = 1...16
}

/// The identity server's token grant: snake_case OAuth fields plus
/// Bitwarden's PascalCase key payload.
///
/// **Token expiry — future work:** `expiresIn` is decoded but not currently
/// used for proactive refresh. The access token is passed as a plain `String`
/// throughout the codebase; when it expires, API calls fail with 401 and the
/// caller reactively refreshes and retries. Retrofitting proactive expiry
/// tracking would mean wrapping the access token in a struct carrying the
/// expiry timestamp (computed from `expiresIn` at receipt time) and adding
/// pre-flight expiry checks before API calls. This touches every call site
/// that passes an access token (SessionService, SyncService, VaultService,
/// AppModel, extensions). The reactive pattern is correct but wastes a round
/// trip on every expired-token call.
public struct IdentityTokenResponse: Decodable, Sendable {
    public let accessToken: String
    public let expiresIn: Int?
    public let tokenType: String
    public let refreshToken: String?
    /// Master-password-wrapped user key. Structured unlock data is
    /// authoritative; refresh grants may omit it entirely.
    public let key: String?
    /// The user's RSA private key (an EncString) unwrapped with the user key.
    /// Structured V1 AccountKeys take precedence over the deprecated field.
    public let privateKey: String?
    /// Long-lived second-factor bypass token, returned when the client asked
    /// the server to remember this device.
    public let twoFactorToken: String?
    public let masterPasswordUnlock: MasterPasswordUnlockData?

    enum CodingKeys: String, CodingKey {
        case accessToken = "access_token"
        case expiresIn = "expires_in"
        case tokenType = "token_type"
        case refreshToken = "refresh_token"
        case key = "Key"
        case privateKey = "PrivateKey"
        case twoFactorToken = "TwoFactorToken"
        case accountKeys = "AccountKeys"
        case accountKeysAlias = "accountKeys"
        case userDecryptionOptions = "UserDecryptionOptions"
        case userDecryptionOptionsAlias = "userDecryptionOptions"
    }

    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        let modern = try values.accountKeys(.accountKeys, alias: .accountKeysAlias)
        let options = try values.decodeAliasedIfPresent(UserDecryptionData.self,
            primary: .userDecryptionOptions, alias: .userDecryptionOptionsAlias)
        if let options, options.hasMasterPassword != true, options.masterPasswordUnlock == nil {
            throw WardenAPIError.unsupportedAccountUnlock
        }
        masterPasswordUnlock = options?.masterPasswordUnlock
        accessToken = try values.decode(String.self, forKey: .accessToken)
        expiresIn = try values.decodeIfPresent(Int.self, forKey: .expiresIn)
        tokenType = try values.decode(String.self, forKey: .tokenType)
        refreshToken = try values.decodeIfPresent(String.self, forKey: .refreshToken)
        key = try masterPasswordUnlock?.wrappedUserKey ?? values.decodeIfPresent(String.self, forKey: .key)
        privateKey = try modern?.wrappedPrivateKey ?? values.decodeIfPresent(String.self, forKey: .privateKey)
        twoFactorToken = try values.decodeIfPresent(String.self, forKey: .twoFactorToken)
    }
}

/// The account-registration payload. All key material is already client-side
/// encrypted: `key` is the user key wrapped under the (stretched) master key,
/// and `keys.encryptedPrivateKey` is the RSA private key wrapped under the user
/// key. The server only ever sees ciphertext + the server-authorization hash.
public struct RegisterRequest: Encodable, Sendable {
    public var emailVerificationToken: String? = nil
    public let email: String
    public let name: String?
    public let masterPasswordHash: String
    public let masterPasswordHint: String?
    /// Protected user key (EncString wire form).
    public let key: String
    public let kdf: Int
    public let kdfIterations: UInt32
    public let kdfMemory: UInt32?
    public let kdfParallelism: UInt32?
    public let keys: Keys

    public struct Keys: Encodable, Sendable {
        /// Base64 SPKI DER of the account's RSA public key.
        public let publicKey: String
        /// RSA private key (PKCS#8 DER) wrapped under the user key (EncString).
        public let encryptedPrivateKey: String
    }
}

/// A second factor presented during login.
public struct TwoFactorCredentials: Sendable {
    /// 0 = authenticator TOTP, 1 = email, 5 = remember token.
    public let provider: Int
    public let token: String
    /// Ask the server for a remember token so this device can skip the
    /// second factor next time.
    public let remember: Bool

    public init(provider: Int, token: String, remember: Bool) {
        self.provider = provider
        self.token = token
        self.remember = remember
    }
}

/// Bitwarden cipher types.
public enum CipherType: Int, Sendable {
    case login = 1
    case secureNote = 2
    case card = 3
    case identity = 4
    /// Bitwarden SSH-key item (an `sshKey` object). Served to a native
    /// ssh-agent; see `docs/design/SSH_AGENT_SECURITY.md`.
    case sshKey = 5
}

public struct SyncResponse: Decodable, Sendable {
    public let profile: Profile
    public let ciphers: [Cipher]
    public let folders: [Folder]
    /// Collections of the organizations the user belongs to. Names are
    /// EncStrings under the respective organization key.
    public let collections: [Collection]?
    public let masterPasswordUnlock: MasterPasswordUnlockData?
    public var protectedUserKey: String? { masterPasswordUnlock?.wrappedUserKey ?? profile.key }

    private enum CodingKeys: String, CodingKey {
        case profile, ciphers, folders, collections, userDecryption
        case userDecryptionAlias = "UserDecryption"
    }
    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        profile = try values.decode(Profile.self, forKey: .profile)
        ciphers = try values.decode([Cipher].self, forKey: .ciphers)
        folders = try values.decode([Folder].self, forKey: .folders)
        collections = try values.decodeIfPresent([Collection].self, forKey: .collections)
        masterPasswordUnlock = try values.decodeAliasedIfPresent(UserDecryptionData.self,
            primary: .userDecryption, alias: .userDecryptionAlias)?.masterPasswordUnlock
    }
}

public struct Profile: Decodable, Sendable {
    public let id: String
    public let email: String
    public let name: String?
    /// The protected user key, also delivered at login.
    public let key: String?
    public let privateKey: String?
    /// Organizations the user belongs to, each carrying this user's copy of
    /// the org key (RSA-wrapped to their public key).
    public let organizations: [ProfileOrganization]?

    private enum CodingKeys: String, CodingKey {
        case id, email, name, key, privateKey, organizations, accountKeys
        case accountKeysAlias = "AccountKeys"
    }

    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        let modern = try values.accountKeys(.accountKeys, alias: .accountKeysAlias)
        id = try values.decode(String.self, forKey: .id)
        email = try values.decode(String.self, forKey: .email)
        name = try values.decodeIfPresent(String.self, forKey: .name)
        key = try values.decodeIfPresent(String.self, forKey: .key)
        privateKey = try modern?.wrappedPrivateKey ?? values.decodeIfPresent(String.self, forKey: .privateKey)
        organizations = try values.decodeIfPresent([ProfileOrganization].self, forKey: .organizations)
    }
}

/// An organization membership as delivered in the sync profile.
public struct ProfileOrganization: Decodable, Sendable {
    public let id: String
    /// The organization's display name (plaintext — org names are not
    /// encrypted in the Bitwarden protocol).
    public let name: String?
    /// This user's copy of the 64-byte organization key, RSA-OAEP-encrypted
    /// to their public key (an EncString, typically type 4).
    public let key: String?
    public let enabled: Bool?
    /// Membership status (0 invited, 1 accepted, 2 confirmed). Only a
    /// confirmed membership has a usable key.
    public let status: Int?
}

/// A collection within an organization. The name is an EncString under the
/// organization key.
public struct Collection: Decodable, Sendable {
    public let id: String
    public let organizationId: String
    public let name: String
    /// Per-user access flags from the membership.
    public let readOnly: Bool?
    public let hidePasswords: Bool?
}

public struct Folder: Decodable, Sendable {
    public let id: String
    public let name: String
}

/// A registered device/session on the account (`GET /devices`). Names and
/// dates are plaintext; no key material is used for display.
public struct Device: Decodable, Sendable, Identifiable, Equatable {
    public let id: String
    /// The client-generated device identifier (matches this client's own to
    /// flag "this device").
    public let identifier: String?
    public let name: String?
    /// Bitwarden device-type code (see ``DeviceType``).
    public let type: Int?
    public let creationDate: String?
    public let isTrusted: Bool?

    private enum CodingKeys: String, CodingKey {
        case id, identifier, name, type, creationDate, isTrusted
    }
}

/// Bitwarden device-type codes, for a friendly label. Only the common ones are
/// named; others fall through to a generic label.
public enum DeviceType: Int, Sendable {
    case android = 0, iOS = 1, chromeExtension = 2, firefoxExtension = 3
    case operaExtension = 4, edgeExtension = 5, windowsDesktop = 6, macOsDesktop = 7
    case linuxDesktop = 8, chromeBrowser = 9, firefoxBrowser = 10, operaBrowser = 11
    case edgeBrowser = 12, safariBrowser = 13, windowsCLI = 23, macOsCLI = 24, linuxCLI = 25
}

/// A vault item as delivered by /sync. All content fields are EncString
/// ciphertext; nothing here is plaintext.
public struct Cipher: Decodable, Sendable {
    public let id: String
    public let type: Int
    public let name: String?
    public let notes: String?
    public let login: Login?
    public let card: Card?
    public let identity: Identity?
    /// SSH-key payload (cipher type 5). Private/public keys and the fingerprint
    /// are EncString ciphertext under the item's content key.
    public let sshKey: SshKey?
    public let favorite: Bool?
    public let folderId: String?
    public let organizationId: String?
    /// Master-password re-prompt on view/fill: 0 = off, 1 = on. Decoded so
    /// whole-cipher writes can echo it back instead of silently clearing this
    /// security control.
    public let reprompt: Int?
    public let revisionDate: String?
    /// When the item was created (ISO8601). Used for "recently added" sorting.
    public let creationDate: String?
    /// Set when the item is archived (hidden from the main vault + AutoFill
    /// without being trashed). Nil when active.
    public let archivedDate: String?
    /// Set when the item is in the trash.
    public let deletedDate: String?
    public let passwordHistory: [PasswordHistoryEntry]?
    public let fields: [CustomField]?
    /// Files attached to this cipher. Managed through the dedicated
    /// attachment endpoints, never through cipher writes.
    public let attachments: [Attachment]?
    /// The organization collections this cipher is shared into (org-owned
    /// ciphers only).
    public let collectionIds: [String]?
    /// The item's own encryption key: an EncString wrapped under the org/user
    /// content key. When present ("cipher key encryption", used by default by
    /// current Bitwarden clients), every other field on this cipher is
    /// encrypted with *this* key rather than the org/user key directly, so it
    /// must be unwrapped first. Absent on items this or older clients wrote.
    public let key: String?

    public var cipherType: CipherType? { CipherType(rawValue: type) }

    public struct Login: Decodable, Sendable {
        public let username: String?
        public let password: String?
        public let totp: String?
        public let uris: [Uri]?
        public let fido2Credentials: [Fido2Credential]?
    }

    /// Codable so the full URI list (with match types) can be cached and
    /// echoed back verbatim on writes.
    public struct Uri: Codable, Hashable, Sendable {
        public let uri: String?
        public let uriChecksum: String?
        /// Bitwarden per-URI match detection: 0 = domain, 1 = host,
        /// 2 = startsWith, 3 = exact, 4 = regex, 5 = never. Nil means "use the
        /// account default (base-domain)". Decoded so it survives echo-back
        /// and can gate AutoFill matching.
        public let match: Int?

        public init(uri: String?, match: Int?, uriChecksum: String? = nil) {
            self.uri = uri
            self.match = match
            self.uriChecksum = uriChecksum
        }
    }

    /// Card details, all EncString ciphertext. Codable so reads can be
    /// echoed back verbatim in writes.
    public struct Card: Codable, Hashable, Sendable {
        public var cardholderName: String?
        public var brand: String?
        public var number: String?
        public var expMonth: String?
        public var expYear: String?
        public var code: String?

        public init(
            cardholderName: String? = nil,
            brand: String? = nil,
            number: String? = nil,
            expMonth: String? = nil,
            expYear: String? = nil,
            code: String? = nil
        ) {
            self.cardholderName = cardholderName
            self.brand = brand
            self.number = number
            self.expMonth = expMonth
            self.expYear = expYear
            self.code = code
        }
    }

    /// Identity details, all EncString ciphertext.
    public struct Identity: Codable, Hashable, Sendable {
        public var title: String?
        public var firstName: String?
        public var middleName: String?
        public var lastName: String?
        public var address1: String?
        public var address2: String?
        public var address3: String?
        public var city: String?
        public var state: String?
        public var postalCode: String?
        public var country: String?
        public var company: String?
        public var email: String?
        public var phone: String?
        public var ssn: String?
        public var username: String?
        public var passportNumber: String?
        public var licenseNumber: String?

        public init() {}
    }

    /// SSH-key details (cipher type 5), all EncString ciphertext under the
    /// item's content key. `privateKey` is the OpenSSH-format private key
    /// (`-----BEGIN OPENSSH PRIVATE KEY-----`); `publicKey` is the
    /// `authorized_keys` line; `keyFingerprint` is the `SHA256:` fingerprint.
    /// Codable so reads can be echoed back verbatim on unrelated edits.
    public struct SshKey: Codable, Hashable, Sendable {
        public var privateKey: String?
        public var publicKey: String?
        public var keyFingerprint: String?

        public init(privateKey: String? = nil, publicKey: String? = nil, keyFingerprint: String? = nil) {
            self.privateKey = privateKey
            self.publicKey = publicKey
            self.keyFingerprint = keyFingerprint
        }
    }
}

/// Previous passwords (EncString ciphertext), maintained on password change.
public struct PasswordHistoryEntry: Codable, Hashable, Sendable {
    public let lastUsedDate: String
    public let password: String

    public init(lastUsedDate: String, password: String) {
        self.lastUsedDate = lastUsedDate
        self.password = password
    }
}

/// A user-defined custom field. Types: 0 = text, 1 = hidden, 2 = boolean,
/// 3 = linked. Name and value are EncString ciphertext (except `linkedId`).
/// The editor supports creating/editing text and hidden fields; other types
/// are carried opaquely so edits never drop fields created by other clients.
public struct CustomField: Codable, Hashable, Sendable {
    public let type: Int?
    public let name: String?
    public let value: String?
    public let linkedId: Int?

    public init(type: Int?, name: String?, value: String?, linkedId: Int? = nil) {
        self.type = type
        self.name = name
        self.value = value
        self.linkedId = linkedId
    }
}
