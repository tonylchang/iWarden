import Foundation
import LocalAuthentication
import os
import SwiftData
import WardenAPI
import WardenCrypto
import WardenPasskey
import WardenSecurity
import WardenStore

extension VaultStore {
    /// The account the app marked active (shared via the App Group), falling
    /// back to the first cached account. Extensions must act on the same
    /// account the user switched to in the app.
    func activeAccount(preferring profileId: String?) throws -> StoredAccount? {
        if let profileId { return try account(profileId: profileId) }
        return try account()
    }
}

/// Reads the shared vault cache and turns an unlock into decrypted login
/// credentials. Shared by the app and the AutoFill extension so both derive
/// keys and decrypt identically.
@MainActor
public struct VaultUnlocker {
    /// Filenames and error descriptions only — never store contents.
    private static let logger = Logger(subsystem: "net.1x0.iWarden", category: "VaultUnlocker")

    private let store: VaultStore
    private let vaultKeyStore: VaultKeyStore
    /// Resolves the app's active profile id at call time (App Group defaults);
    /// nil (the test seam) falls back to the first cached account.
    private let activeProfileId: @Sendable () -> String?

    public init(configuration: VaultConfiguration) throws {
        self.store = try configuration.makeStore()
        self.vaultKeyStore = configuration.makeVaultKeyStore()
        self.activeProfileId = { configuration.activeProfileId }
    }

    /// Explicit store/keychain boundary, shared by the app and tests.
    public init(store: VaultStore, keychain: any KeychainClient, activeProfileId: @escaping @Sendable () -> String? = { nil }) {
        self.store = store
        self.vaultKeyStore = VaultKeyStore(keychain: keychain)
        self.activeProfileId = activeProfileId
    }

    public struct AccountInfo: Sendable, Identifiable {
        public var id: String { account.profileId }
        public let account: VaultAccountContext
        public var server: String { account.apiBaseURL.deletingLastPathComponent().absoluteString }
        public let email: String
        public let biometricUnlockAvailable: Bool
        public let pinUnlockAvailable: Bool
    }

    /// The cached account, or nil when no vault has been synced on this
    /// device yet (the extension should tell the user to open the app).
    public func accountInfo(profileId: String? = nil) throws -> AccountInfo? {
        guard let account = try store.activeAccount(preferring: profileId ?? activeProfileId()) else { return nil }
        return AccountInfo(
            account: try VaultAccountContext(account),
            email: account.email,
            biometricUnlockAvailable: vaultKeyStore.isBiometricUnlockEnabled(profileId: account.profileId),
            pinUnlockAvailable: vaultKeyStore.isPinUnlockEnabled(profileId: account.profileId)
        )
    }

    public func accounts() throws -> [AccountInfo] {
        try store.accounts().compactMap { try accountInfo(profileId: $0.profileId) }
    }

    public func validate(_ account: VaultAccountContext) throws { try account.validate(in: store) }

    /// A credential result is synchronous. Try the shared lease without
    /// blocking the picker and keep it through delivery to the system.
    func withCredentialRelease(_ release: () throws -> Void) throws {
        try store.withSharedAccountSecurityAccess(release)
    }

    // MARK: Two-phase master-password unlock (off-main KDF)

    /// The account parameters needed to derive a key, safe to pass to a
    /// background task. Reading this touches the store (main actor); the
    /// expensive derivation then happens off-main via ``deriveUserKey``.
    public struct UnlockContext: Sendable {
        public let profileId: String
        public let email: String
        public let kdf: KdfConfiguration
        public let derivationSalt: String
        public let protectedUserKey: String
    }

    public func unlockContext(account context: VaultAccountContext? = nil) throws -> UnlockContext {
        if let context { try context.validate(in: store) }
        let account = try requireAccount(profileId: context?.profileId)
        return UnlockContext(
            profileId: account.profileId,
            email: account.email,
            kdf: try account.kdfConfiguration(),
            derivationSalt: account.derivationSalt,
            protectedUserKey: account.protectedUserKey
        )
    }

    /// Pure key derivation and user-key unwrap; runnable off the main actor
    /// so the KDF never blocks the extension's UI. A failed MAC (wrong
    /// password) surfaces as `CryptoError.macValidationFailed`.
    public nonisolated static func deriveUserKey(
        masterPassword: String,
        context: UnlockContext
    ) throws -> SymmetricCryptoKey {
        let masterKey = try MasterKey.derive(masterPassword: masterPassword, salt: context.derivationSalt, kdf: context.kdf)
        return try masterKey.decryptUserKey(EncString(parsing: context.protectedUserKey))
    }

    /// The decrypted login list plus the org keyring used to decrypt it,
    /// so the extension can resolve the right key again at fill time.
    public struct UnlockedLogins: Sendable {
        public let credentials: [LoginCredential]
        public let orgKeyring: OrgKeyring
    }

    /// Decrypts the login credentials for an already-unwrapped user key,
    /// including organization-shared logins (decrypted under their org key).
    public func loginCredentials(profileId: String, userKey: SymmetricCryptoKey) throws -> UnlockedLogins {
        let keyring = orgKeyring(profileId: profileId, userKey: userKey)
        return UnlockedLogins(
            credentials: try credentials(profileId: profileId, userKey: userKey, keyring: keyring),
            orgKeyring: keyring
        )
    }

    /// Builds the org keyring from the cache (the wrapped org keys and the
    /// account's RSA private key are all local), mirroring the app's offline
    /// unlock. Empty when the user belongs to no orgs or nothing unwraps.
    /// Store read failures are logged — previously `try?` swallowed them
    /// silently, making org items vanish from AutoFill with no diagnostic.
    public func orgKeyring(profileId: String? = nil, userKey: SymmetricCryptoKey) -> OrgKeyring {
        let account: StoredAccount?
        do {
            account = try store.activeAccount(preferring: profileId ?? activeProfileId())
        } catch {
            Self.logger.error("orgKeyring: failed to read active account: \(error.localizedDescription, privacy: .public)")
            return OrgKeyring()
        }
        guard let account else { return OrgKeyring() }
        let organizations: [StoredOrganization]
        do {
            organizations = try store.organizations(profileId: account.profileId)
        } catch {
            Self.logger.error("orgKeyring: failed to read organizations: \(error.localizedDescription, privacy: .public)")
            return OrgKeyring()
        }
        return OrgKeyring(
            encryptedPrivateKey: account.encryptedPrivateKey,
            organizations: organizations.map { ($0.orgId, $0.wrappedKey) },
            userKey: userKey
        )
    }

    /// Decrypts the passkeys for an already-unwrapped user key. A login can
    /// carry multiple `fido2Credentials`; the private key stays encrypted.
    public func passkeyCredentials(profileId: String, userKey: SymmetricCryptoKey) throws -> [PasskeyCredential] {
        let keyring = orgKeyring(profileId: profileId, userKey: userKey)
        return try store.ciphers(profileId: profileId)
            .filter { $0.type == 1 && $0.deletedDate == nil && $0.archivedDate == nil }
            .flatMap { cipher -> [PasskeyCredential] in
                // Org-shared passkeys decrypt under their org key, and a
                // cipher-key-encrypted item under its own wrapped key; skip a
                // passkey whose content key can't be resolved rather than
                // showing garbage (its private key would be unusable anyway).
                guard let key = keyring.contentKey(
                    forOrganization: cipher.organizationId, cipherKey: cipher.key, userKey: userKey
                ) else {
                    return []
                }
                func decrypt(_ field: String?) -> String? {
                    guard let field, let encrypted = try? EncString(parsing: field) else { return nil }
                    return try? key.decryptUTF8(encrypted)
                }
                let name = decrypt(cipher.name) ?? "Passkey"
                return (cipher.fido2Credentials ?? []).compactMap { credential -> PasskeyCredential? in
                    guard let rpId = decrypt(credential.rpId),
                          let credentialIdBase64 = decrypt(credential.credentialId),
                          let credentialId = BitwardenCredentialIdentifier.decode(credentialIdBase64),
                          let encryptedKeyValue = credential.keyValue else { return nil }
                    let userHandle = decrypt(credential.userHandle)
                        .flatMap { try? Data(base64URLEncoded: $0) } ?? Data()
                    return PasskeyCredential(
                        id: cipher.cipherId,
                        name: name,
                        rpId: rpId,
                        userName: decrypt(credential.userName) ?? "",
                        credentialId: credentialId,
                        userHandle: userHandle,
                        encryptedKeyValue: encryptedKeyValue,
                        organizationId: cipher.organizationId,
                        encryptedKey: cipher.key
                    )
                }
            }
    }

    func personalRegistrationTargets(profileId: String, userKey: SymmetricCryptoKey) throws -> [PasskeyRegistrationTarget] {
        try store.ciphers(profileId: profileId)
            .filter { $0.type == 1 && $0.organizationId == nil && $0.deletedDate == nil && $0.archivedDate == nil }
            .compactMap { cipher in
                guard let key = OrgKeyring().contentKey(forOrganization: nil, cipherKey: cipher.key, userKey: userKey),
                      let name = cipher.name.flatMap({ try? key.decryptUTF8(EncString(parsing: $0)) }) else { return nil }
                let username = cipher.username.flatMap { try? key.decryptUTF8(EncString(parsing: $0)) } ?? ""
                return PasskeyRegistrationTarget(id: cipher.cipherId, name: name, username: username)
            }.sorted { ($0.name, $0.username) < ($1.name, $1.username) }
    }

    public var hasQuickUnlock: Bool {
        guard let profileId = (try? store.activeAccount(preferring: activeProfileId()))?.profileId else { return false }
        return vaultKeyStore.isBiometricUnlockEnabled(profileId: profileId)
            || vaultKeyStore.isPinUnlockEnabled(profileId: profileId)
    }

    // MARK: Unlock paths

    public func unlockWithMasterPassword(_ masterPassword: String) throws -> [LoginCredential] {
        let account = try requireAccount()
        let masterKey = try MasterKey.derive(
            masterPassword: masterPassword,
            salt: account.derivationSalt,
            kdf: account.kdfConfiguration()
        )
        // The MAC check inside the unwrap verifies the password.
        let userKey = try masterKey.decryptUserKey(EncString(parsing: account.protectedUserKey))
        return try credentials(profileId: account.profileId, userKey: userKey)
    }

    public func unlockWithPin(_ pin: String) throws -> [LoginCredential] {
        let account = try requireAccount()
        let userKey = try userKeyFromPin(pin, profileId: account.profileId)
        return try credentials(profileId: account.profileId, userKey: userKey)
    }

    /// The cached account's profile id, read on the main actor.
    public func accountProfileId() throws -> String {
        try requireAccount().profileId
    }

    /// Off-main PIN unwrap: the Argon2id KDF that turns the PIN into the
    /// key-encryption key is CPU-bound, so this is `nonisolated` and safe to
    /// run in a detached task, keeping it off the (extension's) UI thread.
    /// Attempt limiting still applies inside ``VaultKeyStore``.
    public nonisolated func userKeyFromPin(_ pin: String, profileId: String) throws -> SymmetricCryptoKey {
        var material = try vaultKeyStore.userKeyWithPin(pin, profileId: profileId)
        defer { material.zeroize() }
        return try SymmetricCryptoKey(keyMaterial: material)
    }

    /// Unwraps the user key through the biometry-gated Keychain item. The
    /// caller retains the key so the password of a picked credential can be
    /// decrypted at fill time.
    public func userKeyWithBiometrics(context: LAContext, profileId: String? = nil) throws -> SymmetricCryptoKey {
        guard let profileId = try store.activeAccount(preferring: profileId ?? activeProfileId())?.profileId else {
            throw WardenSecurityError.biometricsUnavailable
        }
        var material = try vaultKeyStore.userKeyWithBiometrics(context: context, profileId: profileId)
        defer { material.zeroize() }
        return try SymmetricCryptoKey(keyMaterial: material)
    }

    public func unlockWithBiometrics(context: LAContext) throws -> [LoginCredential] {
        let account = try requireAccount()
        let userKey = try userKeyWithBiometrics(context: context, profileId: account.profileId)
        return try credentials(profileId: account.profileId, userKey: userKey)
    }

    // MARK: Internals

    private func requireAccount(profileId: String? = nil) throws -> StoredAccount {
        guard let account = try store.activeAccount(preferring: profileId ?? activeProfileId()) else {
            throw VaultUnlockError.noCachedVault
        }
        try store.requireNoKeyRotation(profileId: account.profileId)
        let fresh = ModelContext(store.container)
        fresh.autosaveEnabled = false
        let id = account.profileId
        guard let current = try fresh.fetch(FetchDescriptor<StoredAccount>(predicate: #Predicate { $0.profileId == id })).first else {
            throw VaultUnlockError.accountChanged
        }
        return current
    }

    private func credentials(
        profileId: String, userKey: SymmetricCryptoKey, keyring: OrgKeyring = OrgKeyring()
    ) throws -> [LoginCredential] {
        try store.ciphers(profileId: profileId)
            .filter { $0.type == 1 && $0.deletedDate == nil && $0.archivedDate == nil } // logins, not trashed or archived
            .compactMap { cipher -> LoginCredential? in
                // A username/passkey-only item cannot complete a password
                // fill. Keep its passkeys and registration targets in their
                // separate paths; do not publish a broken password suggestion.
                // Password bytes remain encrypted until selection.
                guard cipher.password?.isEmpty == false else { return nil }
                // Org-shared logins decrypt under their org key; a login for
                // an org whose key didn't unwrap is skipped rather than shown
                // as garbage (and its ciphertext password would be unfillable
                // anyway).
                guard let key = keyring.contentKey(
                    forOrganization: cipher.organizationId, cipherKey: cipher.key, userKey: userKey
                ) else {
                    return nil
                }
                func decrypt(_ field: String?) -> String? {
                    guard let field, let encrypted = try? EncString(parsing: field) else { return nil }
                    return try? key.decryptUTF8(encrypted)
                }
                // Only the fields needed to rank and display are decrypted
                // here; passwords stay ciphertext until one credential is
                // actually picked, so the whole vault's passwords are never
                // plaintext in memory at once.
                let username = decrypt(cipher.username) ?? ""
                // Decrypt every URI and carry its match type, so AutoFill
                // honors per-URI rules (including `never`). A URI that fails to
                // decrypt drops out rather than dropping the whole credential.
                let uris: [LoginURI] = cipher.uris.compactMap { storedURI in
                    guard let plain = decrypt(storedURI.uri) else { return nil }
                    return LoginURI(uri: plain, match: storedURI.match.flatMap(URIMatchType.init(rawValue:)))
                }
                return LoginCredential(
                    id: cipher.cipherId,
                    name: decrypt(cipher.name) ?? username,
                    username: username,
                    encryptedPassword: cipher.password,
                    uris: uris,
                    reprompt: cipher.reprompt == 1,
                    organizationId: cipher.organizationId,
                    encryptedKey: cipher.key
                )
            }
    }
}

public enum VaultUnlockError: Error, Sendable {
    case noCachedVault
    case accountChanged
}
