import Foundation
import LocalAuthentication
import SwiftData
import WardenCrypto
import WardenSecurity
import WardenStore
import WardenVault

/// Local unlock of the cached vault (master password, PIN, biometrics) and
/// quick-unlock key custody. Stateless — sessions are returned as values for
/// ``AppModel`` to apply; the vault key itself never lives here.
@MainActor
struct UnlockService {
    let store: VaultStore?
    let unlockStore: VaultKeyStore
    var deriveMasterKey: @Sendable (String, String, KdfConfiguration) async throws -> MasterKey = { password, salt, kdf in
        try await Task.detached(priority: .userInitiated) {
            try MasterKey.derive(masterPassword: password, salt: salt, kdf: kdf)
        }.value
    }

    /// The policy that gates biometric vault unlock. Deliberately
    /// `.deviceOwnerAuthenticationWithBiometrics` (biometrics **only**) and not
    /// `.deviceOwnerAuthentication`, so a failed/absent Touch ID never falls
    /// back to the device's macOS/iOS account password — the user falls back to
    /// iWarden's own master password or PIN instead. Paired with the biometric
    /// key's `.biometryCurrentSet` Keychain access control, which enforces the
    /// same at the key-retrieval layer. See docs/design/BIOMETRIC_UNLOCK.md.
    /// Pinned by a regression test so a refactor can't silently weaken it.
    static let biometricUnlockPolicy: LAPolicy = .deviceOwnerAuthenticationWithBiometrics

    // MARK: Unlock paths

    /// Master-password unlock. The MAC check inside the user-key unwrap is
    /// the password verification (`CryptoError.macValidationFailed`).
    func unlock(masterPassword: String, account: LockedAccount) async throws -> VaultSession {
        try validateCachedAccount(account)
        let masterKey = try await deriveMasterKey(masterPassword, account.derivationSalt, account.kdf)
        try Task.checkCancellation()
        let userKey = try masterKey.decryptUserKey(EncString(parsing: account.protectedUserKey))
        return try makeSession(account: account, userKey: userKey)
    }

    func unlockWithPin(_ pin: String, account: LockedAccount) async throws -> VaultSession {
        try validateCachedAccount(account)
        let unlockStore = unlockStore
        // Argon2id over the PIN is CPU-bound; keep it off the main actor.
        let profileId = account.profileId
        var keyMaterial = try await Task.detached(priority: .userInitiated) {
            try unlockStore.userKeyWithPin(pin, profileId: profileId)
        }.value
        let userKey = try SymmetricCryptoKey(keyMaterial: keyMaterial)
        keyMaterial.zeroize()
        return try makeSession(account: account, userKey: userKey)
    }

    /// Biometric unlock. Returns nil when the user backed out of the prompt
    /// (not an error); throws for real failures.
    func unlockWithBiometrics(account: LockedAccount) async throws -> VaultSession? {
        try validateCachedAccount(account)
        let context = LAContext()
        do {
            guard try await context.evaluatePolicy(
                Self.biometricUnlockPolicy,
                localizedReason: "Unlock your vault"
            ) else { return nil }
        } catch let error as LAError where error.code == .userCancel || error.code == .systemCancel {
            return nil
        }
        do {
            var keyMaterial = try unlockStore.userKeyWithBiometrics(context: context, profileId: account.profileId)
            let userKey = try SymmetricCryptoKey(keyMaterial: keyMaterial)
            keyMaterial.zeroize()
            return try makeSession(account: account, userKey: userKey)
        } catch WardenSecurityError.userCancelled {
            // Backed out of the Keychain-driven prompt; same as above.
            return nil
        }
    }

    /// Builds the offline session from the cache after a successful unlock
    /// by any method (which also clears the PIN failure counter).
    private func makeSession(account: LockedAccount, userKey: SymmetricCryptoKey) throws -> VaultSession {
        guard let store else {
            throw WardenSecurityError.corruptWrappedKey
        }
        try validateCachedAccount(account)
        unlockStore.resetPinFailureCount(profileId: account.profileId)
        let ciphers = try store.ciphers(profileId: account.profileId)
        let folders = (try? store.folders(profileId: account.profileId)) ?? []
        // Org keys unwrap offline too: the wrapped keys and the account's
        // RSA private key are all in the cache.
        let organizations = (try? store.organizations(profileId: account.profileId)) ?? []
        let keyring = OrgKeyring(
            encryptedPrivateKey: try? store.account(profileId: account.profileId)?.encryptedPrivateKey,
            organizations: organizations.map { ($0.orgId, $0.wrappedKey) },
            userKey: userKey
        )
        let collections = (try? store.collections(profileId: account.profileId)) ?? []
        return VaultSession(
            client: nil,
            accessToken: nil,
            profileId: account.profileId,
            userKey: userKey,
            email: account.email,
            items: VaultItem.items(fromStored: ciphers, userKey: userKey, keyring: keyring),
            folders: VaultFolder.folders(fromStored: folders, userKey: userKey),
            orgKeyring: keyring,
            collections: VaultCollection.collections(fromStored: collections, keyring: keyring, userKey: userKey),
            accountContext: account.accountContext
        )
    }

    // MARK: Quick-unlock configuration

    private func validateCachedAccount(_ account: LockedAccount) throws {
        guard let store else { throw WardenSecurityError.corruptWrappedKey }
        if let binding = account.accountContext {
            try binding.validate(in: store)
            return
        }
        try store.requireNoKeyRotation(profileId: account.profileId)
        let fresh = ModelContext(store.container)
        fresh.autosaveEnabled = false
        let profileId = account.profileId
        guard let stored = try fresh.fetch(FetchDescriptor<StoredAccount>(predicate: #Predicate { $0.profileId == profileId })).first,
              let current = LockedAccount(stored: stored), current.email == account.email,
              current.protectedUserKey == account.protectedUserKey, current.kdf == account.kdf,
              current.derivationSalt == account.derivationSalt,
              current.environment?.apiBaseURL == account.environment?.apiBaseURL,
              current.environment?.identityBaseURL == account.environment?.identityBaseURL else {
            throw VaultUnlockError.accountChanged
        }
    }

    func isBiometricUnlockEnabled(profileId: String) -> Bool {
        unlockStore.isBiometricUnlockEnabled(profileId: profileId)
    }
    func isPinUnlockEnabled(profileId: String) -> Bool {
        unlockStore.isPinUnlockEnabled(profileId: profileId)
    }
    func remainingPinAttempts(profileId: String) -> Int {
        unlockStore.remainingPinAttempts(profileId: profileId)
    }

    func enableBiometricUnlock(session: VaultSession) throws {
        guard let profileId = session.profileId else { return }
        try store?.requireNoKeyRotation(profileId: profileId)
        // withKeyMaterial scrubs the enrollment copy of the user key.
        try session.userKey.withKeyMaterial { material in
            try unlockStore.enableBiometricUnlock(userKeyMaterial: material, profileId: profileId)
        }
    }

    func disableBiometricUnlock(profileId: String) {
        try? unlockStore.disableBiometricUnlock(profileId: profileId)
    }

    func enablePinUnlock(session: VaultSession, pin: String) throws {
        guard let profileId = session.profileId else { return }
        try store?.requireNoKeyRotation(profileId: profileId)
        try session.userKey.withKeyMaterial { material in
            try unlockStore.enablePinUnlock(userKeyMaterial: material, pin: pin, profileId: profileId)
        }
    }

    func disablePinUnlock(profileId: String) {
        try? unlockStore.disablePinUnlock(profileId: profileId)
    }

    /// Per-account sign-out: no quick-unlock material for this account survives.
    func removeAllQuickUnlock(profileId: String) {
        try? unlockStore.removeAll(profileId: profileId)
    }

    /// One-time migration of pre-multi-account quick-unlock material.
    func migrateLegacyQuickUnlock(toProfileId profileId: String) {
        unlockStore.migrateLegacyQuickUnlock(toProfileId: profileId)
    }
}
