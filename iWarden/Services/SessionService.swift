import Foundation
import OSLog
import SwiftData
import WardenAPI
import WardenCrypto
import WardenSecurity
import WardenStore
import WardenVault

/// Online account lifecycle: sign-in (including second factors and device
/// verification), token custody around it, and the initial vault cache.
/// Stateless — outcomes are returned as values for ``AppModel`` to apply.
@MainActor
struct SessionService {
    private static let logger = Logger(subsystem: "net.1x0.iWarden", category: "Authentication")
    let store: VaultStore?
    let tokenVault: TokenVault
    var makeClient: @Sendable (ServerEnvironment) -> WardenClient = { WardenClient(environment: $0) }
    var recoveryUnlockStore: VaultKeyStore? = nil

    enum SignInOutcome {
        case unlocked(VaultSession)
        /// `codeRejected` distinguishes a wrong manual code from the first
        /// challenge (or an expired remember token).
        case twoFactorRequired(providers: [Int], securityKey: SecurityKeyChallenge?, codeRejected: Bool)
        case newDeviceVerificationRequired(message: String?, codeRejected: Bool)
        case captchaRequired
        case failed(Error)
        case cancelled
    }

    func signIn(
        server: ServerChoice,
        selfHostedURL: String,
        email: String,
        masterPassword: String,
        twoFactorCode: String?,
        twoFactorProvider: Int?,
        rememberTwoFactor: Bool,
        newDeviceOtp: String?,
        deviceIdentifier: String,
        authorization: SessionAuthorization = SessionAuthorization(),
        recovering recovery: KeyRotationAttempt? = nil
    ) async -> SignInOutcome {
        let account = recovery?.account
        // Prefer an explicit code; otherwise try a stored remember token.
        // The provider id matters: the server validates the code against the
        // named method, so an emailed code sent as TOTP (0) is rejected.
        var twoFactor: TwoFactorCredentials?
        if let twoFactorCode, !twoFactorCode.isEmpty {
            twoFactor = TwoFactorCredentials(
                provider: twoFactorProvider ?? TwoFactorMethod.authenticator.rawValue,
                token: twoFactorCode,
                remember: rememberTwoFactor
            )
        } else if let remembered = try? tokenVault.twoFactorRememberToken(email: email) {
            twoFactor = TwoFactorCredentials(provider: 5, token: remembered, remember: false)
        }

        do {
            try authorization.check()
            let environment: ServerEnvironment
            if let account {
                guard email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == account.email.lowercased() else {
                    throw KeyRotationRecoveryError.accountChanged
                }
                environment = ServerEnvironment(apiBaseURL: account.apiBaseURL, identityBaseURL: account.identityBaseURL)
            } else { environment = try server.environment(selfHostedURL: selfHostedURL) }
            let client = makeClient(environment)
            // Pin the KDF from a prior cached login of the same account, so a
            // MITM cannot downgrade key derivation on this sign-in.
            let pinnedKdf = try pinnedKdf(forEmail: email, environment: environment)
            let login = try await client.loginWithMasterPassword(
                email: email,
                masterPassword: masterPassword,
                deviceIdentifier: deviceIdentifier,
                twoFactor: twoFactor,
                newDeviceOtp: newDeviceOtp?.isEmpty == false ? newDeviceOtp : nil,
                pinnedKdf: pinnedKdf,
                pinnedUnlockKdf: try pinnedUnlockKdf(forEmail: email, environment: environment)
            )
            try authorization.check()
            return .unlocked(try await completeOnlineLogin(login: login, client: client,
                environment: environment, authorization: authorization, recovering: recovery))
        } catch WardenAPIError.twoFactorRequired(let providers, let securityKey) {
            guard authorization.isActive, !Task.isCancelled else { return .cancelled }
            if twoFactor?.provider == 5 {
                // The remember token expired or was revoked; prompt instead.
                try? tokenVault.removeTwoFactorRememberToken(email: email)
            }
            let manualCodeRejected = twoFactor != nil && twoFactor?.provider != 5
            return .twoFactorRequired(
                providers: providers, securityKey: securityKey, codeRejected: manualCodeRejected
            )
        } catch WardenAPIError.newDeviceVerificationRequired(let message) {
            guard authorization.isActive, !Task.isCancelled else { return .cancelled }
            return .newDeviceVerificationRequired(
                message: message,
                codeRejected: newDeviceOtp?.isEmpty == false
            )
        } catch WardenAPIError.captchaRequired {
            guard authorization.isActive, !Task.isCancelled else { return .cancelled }
            return .captchaRequired
        } catch {
            if authorization.isActive, !Task.isCancelled {
                // Operational codes only: never log credential values, server
                // response bodies, account identifiers or error descriptions.
                let failure = error as NSError
                Self.logger.error("Sign-in failed: \(failure.domain, privacy: .public):\(failure.code)")
                if case WardenSecurityError.keychain(let status) = error {
                    Self.logger.error("Secure storage status: \(status)")
                }
                if case ProcessFileLock.Failure.unavailable(let status) = error {
                    Self.logger.error("File coordination status: \(status)")
                }
            }
            return .failed(error)
        }
    }

    // MARK: Account creation

    /// Registers a new account on `server` (self-hosted; cloud registration
    /// needs a captcha, surfaced to the caller). All key material is generated
    /// and encrypted client-side inside `WardenClient.createAccount`. The caller
    /// signs in afterward.
    func createAccount(
        server: ServerChoice,
        selfHostedURL: String,
        email: String,
        masterPassword: String,
        hint: String?,
        name: String?
    ) async throws {
        let environment = try server.environment(selfHostedURL: selfHostedURL)
        let client = makeClient(environment)
        try await client.createAccount(
            email: email,
            masterPassword: masterPassword,
            hint: hint?.isEmpty == false ? hint : nil,
            name: name?.isEmpty == false ? name : nil
        )
    }

    // MARK: SSO (OIDC authorization-code)

    /// The authorize URL to open in the browser plus the PKCE/`state` context
    /// the caller must hold to validate and exchange the redirect. Kept
    /// together so the ceremony and the exchange can't drift apart.
    struct SSORequest {
        let authorizeURL: URL
        let context: SSOLoginContext
    }

    /// Prepares an SSO login: builds the environment/client for `server`, a
    /// fresh PKCE + `state` context, and the authorize URL to present. Throws if
    /// the self-hosted URL is invalid (surfaced before any browser session).
    func ssoRequest(server: ServerChoice, selfHostedURL: String, ssoIdentifier: String = "") throws -> SSORequest {
        let environment = try server.environment(selfHostedURL: selfHostedURL)
        let client = makeClient(environment)
        let context = SSOLoginContext(redirectURI: SSORedirect.uri)
        let url = try client.ssoAuthorizeURL(context: context, ssoIdentifier: ssoIdentifier)
        return SSORequest(authorizeURL: url, context: context)
    }

    /// Completes an SSO login after the browser ceremony: exchanges the
    /// authorization code (with the PKCE verifier) for tokens, then runs the
    /// same prelogin/KDF/master-key unwrap and vault-cache tail as a password
    /// login (Vaultwarden's default SSO keeps a master password — the user
    /// still supplies it to decrypt). The `state` was already validated by the
    /// caller when it extracted the code.
    func signInWithSSO(
        server: ServerChoice,
        selfHostedURL: String,
        email: String,
        masterPassword: String,
        authorizationCode: String,
        codeVerifier: String,
        deviceIdentifier: String,
        authorization: SessionAuthorization = SessionAuthorization()
    ) async -> SignInOutcome {
        do {
            try authorization.check()
            let environment = try server.environment(selfHostedURL: selfHostedURL)
            let client = makeClient(environment)
            let pinnedKdf = try pinnedKdf(forEmail: email, environment: environment)
            let login = try await client.loginWithSSO(
                authorizationCode: authorizationCode,
                codeVerifier: codeVerifier,
                redirectURI: SSORedirect.uri,
                email: email,
                masterPassword: masterPassword,
                deviceIdentifier: deviceIdentifier,
                pinnedKdf: pinnedKdf,
                pinnedUnlockKdf: try pinnedUnlockKdf(forEmail: email, environment: environment)
            )
            try authorization.check()
            return .unlocked(try await completeOnlineLogin(login: login, client: client,
                environment: environment, authorization: authorization))
        } catch WardenAPIError.captchaRequired {
            return .captchaRequired
        } catch {
            return .failed(error)
        }
    }

    /// The sync + token-custody + vault-cache tail shared by password and SSO
    /// login: pulls the vault, stores the refresh token and cached account, and
    /// builds the in-memory `VaultSession`. Cache writes are best-effort — a
    /// failed write must not block a login whose keys are already in hand.
    private func completeOnlineLogin(
        login: MasterPasswordLoginResult,
        client: WardenClient,
        environment: ServerEnvironment,
        authorization: SessionAuthorization,
        recovering expectedRecovery: KeyRotationAttempt? = nil
    ) async throws -> VaultSession {
        try authorization.check()
        var security = try await store?.acquireSharedAccountSecurityAccess()
        var delivery: ProcessFileLock.Lease?
        defer { delivery?.release(); security?.release() }
        try authorization.check()
        // Before the pull, so a change landing between the two is pulled again
        // later rather than recorded as already here.
        let revision = try await client.revisionDateIfAvailable(accessToken: login.token.accessToken)
        try authorization.check()
        let (sync, rawSync) = try await client.syncWithRawData(accessToken: login.token.accessToken)
        try authorization.check()
        if let expectedRecovery {
            let account = expectedRecovery.account
            guard sync.profile.id == account.profileId, sync.profile.email.lowercased() == account.email.lowercased(),
                  environment.apiBaseURL == account.apiBaseURL, environment.identityBaseURL == account.identityBaseURL,
                  let current = try store?.keyRotationAttempt(profileId: account.profileId),
                  current.attemptId == expectedRecovery.attemptId, current.account == account else {
                throw KeyRotationRecoveryError.accountChanged
            }
        }
        if let unlock = sync.masterPasswordUnlock {
            guard let key = login.token.key,
                  try unlock.matches(parameters: login.unlockParameters, wrappedUserKey: key, email: sync.profile.email) else {
                throw WardenAPIError.invalidServerResponse("unlock settings changed during login")
            }
        } else if let key = sync.profile.key, key != login.token.key {
            throw WardenAPIError.invalidServerResponse("user key changed during login")
        }
        var recovery: KeyRotationAttempt?
        if let store, let original = try store.keyRotationAttempt(profileId: sync.profile.id) {
            guard let securityURL = store.accountSecurityLockURL, let deliveryURL = store.pendingDeliveryLockURL else {
                throw KeyRotationRecoveryError.unavailable
            }
            // Upgrade without retaining shared access while waiting for the
            // exclusive lease. Recheck the exact journal after the gap.
            security?.release()
            security = try await ProcessFileLock.acquire(at: securityURL)
            delivery = try await ProcessFileLock.acquire(at: deliveryURL)
            try authorization.check()
            guard let current = try store.keyRotationAttempt(profileId: sync.profile.id), current.attemptId == original.attemptId else {
                throw KeyRotationRecoveryError.accountChanged
            }
            if let expectedRecovery {
                guard current.attemptId == expectedRecovery.attemptId, current.account == expectedRecovery.account else {
                    throw KeyRotationRecoveryError.accountChanged
                }
            }
            try validateRotationCandidate(current, login: login, environment: environment, sync: sync, rawSync: rawSync)
            guard let recoveryUnlockStore else { throw KeyRotationRecoveryError.unavailable }
            // Stale PIN/biometric material must be removed BEFORE the fence can
            // clear. Failure retains the journal and old cache, never a session.
            try recoveryUnlockStore.removeAll(profileId: current.account.profileId)
            recovery = current
        } else {
            guard expectedRecovery == nil else { throw KeyRotationRecoveryError.accountChanged }
            try store?.requireNoKeyRotation(profileId: sync.profile.id)
            // A legacy snapshot with no wrapping cannot prove a change of
            // keys since the token grant. Don't replace a conflicting cache.
            if sync.protectedUserKey == nil, let store {
                let profileId = sync.profile.id
                let context = ModelContext(store.container)
                context.autosaveEnabled = false
                if let existing = try context.fetch(FetchDescriptor<StoredAccount>(
                    predicate: #Predicate { $0.profileId == profileId }
                )).first, existing.protectedUserKey != login.token.key {
                    throw WardenAPIError.invalidServerResponse("missing proof of current account key")
                }
            }
        }
        try authorization.check()
        // Commit remember/refresh credentials only after all suspended work
        // has completed under the same live authentication attempt.
        if let rememberToken = login.token.twoFactorToken {
            try tokenVault.setTwoFactorRememberToken(rememberToken, email: sync.profile.email)
        }
        if let refreshToken = login.token.refreshToken {
            try tokenVault.setRefreshToken(refreshToken, profileId: sync.profile.id)
        }
        if let recovery, let store, let protectedUserKey = login.token.key {
            try authorization.check()
            try store.reconcileKeyRotation(profileId: recovery.account.profileId, attemptId: recovery.attemptId,
                environment: environment, kdf: login.unlockParameters, authenticationKdf: login.prelogin,
                protectedUserKey: protectedUserKey, encryptedPrivateKey: login.token.privateKey,
                sync: sync, serverRevisionMs: revision)
        } else if let protectedUserKey = login.token.key {
            try? store?.saveSession(
                profileId: sync.profile.id,
                email: sync.profile.email,
                environment: environment,
                kdf: login.unlockParameters,
                protectedUserKey: protectedUserKey,
                encryptedPrivateKey: login.token.privateKey,
                sync: sync,
                syncDate: .now,
                serverRevisionMs: revision,
                authenticationKdf: login.prelogin
            )
        }
        let keyring = OrgKeyring(profile: sync.profile, userKey: login.userKey)
        return VaultSession(
            client: client,
            accessToken: login.token.accessToken,
            profileId: sync.profile.id,
            userKey: login.userKey,
            email: sync.profile.email,
            items: VaultItem.items(from: sync, userKey: login.userKey, keyring: keyring),
            folders: VaultFolder.folders(from: sync, userKey: login.userKey),
            orgKeyring: keyring,
            collections: VaultCollection.collections(from: sync, keyring: keyring, userKey: login.userKey),
            organizations: VaultOrganization.list(from: sync.profile),
            accountContext: login.token.key.map {
                VaultAccountContext(profileId: sync.profile.id, email: sync.profile.email, environment: environment,
                    protectedUserKey: $0, unlockParameters: login.unlockParameters,
                    authenticationParameters: login.prelogin)
            }
        )
    }

    private func validateRotationCandidate(_ attempt: KeyRotationAttempt, login: MasterPasswordLoginResult,
                                          environment: ServerEnvironment, sync: SyncResponse, rawSync: Data) throws {
        let account = attempt.account
        guard sync.profile.id == account.profileId,
              sync.profile.email.lowercased() == account.email.lowercased(),
              environment.apiBaseURL == account.apiBaseURL, environment.identityBaseURL == account.identityBaseURL,
              login.prelogin == account.authenticationParameters, login.unlockParameters == account.unlockParameters else {
            throw KeyRotationRecoveryError.accountChanged
        }
        let reportsOldKey = login.token.key == account.protectedUserKey
        guard reportsOldKey || (login.token.key == attempt.candidateProtectedUserKey
                               && sync.protectedUserKey == attempt.candidateProtectedUserKey) else {
            throw KeyRotationRecoveryError.unexpectedKey
        }
        let oldKey = try login.masterKey.decryptUserKey(EncString(parsing: account.protectedUserKey))
        var original: Data
        do { original = try oldKey.decrypt(EncString(parsing: attempt.encryptedRecoverySnapshot)) }
        catch { throw KeyRotationRecoveryError.invalidRecord }
        defer { original.zeroize() }
        do {
            try KeyRotation.validateRecoverySnapshot(original: original, current: rawSync, userKey: login.userKey)
        } catch {
            throw KeyRotationRecoveryError.incompleteSnapshot
        }
        if reportsOldKey { throw KeyRotationRecoveryError.notConfirmed }
        let candidate = try login.masterKey.decryptUserKey(EncString(parsing: attempt.candidateProtectedUserKey))
        guard candidate == login.userKey,
              let originalPrivate = account.encryptedPrivateKey, let freshPrivate = login.token.privateKey else {
            throw KeyRotationRecoveryError.invalidRecord
        }
        var oldDER = try oldKey.decrypt(EncString(parsing: originalPrivate))
        defer { oldDER.zeroize() }
        var newDER = try candidate.decrypt(EncString(parsing: freshPrivate))
        defer { newDER.zeroize() }
        guard constantTimeEquals(oldDER, newDER) else { throw KeyRotationRecoveryError.unexpectedKey }
    }

    /// The KDF this account used at its last cached login, matched by email,
    /// or nil for a first-time sign-in on this device.
    private func pinnedKdf(forEmail email: String, environment: ServerEnvironment) throws -> KdfConfiguration? {
        let normalized = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        // Search every cached account (multi-account): matching only `.first`
        // would silently drop the KDF-downgrade pin for the other accounts.
        guard let account = ((try? store?.accounts()) ?? [])
            .first(where: { $0.email.lowercased() == normalized
                && $0.apiBaseURL == environment.apiBaseURL.absoluteString
                && $0.identityBaseURL == environment.identityBaseURL.absoluteString }) else { return nil }
        return try account.authenticationParameters().kdfConfiguration()
    }

    private func pinnedUnlockKdf(forEmail email: String, environment: ServerEnvironment) throws -> KdfConfiguration? {
        let normalized = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let account = ((try? store?.accounts()) ?? []).first { $0.email.lowercased() == normalized
            && $0.apiBaseURL == environment.apiBaseURL.absoluteString
            && $0.identityBaseURL == environment.identityBaseURL.absoluteString }
        return try account?.kdfConfiguration()
    }

    /// Asks the server to email a login verification code (email 2FA).
    /// Anonymous endpoint, so it re-runs the KDF to produce the
    /// master-password authorization hash it authenticates with.
    func requestTwoFactorEmailCode(
        server: ServerChoice,
        selfHostedURL: String,
        email: String,
        masterPassword: String,
        deviceIdentifier: String,
        recovering account: KeyRotationAccount? = nil
    ) async throws {
        let environment: ServerEnvironment
        if let account {
            guard email.lowercased() == account.email.lowercased() else { throw KeyRotationRecoveryError.accountChanged }
            environment = ServerEnvironment(apiBaseURL: account.apiBaseURL, identityBaseURL: account.identityBaseURL)
        } else { environment = try server.environment(selfHostedURL: selfHostedURL) }
        let client = makeClient(environment)
        let prelogin = try await client.prelogin(email: email)
        let kdf = try prelogin.kdfConfiguration()
        // This endpoint also derives and transmits the master-password
        // authorization hash, so it needs the same downgrade pin the login
        // paths apply — otherwise a MITM could selectively weaken the KDF here
        // while leaving the real login prelogin untouched.
        if let pinned = try pinnedKdf(forEmail: email, environment: environment), kdf.isWeaker(than: pinned) {
            throw WardenAPIError.insecureKdfParameters(
                reason: "server KDF for the two-factor email request is weaker than the pinned configuration"
            )
        }
        // Key derivation is CPU-bound; keep it off the main actor.
        let masterKey = try await Task.detached(priority: .userInitiated) {
            try prelogin.deriveMasterKey(masterPassword: masterPassword, email: email)
        }.value
        try await client.sendTwoFactorEmailCode(
            email: email,
            masterPasswordHash: masterKey.serverAuthorizationHash(masterPassword: masterPassword),
            deviceIdentifier: deviceIdentifier
        )
    }
}
