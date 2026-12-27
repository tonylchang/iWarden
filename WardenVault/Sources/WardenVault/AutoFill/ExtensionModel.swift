import Foundation
import WardenStore
import WardenAPI
import LocalAuthentication
import Observation
import WardenCrypto
import WardenPasskey
import WardenSecurity

/// Drives the AutoFill UI: unlock the shared vault, then either fill a
/// requested record directly or present a filtered list to pick from.
@MainActor
@Observable
public final class ExtensionModel {
    public enum Phase {
        case loading
        case accounts
        /// No vault has been synced on this device yet.
        case noVault
        case unlock(VaultUnlocker.AccountInfo)
        case list([LoginCredential])
        /// Creating a new login from the list's empty state (UX-42),
        /// through the same online write path as the share extension.
        case createLogin
        case registration
        /// Generic passkey request matched more than one credential; the
        /// user picks which passkey signs.
        case passkeyList([PasskeyCredential])
        case failed(String)
    }

    public private(set) var phase: Phase = .loading
    public private(set) var isWorking = false
    public private(set) var errorMessage: String?
    /// PIN unlock reported lockout: the unlock form switches itself to the
    /// master-password field instead of leaving the user on a dead PIN
    /// field (UX-45).
    public private(set) var pinLockedOut = false
    /// Retained after unlock so the one picked credential's password can be
    /// decrypted at fill time; everything else stays ciphertext (its
    /// SecureBytes backing is zeroed when the extension goes away).
    private var userKey: SymmetricCryptoKey?
    /// Org keyring from unlock, so a shared login's password decrypts under
    /// its org key at fill time.
    private var orgKeyring = OrgKeyring()
    /// A re-prompt is already on screen; a second tap must not queue a
    /// second device-owner check. (Deliberately not `isWorking`: a direct
    /// fill arrives while an unlock still holds that flag.)
    private var repromptInFlight = false

    public private(set) var registrationTargets: [PasskeyRegistrationTarget] = []
    public var registrationSummary: (site: String, username: String)? {
        registrationRequest.map { ($0.relyingPartyIdentifier, $0.userName) }
    }
    public var canChangeAccount: Bool {
        if case .accounts = phase { return false }
        return accounts.count > 1
    }
    public private(set) var accounts: [VaultUnlocker.AccountInfo] = []
    private var explicitlySelectedAccount = false
    public private(set) var selectedAccount: VaultUnlocker.AccountInfo?
    private var authorization = SessionAuthorization()
    private var work: Task<Void, Never>?
    private var authenticationContext: LAContext?
    private var finished = false
    var deriveUserKey: @Sendable (String, VaultUnlocker.UnlockContext) async throws -> SymmetricCryptoKey = { password, context in
        try await Task.detached(priority: .userInitiated) {
            try VaultUnlocker.deriveUserKey(masterPassword: password, context: context)
        }.value
    }
    var confirmOwner: (@MainActor () async throws -> Bool)?
    private func confirmDeviceOwner() async throws -> Bool {
        if let confirmOwner { return try await confirmOwner() }
        let context = LAContext()
        authenticationContext = context
        return try await Self.confirmReprompt(context: context)
    }

    public let serviceIdentifiers: [String]
    private let targetRecordIdentifier: String?
    private let unlocker: VaultUnlocker?
    private let onFill: (String, String) -> Void
    private let onCancel: () -> Void
    /// Online write path for creating a login from the empty list (UX-42);
    /// nil in the passkey modes, which never show the login list.
    private let saver: LoginSaver?
    /// The ranked list behind `.list`, retained so the create-login form
    /// can navigate back to it.
    private var listedCredentials: [LoginCredential] = []
    /// Set when this model is servicing a passkey assertion instead of a
    /// password fill: after unlock it signs the assertion and completes.
    private let passkeyRequest: PasskeyAssertionRequest?
    /// Set for a *generic* passkey request (no specific credential id):
    /// after unlock it finds matching passkeys itself — none fails visibly,
    /// one signs directly, several show a picker.
    private let passkeyParameters: PasskeyParametersRequest?
    private let onAssert: ((PasskeyAssertion) -> Void)?
    /// Set when this model is servicing a passkey registration: after unlock it
    /// creates a credential, stores it online, and completes via `onRegister`.
    private let registrationRequest: PasskeyRegistrar.Request?
    /// The algorithm to use for new passkey registration, negotiated between
    /// the RP's supported algorithms and the user's preference.
    private let registrationAlgorithm: PasskeyAlgorithm
    /// True when the user prefers P-256 but the request offers only Ed25519.
    /// The user is told before saving, because other Bitwarden apps can't
    /// sign in with that passkey.
    public let registrationFallsBackToEd25519: Bool
    private let registrar: PasskeyRegistrar?
    private let onRegister: ((PasskeyRegistrar.Result) -> Void)?

    public convenience init(
        configuration: VaultConfiguration,
        serviceIdentifiers: [String],
        targetRecordIdentifier: String?,
        onFill: @escaping (String, String) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.init(
            unlocker: try? VaultUnlocker(configuration: configuration),
            serviceIdentifiers: serviceIdentifiers,
            targetRecordIdentifier: targetRecordIdentifier,
            onFill: onFill,
            onCancel: onCancel,
            saver: try? LoginSaver(configuration: configuration)
        )
    }

    /// Passkey-assertion mode: unlock, then sign an assertion for the
    /// requested credential and complete via `onAssert`.
    public convenience init(
        configuration: VaultConfiguration,
        passkeyRequest: PasskeyAssertionRequest,
        onAssert: @escaping (PasskeyAssertion) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.init(
            unlocker: try? VaultUnlocker(configuration: configuration),
            serviceIdentifiers: [],
            targetRecordIdentifier: nil,
            onFill: { _, _ in },
            onCancel: onCancel,
            passkeyRequest: passkeyRequest,
            onAssert: onAssert
        )
    }

    /// Generic passkey mode ("More from iWarden…"): unlock, find the
    /// passkeys matching the relying party, then sign directly (one match)
    /// or after a pick (several).
    public convenience init(
        configuration: VaultConfiguration,
        passkeyParameters: PasskeyParametersRequest,
        onAssert: @escaping (PasskeyAssertion) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.init(
            unlocker: try? VaultUnlocker(configuration: configuration),
            serviceIdentifiers: [],
            targetRecordIdentifier: nil,
            onFill: { _, _ in },
            onCancel: onCancel,
            onAssert: onAssert,
            passkeyParameters: passkeyParameters
        )
    }

    /// Passkey-registration mode: unlock, then create a credential, store it
    /// online, and complete via `onRegister`.
    public convenience init(
        configuration: VaultConfiguration,
        registrationRequest: PasskeyRegistrar.Request,
        algorithm: PasskeyAlgorithm = .es256,
        preferredAlgorithm: PasskeyAlgorithm = PasskeySettings.defaultAlgorithm,
        onRegister: @escaping (PasskeyRegistrar.Result) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.init(
            unlocker: try? VaultUnlocker(configuration: configuration),
            serviceIdentifiers: [],
            targetRecordIdentifier: nil,
            onFill: { _, _ in },
            onCancel: onCancel,
            registrationRequest: registrationRequest,
            registrationAlgorithm: algorithm,
            preferredAlgorithm: preferredAlgorithm,
            registrar: try? PasskeyRegistrar(configuration: configuration),
            onRegister: onRegister
        )
    }

    /// Test seam: inject an unlocker built on an in-memory store and fake
    /// keychain so the unlock/fill flows are unit-testable.
    init(
        unlocker: VaultUnlocker?,
        serviceIdentifiers: [String],
        targetRecordIdentifier: String?,
        onFill: @escaping (String, String) -> Void,
        onCancel: @escaping () -> Void,
        saver: LoginSaver? = nil,
        passkeyRequest: PasskeyAssertionRequest? = nil,
        onAssert: ((PasskeyAssertion) -> Void)? = nil,
        passkeyParameters: PasskeyParametersRequest? = nil,
        registrationRequest: PasskeyRegistrar.Request? = nil,
        registrationAlgorithm: PasskeyAlgorithm = .es256,
        preferredAlgorithm: PasskeyAlgorithm = .es256,
        registrar: PasskeyRegistrar? = nil,
        onRegister: ((PasskeyRegistrar.Result) -> Void)? = nil
    ) {
        self.serviceIdentifiers = serviceIdentifiers
        self.targetRecordIdentifier = targetRecordIdentifier
        self.unlocker = unlocker
        self.onFill = onFill
        self.onCancel = onCancel
        self.saver = saver
        self.passkeyRequest = passkeyRequest
        self.passkeyParameters = passkeyParameters
        self.onAssert = onAssert
        self.registrationRequest = registrationRequest
        self.registrationAlgorithm = registrationAlgorithm
        self.registrationFallsBackToEd25519 = registrationAlgorithm == .edDSA && preferredAlgorithm != .edDSA
        self.registrar = registrar
        self.onRegister = onRegister

        // Fixed for the process lifetime; cached so view bodies don't
        // allocate an LAContext per evaluation.
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        switch context.biometryType {
        case .faceID:
            biometryLabel = "Face ID"
            biometrySystemImage = "faceid"
        case .touchID:
            biometryLabel = "Touch ID"
            biometrySystemImage = "touchid"
        case .opticID:
            biometryLabel = "Optic ID"
            biometrySystemImage = "opticid"
        default:
            biometryLabel = "Biometrics"
            biometrySystemImage = "faceid"
        }
    }

    public func clearError() {
        errorMessage = nil
    }

    private var requestedRecord: String? { targetRecordIdentifier ?? passkeyRequest?.recordIdentifier }

    public func start() {
        guard !finished, case .loading = phase else { return }
        guard let unlocker else {
            phase = .failed("iWarden can't open its data on this device. Open iWarden to see why.")
            return
        }
        do {
            accounts = try unlocker.accounts().sorted { ($0.email, $0.server) < ($1.email, $1.server) }
            guard !accounts.isEmpty else { phase = .noVault; return }
            if let record = requestedRecord, record.hasPrefix("iwarden:") {
                guard let target = CredentialRecordIdentifier.parse(record),
                      let info = accounts.first(where: { target.belongs(to: $0.account) }) else {
                    phase = .failed("This suggestion belongs to a vault that is no longer available. Choose an account to continue.")
                    return
                }
                if let request = passkeyRequest, let id = target.passkeyId, id != request.credentialId {
                    phase = .failed("This passkey suggestion is out of date. Choose an account to continue.")
                    return
                }
                select(info)
            } else if requestedRecord != nil, accounts.count > 1 {
                // Old suggestions contain only a cipher id. Require a choice
                // instead of silently assigning duplicate ids to the active vault.
                phase = .accounts
            } else if let preferred = try unlocker.accountInfo() {
                select(preferred)
            } else {
                phase = .accounts
            }
        } catch { phase = .failed("Could not open the vault.") }
    }

    private func resetWork() {
        authorization.revoke()
        work?.cancel()
        work = nil
        authenticationContext?.invalidate()
        authenticationContext = nil
        authorization = SessionAuthorization()
        userKey = nil
        orgKeyring = OrgKeyring()
        listedCredentials = []
        registrationTargets = []
        isWorking = false
        repromptInFlight = false
        errorMessage = nil
        attemptedAutoBiometrics = false
        pinLockedOut = false
    }

    private func select(_ info: VaultUnlocker.AccountInfo) {
        resetWork()
        selectedAccount = info
        phase = .unlock(info)
    }

    public func showAccounts() {
        guard !finished, let unlocker else { return }
        resetWork()
        selectedAccount = nil
        do {
            accounts = try unlocker.accounts().sorted { ($0.email, $0.server) < ($1.email, $1.server) }
            phase = accounts.isEmpty ? .noVault : .accounts
        } catch { phase = .failed("Could not open the vault.") }
    }

    public func selectAccount(profileId: String) {
        guard !finished, let unlocker else { return }
        resetWork()
        selectedAccount = nil
        do {
            guard let info = try unlocker.accountInfo(profileId: profileId) else {
                phase = .failed("This account is no longer available.")
                return
            }
            explicitlySelectedAccount = true
            select(info)
        } catch { phase = .failed("Could not open the vault.") }
    }

    public let biometryLabel: String
    /// SF Symbol matching the device's biometry hardware.
    public let biometrySystemImage: String

    // MARK: Unlock paths

    /// Biometric-prompt reason, matched to what this unlock is actually for so
    /// the system sheet doesn't say "fill a password" during a passkey flow.
    private var unlockReason: String {
        if registrationRequest != nil { return "Unlock your vault to create a passkey" }
        if passkeyRequest != nil || passkeyParameters != nil { return "Unlock your vault to sign in with a passkey" }
        return "Unlock your vault to fill a password"
    }

    /// Standard convenience, mirroring the app's lock screen: offer
    /// biometrics as soon as the unlock screen is in front of the user, once
    /// per request. Called from the view's appearance, never from start(),
    /// so the prompt is only ever requested while the sheet is visible
    /// (a prompt requested before that fails as a non-cancel LAError and
    /// used to paint "Face ID unlock failed" onto a screen nobody had
    /// touched yet).
    public func attemptAutoBiometricUnlock() async {
        guard !attemptedAutoBiometrics, case .unlock(let info) = phase,
              info.biometricUnlockAvailable else { return }
        attemptedAutoBiometrics = true
        await unlockWithBiometrics()
    }

    private var attemptedAutoBiometrics = false

    /// Whether an `LAError` means the prompt was dismissed or could not be
    /// shown at all, as opposed to biometrics actually failing. These leave
    /// the unlock screen untouched: the user backed out (userCancel), the
    /// system took over (systemCancel), the extension gave up (appCancel),
    /// or the context could not present UI at the time (notInteractive,
    /// invalidContext), which is the case when the extension is asked to
    /// prompt before its sheet is on screen.
    static func isSilentCancellation(_ error: Error) -> Bool {
        guard let error = error as? LAError else { return false }
        switch error.code {
        case .userCancel, .systemCancel, .appCancel, .notInteractive, .invalidContext:
            return true
        default:
            return false
        }
    }

    private func check(_ lease: SessionAuthorization) throws {
        try lease.check()
        guard !finished, lease == authorization, let account = selectedAccount?.account, let unlocker else {
            throw CancellationError()
        }
        try unlocker.validate(account)
    }

    private func isCurrent(_ lease: SessionAuthorization) -> Bool {
        guard !finished, lease == authorization, lease.isActive, !Task.isCancelled else { return false }
        do { try check(lease); return true }
        catch {
            resetWork()
            selectedAccount = nil
            phase = .failed((error as? KeyRotationRecoveryError)?.localizedDescription
                ?? "This vault changed or was signed out. Choose the account again, or open iWarden to sync.")
            return false
        }
    }

    private func runWork(_ operation: @escaping @MainActor (SessionAuthorization) async -> Void) async {
        guard !finished, authorization.isActive, !isWorking else { return }
        let lease = authorization
        isWorking = true
        let task = Task {
            await operation(lease)
            if self.authorization == lease {
                self.isWorking = false
                self.work = nil
                self.authenticationContext = nil
            }
        }
        work = task
        await withTaskCancellationHandler { await task.value } onCancel: { task.cancel() }
    }

    public func unlockWithBiometrics() async {
        await runWork { lease in
            do {
                try self.check(lease)
                guard let unlocker = self.unlocker, let account = self.selectedAccount?.account else { return }
                self.errorMessage = nil
                let context = LAContext()
                self.authenticationContext = context
                guard try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                    localizedReason: self.unlockReason) else { return }
                try self.check(lease)
                let key = try unlocker.userKeyWithBiometrics(context: context, profileId: account.profileId)
                let unlocked = try unlocker.loginCredentials(profileId: account.profileId, userKey: key)
                self.didUnlock(unlocked, userKey: key)
            } catch {
                guard self.isCurrent(lease), !Self.isSilentCancellation(error) else { return }
                self.errorMessage = "\(self.biometryLabel) unlock failed. Use your master password."
            }
        }
    }

    public func unlockWithPin(_ pin: String) async {
        await runWork { lease in
            do {
                try self.check(lease)
                guard let unlocker = self.unlocker, let account = self.selectedAccount?.account else { return }
                self.errorMessage = nil
                let key = try await Task.detached(priority: .userInitiated) {
                    try unlocker.userKeyFromPin(pin, profileId: account.profileId)
                }.value
                try self.check(lease)
                let unlocked = try unlocker.loginCredentials(profileId: account.profileId, userKey: key)
                self.didUnlock(unlocked, userKey: key)
            } catch {
                guard self.isCurrent(lease) else { return }
                switch error {
                case WardenSecurityError.invalidPin: self.errorMessage = "Invalid PIN."
                case WardenSecurityError.pinLockedOut:
                    self.pinLockedOut = true
                    self.errorMessage = "Too many incorrect PIN attempts. Use your master password."
                case WardenSecurityError.pinUnlockNotEnabled: self.errorMessage = "PIN unlock isn't set up. Use your master password."
                case let error as VaultKeyStore.Failure: self.errorMessage = error.localizedDescription
                default: self.errorMessage = "Could not unlock the vault."
                }
            }
        }
    }

    public func unlockWithMasterPassword(_ masterPassword: String) async {
        await runWork { lease in
            do {
                try self.check(lease)
                guard let unlocker = self.unlocker, let account = self.selectedAccount?.account else { return }
                self.errorMessage = nil
                let context = try unlocker.unlockContext(account: account)
                let key = try await self.deriveUserKey(masterPassword, context)
                try self.check(lease)
                let unlocked = try unlocker.loginCredentials(profileId: account.profileId, userKey: key)
                self.didUnlock(unlocked, userKey: key)
            } catch {
                guard self.isCurrent(lease) else { return }
                self.errorMessage = error is CryptoError ? "Invalid master password." : "Could not unlock the vault."
            }
        }
    }

    // MARK: Results

    private func didUnlock(_ unlocked: VaultUnlocker.UnlockedLogins, userKey: SymmetricCryptoKey) {
        let credentials = unlocked.credentials
        self.userKey = userKey
        self.orgKeyring = unlocked.orgKeyring

        // Passkey mode: sign the requested assertion and complete, instead of
        // showing the login list.
        if passkeyRequest != nil {
            performAssertion(userKey: userKey)
            return
        }

        // Generic passkey request: find the matches ourselves. None must
        // fail *visibly* (a silent blank sheet was Round 2 finding B.5).
        if let passkeyParameters {
            resolvePasskeyParameters(passkeyParameters, userKey: userKey)
            return
        }

        // Passkey registration: create a credential, store it online, complete.
        if registrationRequest != nil {
            do {
                guard let account = selectedAccount?.account, let unlocker else { return }
                registrationTargets = try unlocker.registrationTargets(account: account, userKey: userKey)
                phase = .registration
            } catch { phase = .failed("Could not read the vault's login items.") }
            return
        }

        // Show the ranked list first, so that a direct fill whose re-prompt
        // is cancelled or fails lands on a usable picker rather than a dead
        // end. A successful fill completes the request before it's seen.
        let ranked = serviceIdentifiers.first.map {
            CredentialMatcher.rank(credentials, serviceIdentifier: $0)
        } ?? credentials
        listedCredentials = ranked
        phase = .list(ranked)

        // Direct fill when the system requested a specific record.
        guard let selected = selectedAccount?.account else { return }
        let reference = targetRecordIdentifier.flatMap(CredentialRecordIdentifier.parse)
        let canTarget = reference.map { $0.belongs(to: selected) } ?? (accounts.count == 1 || explicitlySelectedAccount)
        if canTarget, let id = reference?.cipherId ?? targetRecordIdentifier,
           let match = credentials.first(where: { $0.id == id }) {
            guard serviceIdentifiers.contains(where: { CredentialMatcher.matches(match, serviceIdentifier: $0) }) else {
                errorMessage = "This suggestion no longer matches. Choose a login to continue."
                return
            }
            fill(match)
        } else if canTarget, targetRecordIdentifier != nil {
            errorMessage = "This suggestion is out of date. Choose a login to continue."
        }
    }

    /// Decrypts only the picked credential's password, at the last moment.
    /// A re-prompt credential requires a fresh device-owner check first,
    /// even though the vault is already unlocked.
    public func fill(_ credential: LoginCredential) {
        guard isCurrent(authorization), let userKey, listedCredentials.contains(credential) else {
            phase = .failed("The vault is locked.")
            return
        }
        // A shared login's password is encrypted under its org key, and a
        // cipher-key-encrypted item under its own wrapped key, so resolve the
        // content key from the credential's organization and per-cipher key.
        // No fallback to the raw user key: when the org/cipher key is
        // unavailable, the item is undecryptable — trying the user key would
        // fail the MAC check anyway, but the explicit nil surfaces the real
        // reason (key unavailable) rather than a generic decryption failure.
        guard let key = orgKeyring.contentKey(
            forOrganization: credential.organizationId, cipherKey: credential.encryptedKey, userKey: userKey
        ) else {
            phase = .failed("The key for this item is unavailable.")
            return
        }
        guard credential.reprompt else {
            // Fail closed. Filling "" on a decryption failure sends the site a
            // real username with an empty password: it burns an attempt against
            // the account's lockout counter and the sheet closes as though the
            // fill worked, with nothing to tell the user otherwise.
            guard let password = credential.password(using: key) else {
                errorMessage = "Couldn't decrypt this login. Open iWarden and re-sync."
                return
            }
            completeFill(credential.username, password)
            return
        }
        guard !repromptInFlight else { return }
        repromptInFlight = true
        Task {
            await self.runWork { lease in
                defer { if self.authorization == lease { self.repromptInFlight = false } }
                do {
                    guard try await self.confirmDeviceOwner() else {
                        try self.check(lease)
                        self.errorMessage = "Confirmation failed. This item requires re-authentication to fill."
                        return
                    }
                    try self.check(lease)
                    guard let password = credential.password(using: key) else {
                        self.errorMessage = "Couldn't decrypt this login. Open iWarden and re-sync."
                        return
                    }
                    self.completeFill(credential.username, password)
                } catch {
                    guard self.isCurrent(lease), !Self.isSilentCancellation(error) else { return }
                    self.errorMessage = "Confirmation failed. This item requires re-authentication to fill."
                }
            }
        }
    }

    private func completeFill(_ username: String, _ password: String) {
        do {
            try withCredentialRelease {
                finish()
                onFill(username, password)
            }
        } catch {
            guard isCurrent(authorization) else { return }
            errorMessage = Self.credentialReleaseError(error, fallback: "Couldn't fill this login.")
        }
    }

    private func withCredentialRelease(_ release: () throws -> Void) throws {
        guard let unlocker else { throw CancellationError() }
        let current = authorization
        try unlocker.withCredentialRelease {
            try check(current)
            try release()
        }
    }

    private static func credentialReleaseError(_ error: Error, fallback: String) -> String {
        if case ProcessFileLock.Failure.timeout = error {
            return "An account security change is in progress. Try again when it finishes."
        }
        return fallback
    }

    // MARK: Create login (UX-42)

    /// Whether the list's empty state can offer "Create Login" — fill mode
    /// with a working online write path.
    public var canCreateLogin: Bool { saver != nil }

    /// Prefill for the create form, derived from the service the system
    /// asked to fill — the host as the name (the same "github.com" naming
    /// the share extension falls back to) and the identifier as the URL.
    public var createLoginPrefill: (name: String, urlString: String) {
        guard let identifier = serviceIdentifiers.first, !identifier.isEmpty else { return ("", "") }
        var value = identifier
        if !value.contains("://") { value = "https://" + value }
        let host = URLComponents(string: value)?.host
        return (host ?? identifier, identifier)
    }

    public func beginCreateLogin() {
        guard isCurrent(authorization), !isWorking, userKey != nil, canCreateLogin else { return }
        errorMessage = nil
        phase = .createLogin
    }

    /// Back from the create form to the (possibly empty) list.
    public func cancelCreateLogin() {
        guard isCurrent(authorization), !isWorking else { return }
        errorMessage = nil
        phase = .list(listedCredentials)
    }

    /// Saves the new login online through the share extension's write path,
    /// then fills it — creating from AutoFill both stores the item and
    /// completes the pending fill request in one step.
    public func saveNewLogin(name: String, username: String, password: String, uri: String) async {
        await runWork { lease in
            do {
                try self.check(lease)
                guard let saver = self.saver, let key = self.userKey, let account = self.selectedAccount?.account else { return }
                self.errorMessage = nil
                try await saver.save(name: name, username: username, password: password, uri: uri,
                    userKey: key, account: account, authorization: lease)
                try self.check(lease)
                self.completeFill(username, password)
            } catch {
                guard self.isCurrent(lease) else { return }
                switch error {
                case let failure as PersonalWriteDelivery.Failure:
                    self.errorMessage = failure.localizedDescription
                default:
                    self.errorMessage = "Couldn't save the login. Sign in to iWarden and try again."
                }
            }
        }
    }

    /// Signs the requested passkey assertion after unlock, then completes via
    /// `onAssert`. The private key is decrypted only here, at the last moment.
    private func performAssertion(userKey: SymmetricCryptoKey) {
        guard let unlocker, let request = passkeyRequest else {
            phase = .failed("The vault is unavailable.")
            return
        }
        do {
            guard let profileId = selectedAccount?.account.profileId else { throw VaultUnlockError.noCachedVault }
            let passkeys = try unlocker.passkeyCredentials(profileId: profileId, userKey: userKey)
            // Match on the relying party as well as the credential id. Two
            // items can carry the same credentialId for different relying
            // parties (a crafted org-shared cipher, or a bad import); picking
            // by id alone signs with whichever came first and hands that
            // unrelated credential's WebAuthn user handle back to the site.
            // The generic path already filters on rpId first.
            guard let selected = selectedAccount?.account else { return }
            guard let match = passkeys.first(where: { credential in
                credential.credentialId == request.credentialId && credential.rpId == request.relyingPartyIdentifier
                    && (request.recordIdentifier.flatMap(CredentialRecordIdentifier.parse).map { record in
                        !record.belongs(to: selected) || record.cipherId == credential.id
                    } ?? true)
            }) else {
                phase = .failed("This passkey isn't in this vault.")
                return
            }
            sign(match, clientDataHash: request.clientDataHash, userVerified: request.userVerificationRequired, userKey: userKey)
        } catch {
            phase = .failed("Couldn't use the passkey.")
        }
    }

    /// Generic request: match by relying party (and the RP's allow-list).
    /// No match fails visibly; one signs directly; several show the picker.
    private func resolvePasskeyParameters(_ request: PasskeyParametersRequest, userKey: SymmetricCryptoKey) {
        guard let unlocker else {
            phase = .failed("The vault is unavailable.")
            return
        }
        do {
            guard let profileId = selectedAccount?.account.profileId else { throw VaultUnlockError.noCachedVault }
            let passkeys = try unlocker.passkeyCredentials(profileId: profileId, userKey: userKey)
            let matches = Self.matchingPasskeys(
                passkeys,
                rpId: request.relyingPartyIdentifier,
                allowedCredentialIds: request.allowedCredentialIds
            )
            switch matches.count {
            case 0:
                phase = .failed("No passkey for \(request.relyingPartyIdentifier) is in this vault.")
            case 1:
                sign(matches[0], clientDataHash: request.clientDataHash, userVerified: request.userVerificationRequired, userKey: userKey)
            default:
                phase = .passkeyList(matches)
            }
        } catch {
            phase = .failed("Couldn't use a passkey.")
        }
    }

    /// Picker selection from the `.passkeyList` phase.
    public func assertPasskey(_ credential: PasskeyCredential) {
        guard isCurrent(authorization),
              case .passkeyList(let choices) = phase, choices.contains(credential),
              let userKey, let request = passkeyParameters else {
            phase = .failed("The vault is locked.")
            return
        }
        sign(
            credential,
            clientDataHash: request.clientDataHash,
            userVerified: request.userVerificationRequired,
            userKey: userKey,
            keepsPickerOnFailure: true
        )
    }

    /// The shared signing tail: decrypt the one picked credential's private
    /// key at the last moment and complete via `onAssert`. A pick from the
    /// list stays recoverable — the other passkeys are still usable, so a
    /// failure shows inline instead of the terminal screen (UX-44); direct
    /// signs have no picker to keep.
    private func sign(
        _ credential: PasskeyCredential,
        clientDataHash: Data,
        userVerified: Bool,
        userKey: SymmetricCryptoKey,
        keepsPickerOnFailure: Bool = false
    ) {
        guard isCurrent(authorization), let onAssert else {
            phase = .failed("The vault is unavailable.")
            return
        }
        do {
            try withCredentialRelease {
                // Shared and cipher-key-encrypted items can each have their own content key.
                // No fallback to the raw user key — an unavailable org/cipher key
                // means the item is undecryptable, not that the user key should
                // be tried instead.
                guard let key = orgKeyring.contentKey(
                    forOrganization: credential.organizationId, cipherKey: credential.encryptedKey, userKey: userKey
                ) else {
                    phase = .failed("The key for this item is unavailable.")
                    return
                }
                let assertion = try credential.assertion(
                    clientDataHash: clientDataHash,
                    userKey: key,
                    userVerified: userVerified
                )
                finish()
                onAssert(assertion)
            }
        } catch {
            guard isCurrent(authorization) else { return }
            if keepsPickerOnFailure {
                errorMessage = Self.credentialReleaseError(error, fallback: "Couldn't use this passkey. Try another one.")
            } else {
                phase = .failed(Self.credentialReleaseError(error, fallback: "Couldn't use the passkey."))
            }
        }
    }

    /// Pure matcher for a generic passkey request: same relying party, and —
    /// when the RP restricts with an allow-list — an allowed credential id.
    nonisolated static func matchingPasskeys(
        _ passkeys: [PasskeyCredential],
        rpId: String,
        allowedCredentialIds: [Data]
    ) -> [PasskeyCredential] {
        passkeys.filter { passkey in
            guard passkey.rpId == rpId else { return false }
            guard !allowedCredentialIds.isEmpty else { return true }
            return allowedCredentialIds.contains(passkey.credentialId)
        }
    }

    /// Creates the requested passkey after unlock, stores it online, then
    /// completes via `onRegister`. The private key is generated here and never
    /// leaves the encrypted cipher. Runs on a Task because the store write is a
    /// network call.
    public func createPasskey(in cipherId: String? = nil) async {
        guard let userKey, case .registration = phase,
              cipherId == nil || registrationTargets.contains(where: { $0.id == cipherId }) else { return }
        await registerPasskey(userKey: userKey, destinationCipherId: cipherId)
    }

    private func registerPasskey(userKey: SymmetricCryptoKey, destinationCipherId: String?) async {
        await runWork { lease in
            do {
                try self.check(lease)
                guard let registrar = self.registrar, let request = self.registrationRequest,
                      let account = self.selectedAccount?.account, let onRegister = self.onRegister else { return }
                let result = try await registrar.register(request, userKey: userKey, account: account,
                    destinationCipherId: destinationCipherId,
                    algorithm: self.registrationAlgorithm,
                    confirmReprompt: {
                        let confirmed = try await self.confirmDeviceOwner()
                        try self.check(lease)
                        return confirmed
                    }, authorization: lease)
                try self.check(lease)
                self.finish()
                onRegister(result)
            } catch {
                guard self.isCurrent(lease) else { return }
                self.errorMessage = "Couldn't save the passkey. Sync in iWarden and try again."
                if case VaultStoreError.accountSecurityActionInProgress = error {
                    self.errorMessage = "An account security action is in progress. Try again when it finishes."
                }
                if case WardenAPI.WardenAPIError.httpFailure(let status, _) = error, status == 409 || status == 400 {
                    self.errorMessage = "This login may have changed. Sync in iWarden and try again."
                }
            }
        }
    }

    /// Device-owner authentication (biometrics, falling back to the device
    /// passcode) — the native equivalent of Bitwarden's master-password
    /// re-prompt. A device without any passcode cannot re-prompt, so it
    /// fails closed.
    static func confirmReprompt(context: LAContext = LAContext()) async throws -> Bool {
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else { return false }
        return try await context.evaluatePolicy(
            .deviceOwnerAuthentication,
            localizedReason: "Confirm it's you to fill this item"
        )
    }

    private func finish() {
        finished = true
        authorization.revoke()
        userKey = nil
        orgKeyring = OrgKeyring()
        listedCredentials = []
        registrationTargets = []
    }

    /// Replacing a system request revokes the previous model without cancelling
    /// the new request that now owns the extension context.
    public func invalidate() {
        finish()
        work?.cancel()
        work = nil
        authenticationContext?.invalidate()
        authenticationContext = nil
        isWorking = false
    }

    public func cancel() {
        guard !finished else { return }
        invalidate()
        onCancel()
    }
}
