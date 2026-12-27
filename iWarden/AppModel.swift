import AuthenticationServices
import CryptoKit
import Foundation
import LocalAuthentication
import Observation
import WardenAPI
import WardenCLIProtocol
import WardenCrypto
import WardenSecurity
import WardenShared
import WardenStore
import WardenVault

/// Root application state: signed out, locked (cached vault present), or an
/// unlocked session.
///
/// AppModel owns the state machine and the UI flags, and delegates the actual
/// work to stateless services — ``SessionService`` (online account lifecycle),
/// ``UnlockService`` (local unlock and quick-unlock key custody), ``SyncService``
/// (vault pulls), and ``VaultService`` (item/folder writes). It has accumulated
/// significant coordination logic over time and is the app layer's main
/// structural debt; splitting it further is tracked in the roadmap.
@MainActor
@Observable
final class AppModel {
    enum SessionState {
        case signedOut
        case locked(LockedAccount)
        case unlocked(VaultSession)
    }

    private(set) var state: SessionState = .signedOut {
        didSet {
            let previous = Self.authorization(in: oldValue)
            let next = Self.authorization(in: state)
            if let setup = pendingVerificationCodeSetup,
               (previous != nil && previous !== next) ||
               (setup.profileID != nil && setup.profileID != currentProfileId) || isDemoActive {
                cancelVerificationCodeSetup()
            }
            if previous == nil || previous !== next {
                stateRevision = UUID()
                cancelAuthentication()
                rotationRecoveryAttempt = nil
            }
            if previous !== next {
                // Successful authentication starts a new idle deadline. Touch
                // ID/accessibility input need not reset the system HID clock.
                // Online upgrades/refreshes sharing this authorization must
                // not extend the deadline.
                unlockedAt = next == nil ? nil : .now
                previous?.revoke()
                cancelSessionWork()
                stopPushConnection()
                Clipboard.clearIfPending()
                VaultItem.foldedCache.removeAll()
            }
            resumeCredentialImport()
            fileImport.sessionChanged(next)
            credentialExport.sessionChanged(next)
            // The menu bar's copy commands must never stay enabled against a
            // locked vault's stale selection; generator history is secret
            // material that must not outlive the session (UX-27).
            if !isUnlocked {
                selectedItemSummary = nil
                GeneratorHistory.shared.clear()
            }
            updateCredentialIdentities()
            updateFavoritesWidget()
            refreshPushConnection()
            refreshSshAgent()
            refreshPendingWriteCount()
        }
    }
    private var stateRevision = UUID()
    private var accountSecurityActionID: UUID?
    private var unlockedAt: ContinuousClock.Instant?
    let credentialImport: CredentialImportModel
    let fileImport: FileImportModel
    let credentialExport: CredentialExportModel

    func resumeCredentialImport() {
        guard !isAddingAccount else { return }
        let session: VaultSession?
        if case .unlocked(let current) = state { session = current } else { session = nil }
        credentialImport.sessionChanged(session, profileID: currentProfileId)
    }
    private var authenticationAttempt: SessionAuthorization?
    private var authenticationWork: Task<Void, Never>?
    private let ssoAuthentication: @MainActor (URL) async throws -> URL

    private static func authorization(in state: SessionState) -> SessionAuthorization? {
        if case .unlocked(let session) = state { return session.authorization }
        return nil
    }

    private func isCurrent(_ authorization: SessionAuthorization) -> Bool {
        authorization.isActive && Self.authorization(in: state) === authorization
    }

    func withVaultMutation<T>(session: VaultSession,
        _ operation: @MainActor (WardenClient, String, () throws -> Void) async throws -> T) async throws -> T {
        guard isCurrent(session.authorization) else { throw CancellationError() }
        return try await vaultService.withOnlineMutation(session: session, operation)
    }

    var isWorking = false

    // Errors are scoped to the surface that presents them, so a background
    // failure can never present over — or get wiped by — an unrelated
    // screen. Each surface owns exactly one channel: the view reads it,
    // shows it, and clears it.
    /// Sign-in failures; LoginView's footer.
    var authError: String?
    /// Unlock failures; UnlockView's footer.
    var unlockError: String?
    private(set) var rotationRecoveryAttempt: KeyRotationAttempt?
    var rotationRecoveryAccount: KeyRotationAccount? { rotationRecoveryAttempt?.account }

    var keyRotationNeedsRecovery: Bool {
        guard case .locked(let account) = state, let store else { return false }
        do { try store.requireNoKeyRotation(profileId: account.profileId); return false }
        catch KeyRotationRecoveryError.required { return true }
        catch { return false }
    }

    func beginKeyRotationRecovery() {
        guard case .locked(let account) = state, let store else { return }
        do {
            guard let attempt = try store.keyRotationAttempt(profileId: account.profileId) else { return }
            cancelAuthentication()
            authError = nil
            rotationRecoveryAttempt = attempt
            isAddingAccount = true
        } catch { unlockError = Self.describe(error) }
    }

    /// The way out of the recovery screen when the rotation can't be confirmed.
    /// Every other sign-out keeps the recovery data and refuses.
    func signOutDiscardingKeyRotation() {
        guard keyRotationNeedsRecovery, let profileId = currentProfileId else { return }
        removeAccount(profileId: profileId, discardingKeyRotation: true)
    }

    func encryptedKeyRotationRecoveryCopy() throws -> Data {
        guard let profileId = currentProfileId, let store else { throw KeyRotationRecoveryError.unavailable }
        struct Copy: Encodable {
            let format = "iwarden-encrypted-key-rotation-recovery"
            let version = 1
            let attempt: KeyRotationAttempt?
            let reconciled: [KeyRotationAttempt]
        }
        let active = try store.keyRotationAttempt(profileId: profileId)
        let receipts = try store.keyRotationRecoveryCopies(profileId: profileId)
            .map { try JSONDecoder().decode(KeyRotationAttempt.self, from: $0) }
        guard active != nil || !receipts.isEmpty else { throw KeyRotationRecoveryError.unavailable }
        let encoder = JSONEncoder(); encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(Copy(attempt: active, reconciled: receipts))
    }
    /// Refresh/favorite/delete failures; VaultView's alert.
    var syncError: String?
    /// Item save failures; ItemEditorView's footer.
    var editorError: String?
    /// Biometric/PIN enrollment failures; the Settings and Quick Unlock footers.
    var quickUnlockError: String?
    /// Folder write failures; FoldersView's alert.
    var folderError: String?
    /// Set when the server challenged for a second factor; LoginView shows
    /// the code entry step while this is true.
    private(set) var needsTwoFactor = false
    /// Provider ids the server offered in the two-factor challenge, so the
    /// UI can let the user pick among the methods iWarden supports.
    private(set) var availableTwoFactorProviders: [Int] = []
    /// The WebAuthn assertion challenge, present when the server offered a
    /// FIDO2 security key (provider 7) and its options parsed. Nil otherwise —
    /// the Security Key method is only offered when this is set.
    private(set) var securityKeyChallenge: SecurityKeyChallenge?
    /// Set when logging in from an unrecognized device; LoginView shows the
    /// email-code entry step while this is true.
    private(set) var needsNewDeviceVerification = false

    /// Quick-unlock methods currently configured (mirrors Keychain state so
    /// the UI observes changes).
    private(set) var isBiometricUnlockEnabled = false
    private(set) var isPinUnlockEnabled = false

    /// Set when the current unlocked session should ask — once per device —
    /// whether to set up quick unlock (biometrics and/or PIN). VaultView
    /// consumes it via ``consumeQuickUnlockOffer()``.
    private(set) var quickUnlockOfferPending = false

    /// Menu-bar/keyboard/App Intent commands that the vault UI must fulfill
    /// (they present sheets or move focus). Menu items and intents set one;
    /// VaultView consumes it via ``consumePendingCommand()``.
    enum VaultCommand: Equatable {
        case settings, newItem, generator, focusSearch
        /// Focus search with this query pre-filled (Search Vault intent).
        case search(String)
        /// Jump the sidebar to a tag (a tapped chip in item detail).
        case filterTag(String)
        /// Select a specific item by id (Favorites widget deep link).
        case openItem(String)
        /// Copy a field of the selected item (macOS menu bar).
        case copyUsername, copyPassword, copyTotp
    }

    enum VaultClipboardField { case username, password, totp }

    func prepareVaultExport(session: VaultSession, mode: ExportService.Mode) async throws
        -> (ExportService.PreparedExport, ExportFileDocument) {
        guard isCurrent(session.authorization) else { throw CancellationError() }
        guard let store, let account = session.accountContext else { throw ExportService.Failure.accountChanged }
        let prepared = try await ExportService(store: store).export(session: session, mode: mode)
        try session.validateBoundAccount(in: store)
        return (prepared, ExportFileDocument(data: prepared.data, account: account,
            authorization: session.authorization, store: store))
    }

    /// Short, synchronous handoff of a secret from an existing vault screen.
    /// The account binding is read while the security lease covers delivery.
    func withVaultDisclosure<T>(authorization: SessionAuthorization, _ disclose: (VaultSession) throws -> T) throws -> T {
        guard isCurrent(authorization), case .unlocked(let session) = state else { throw CancellationError() }
        if session.isDemo {
            return try authorization.withAuthorization { try disclose(session) }
        }
        guard let store else { throw VaultUnlockError.accountChanged }
        return try store.withSharedAccountSecurityAccess {
            try session.validateBoundAccount(in: store)
            return try authorization.withAuthorization { try disclose(session) }
        }
    }

    @discardableResult
    func copyVaultValue(authorization: SessionAuthorization,
                        copy: @MainActor (String) -> Void = Clipboard.copyExpiring,
                        _ value: (VaultSession) -> String?) -> Bool {
        (try? withVaultDisclosure(authorization: authorization) { session -> Bool in
            guard let value = value(session) else { return false }
            copy(value)
            return true
        }) ?? false
    }

    @discardableResult
    func copyVaultField(_ field: VaultClipboardField, itemId: String, authorization: SessionAuthorization,
                        copy: @MainActor (String) -> Void = Clipboard.copyExpiring) -> Bool {
        let copied = copyVaultValue(authorization: authorization, copy: copy) { session in
            guard let item = session.items.first(where: { $0.id == itemId }), item.reprompt != 1 else { return nil }
            switch field {
            case .username: return item.username.flatMap { $0.isEmpty ? nil : $0 }
            case .password: return session.revealPassword(for: item)
            case .totp: return session.totpGenerator(for: item)?.code()
            }
        }
        if copied { LastUsed.shared.record(itemId, profileId: currentProfileId) }
        return copied
    }

    private(set) var pendingCommand: VaultCommand?
    private(set) var pendingVerificationCodeSetup: VerificationCodeSetup.Request?
    private var verificationCodeSetupExpiry: Task<Void, Never>?
    var verificationCodeSetupError: String?

    func request(_ command: VaultCommand) {
        // A search or deep-linked item is stashed even while locked, so it
        // lands right after the unlock it forces. The other commands present
        // vault UI and only make sense while unlocked.
        switch command {
        case .search, .openItem:
            pendingCommand = command
            return
        default:
            break
        }
        guard isUnlocked else { return }
        pendingCommand = command
    }

    /// Routes a verification-code setup link or a Favorites widget item link.
    func open(_ url: URL) {
        if VerificationCodeSetup.handles(url) {
            guard pendingVerificationCodeSetup == nil else { return }
            guard let setup = VerificationCodeSetup(url: url) else {
                verificationCodeSetupError = "This link doesn't contain a supported time-based verification code."
                return
            }
            guard !isDemoActive, !isAddingAccount else {
                verificationCodeSetupError = "Open your vault, then open the setup link again."
                return
            }
            verificationCodeSetupError = nil
            pendingVerificationCodeSetup = .init(setup: setup, profileID: currentProfileId)
            verificationCodeSetupExpiry = Task { [weak self] in
                do { try await Task.sleep(for: .seconds(300)) } catch { return }
                self?.cancelVerificationCodeSetup()
            }
            return
        }
        guard url.scheme == "iwarden", url.host == "item" else { return }
        let id = url.lastPathComponent
        guard !id.isEmpty, id != "/" else { return }
        request(.openItem(id))
    }

    func cancelVerificationCodeSetup() {
        verificationCodeSetupExpiry?.cancel()
        verificationCodeSetupExpiry = nil
        pendingVerificationCodeSetup = nil
    }

    var verificationCodeSetupSession: VaultSession? {
        guard let setup = pendingVerificationCodeSetup, !isAddingAccount, !credentialImport.isPresented,
              case .unlocked(let session) = state, !session.isDemo, session.authorization.isActive,
              let profileID = session.profileId, setup.profileID == nil || setup.profileID == profileID else { return nil }
        return session
    }

    func saveVerificationCode(requestID: UUID, to selectedItem: VaultItem?, newLoginName: String) async -> String? {
        guard let setupRequest = pendingVerificationCodeSetup, setupRequest.id == requestID,
              var session = verificationCodeSetupSession, !isWorking else { return nil }

        if let selectedItem {
            let changed = VerificationCodeSetup.Failure.destinationChanged.errorDescription
            guard session.canSync, session.items.contains(selectedItem),
                  VerificationCodeSetup.canUpdate(selectedItem, in: session) else { return changed }
            isWorking = true
            defer { isWorking = false }
            if selectedItem.reprompt == 1 {
                do {
                    try await CredentialExportModel.authenticateOwner(reason: "Confirm it's you to change the verification code")
                } catch {
                    return "Authentication is required to change this protected login."
                }
                guard pendingVerificationCodeSetup?.id == requestID, isCurrent(session.authorization),
                      let current = verificationCodeSetupSession, current.items.contains(selectedItem),
                      VerificationCodeSetup.canUpdate(selectedItem, in: current) else { return changed }
                // The token may have been refreshed while the prompt was up.
                session = current
            }
            do {
                try await vaultService.setVerificationCode(setupRequest.setup.bitwardenField, on: selectedItem, session: session)
                guard isCurrent(session.authorization) else { return nil }
                refreshSessionFromCache()
                request(.openItem(selectedItem.id))
            } catch {
                guard isCurrent(session.authorization) else { return nil }
                return (error as? VerificationCodeSetup.Failure)?.errorDescription
                    ?? "Couldn't save the verification code. Check your connection and try again."
            }
        } else {
            let draft = ItemDraft(name: newLoginName, username: setupRequest.setup.accountName, totp: setupRequest.setup.bitwardenField)
            let saved = await writeItem(draft: draft, original: nil, errorChannel: \.verificationCodeSetupError)
            guard isCurrent(session.authorization) else { return nil }
            if !saved {
                verificationCodeSetupError = nil
                return "Couldn't save the verification code. Check your vault and try again."
            }
        }
        cancelVerificationCodeSetup()
        return nil
    }

    func consumePendingCommand() -> VaultCommand? {
        defer { pendingCommand = nil }
        return pendingCommand
    }

    /// Non-secret facts about the item selected in the vault list, published
    /// so the menu bar's Item commands can set their enablement without the
    /// model holding the selection itself. VaultView sets it as the selection
    /// changes; nil means nothing is selected. Cleared on lock/sign-out.
    struct SelectedItemSummary: Equatable {
        let hasUsername: Bool
        let hasPassword: Bool
        let hasTotp: Bool
        /// The item's master-password re-prompt flag (`reprompt == 1`).
        let needsReprompt: Bool
    }

    var selectedItemSummary: SelectedItemSummary?

    /// Menu-bar enablement for the Item copy commands. All three disable
    /// while locked, with nothing selected, and for re-prompt items — a menu
    /// shortcut must not bypass the master-password re-prompt gate the
    /// detail view enforces.
    var canCopySelectedUsername: Bool { copyableSelection?.hasUsername ?? false }
    var canCopySelectedPassword: Bool { copyableSelection?.hasPassword ?? false }
    var canCopySelectedTotp: Bool { copyableSelection?.hasTotp ?? false }

    private var copyableSelection: SelectedItemSummary? {
        guard isUnlocked, let selectedItemSummary, !selectedItemSummary.needsReprompt else { return nil }
        return selectedItemSummary
    }

    /// Whether the unlocked session can reach the server (menu items for
    /// sync/new-item disable while offline).
    var isSyncAvailable: Bool {
        guard case .unlocked(let session) = state else { return false }
        return session.canSync
    }

    private static let quickUnlockOfferDoneKeyPrefix = "iwarden.quick-unlock-offer-done"
    /// Per-account: whether the one-time quick-unlock enrollment offer has been
    /// shown for this account, so each account gets its own offer.
    private static func quickUnlockOfferDoneKey(_ profileId: String) -> String {
        "\(quickUnlockOfferDoneKeyPrefix).\(profileId)"
    }
    /// Active-profile persistence lives in the App Group (via
    /// `configuration`) so the AutoFill/Share extensions act on
    /// the same account the user switched to.

    /// While true, the login screen is shown to *add* another account without
    /// signing out the current one; cancelling returns to the active account.
    var isAddingAccount = false

    var vaultTimeout: VaultTimeout {
        didSet { preferences.set(vaultTimeout.rawValue, forKey: Self.timeoutDefaultsKey) }
    }

    /// Whether a timeout locks the vault or fully logs out.
    var vaultTimeoutAction: VaultTimeoutAction {
        didSet { preferences.set(vaultTimeoutAction.rawValue, forKey: Self.timeoutActionDefaultsKey) }
    }

    #if os(macOS)
    /// The macOS in-process SSH agent lifecycle.
    private let sshAgentController: SshAgentController

    var localAgentSocketsAvailable: Bool { configuration.localAgentAppGroupIdentifier != nil }

    /// Whether the SSH agent socket is enabled. Persisted; starting it also
    /// feeds the current session's keys.
    var sshAgentEnabled: Bool {
        didSet {
            preferences.set(sshAgentEnabled, forKey: Self.sshAgentEnabledKey)
            sshAgentController.setEnabled(sshAgentEnabled)
            refreshSshAgent()
        }
    }

    /// The `SSH_AUTH_SOCK` path while the agent runs, for the Settings UI.
    var sshAgentSocketPath: String? { sshAgentController.socketPath }
    var sshAgentError: String? { sshAgentController.lastError }

    /// Feed the source on unlock/sync, clear on lock — only when enabled.
    private func refreshSshAgent() {
        guard sshAgentEnabled else { return }
        if case .unlocked(let session) = state, !session.isDemo {
            sshAgentController.sessionChanged(isUnlocked: true, material: session.sshAgentKeyMaterial())
        } else {
            sshAgentController.sessionChanged(isUnlocked: false, material: [])
        }
    }

    // MARK: - Command-line tool (iwarden)

    /// Lifecycle of the CLI agent socket (see `docs/design/CLI.md`).
    private let commandAgentController: CommandAgentController

    /// Whether the `iwarden` CLI socket is enabled. Persisted; enabling brings the
    /// socket up, which answers from the live session (and Touch ID for secrets)
    /// on demand — there is no key material to feed, so it needs no session hook.
    var cliEnabled: Bool {
        didSet {
            preferences.set(cliEnabled, forKey: Self.cliEnabledKey)
            commandAgentController.setEnabled(cliEnabled, source: makeCommandSource())
        }
    }

    var cliSocketPath: String? { commandAgentController.socketPath }
    var cliError: String? { commandAgentController.lastError }

    /// The CLI source: a non-secret snapshot for status/list/get, a Touch-ID-gated
    /// reveal for password/totp, and lock — all reading the live session on the
    /// main actor. Built lazily (it captures `self`), so only after init.
    private func makeCommandSource() -> CommandVaultSource {
        SnapshotCommandSource(
            snapshot: { [weak self] in
                guard let self else { return .locked }
                return await self.commandVaultSnapshot()
            },
            reveal: { [weak self] itemId, field in
                guard let self else { throw CLIError(.locked, "iWarden isn't available") }
                return try await self.commandReveal(itemId: itemId, field: field)
            },
            lock: { [weak self] in
                guard let self else { return }
                await self.lock()
            }
        )
    }

    /// A point-in-time, non-secret view of the unlocked vault for the CLI (names,
    /// usernames, URIs, which fields exist — never a secret or a key).
    private func commandVaultSnapshot() -> CommandVaultSnapshot {
        guard case .unlocked(let session) = state else { return .locked }
        let items = session.items
            .filter { !$0.isArchived }
            .map { item in
                CommandVaultSnapshot.Item(
                    id: item.id,
                    name: item.name,
                    type: Self.cliType(item.type),
                    username: (item.username?.isEmpty == false) ? item.username : nil,
                    uris: item.uri.map { [$0] } ?? [],
                    folder: session.folderName(for: item.folderId),
                    favorite: item.favorite,
                    hasPassword: item.encryptedPassword != nil,
                    hasTotp: item.encryptedTotp != nil,
                    hasNotes: (item.notes?.isEmpty == false),
                    fieldNames: (item.customFields ?? []).compactMap(\.name).filter { $0.lowercased() != "tags" }
                )
            }
        return CommandVaultSnapshot(unlocked: true, account: session.email, items: items)
    }

    private static func cliType(_ type: CipherType?) -> String {
        switch type {
        case .login: return "login"
        case .card: return "card"
        case .identity: return "identity"
        case .secureNote: return "note"
        case .sshKey: return "sshkey"
        case .none: return "login"
        }
    }

    /// Reveal one secret field, gated by a fresh Touch ID confirmation — the CLI
    /// never gets a secret without the user approving that specific read.
    func commandReveal(itemId: String, field: SecretField) async throws -> String {
        guard case .unlocked(let session) = state, let store else {
            throw CLIError(.locked, "the vault is locked; unlock iWarden first")
        }
        guard let item = session.items.first(where: { $0.id == itemId }) else {
            throw CLIError(.notFound, "that item is no longer in the vault")
        }
        try session.authorization.check()
        try await commandAuthentication("Confirm it's you for the iwarden CLI to read \"\(item.name)\"")
        guard isCurrent(session.authorization), case .unlocked(let current) = state else {
            throw CLIError(.locked, "the vault session changed during authentication")
        }
        guard let item = current.items.first(where: { $0.id == itemId && !$0.isArchived }) else {
            throw CLIError(.notFound, "that item is no longer in the vault")
        }
        do {
            return try store.withSharedAccountSecurityAccess {
                try current.validateBoundAccount(in: store)
                return try session.authorization.withAuthorization {
                    switch field {
                    case .password:
                        guard let password = current.revealPassword(for: item) else {
                            throw CLIError(.unsupported, "\"\(item.name)\" has no password")
                        }
                        return password
                    case .totp:
                        guard let generator = current.totpGenerator(for: item) else {
                            throw CLIError(.unsupported, "\"\(item.name)\" has no verification code")
                        }
                        return generator.code(at: Date())
                    }
                }
            }
        } catch ProcessFileLock.Failure.timeout {
            throw CLIError(.locked, "An account security change is in progress. Try again when it finishes.")
        } catch VaultUnlockError.accountChanged {
            throw CLIError(.locked, "The account changed. Unlock iWarden again.")
        } catch let error as KeyRotationRecoveryError {
            throw CLIError(.locked, error.localizedDescription)
        }
    }

    /// A fresh biometric/password confirmation, suppressing the privacy shield for
    /// its duration (the prompt resigns the app active), like the item re-prompt.
    private static func confirmForCLI(reason: String) async throws {
        let context = LAContext()
        let policy: LAPolicy = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
            ? .deviceOwnerAuthenticationWithBiometrics
            : .deviceOwnerAuthentication
        guard context.canEvaluatePolicy(policy, error: nil) else {
            throw CLIError(.denied, "no authentication method is available")
        }
        PrivacyScreen.shared.isPresentingSystemAuth = true
        defer { PrivacyScreen.shared.isPresentingSystemAuth = false }
        do {
            guard try await context.evaluatePolicy(policy, localizedReason: reason) else {
                throw CLIError(.denied, "authentication failed")
            }
        } catch let error as CLIError {
            throw error
        } catch {
            throw CLIError(.denied, "authentication was cancelled or failed")
        }
    }
    #else
    private func refreshSshAgent() {}
    #endif

    private let configuration: VaultConfiguration
    let preferences: UserDefaults
    var usesIsolatedStorage: Bool { configuration.ephemeralStoreDirectory != nil }
    var isSystemAcceptanceBuild: Bool {
        #if DEBUG
        Bundle.main.object(forInfoDictionaryKey: "IWardenSystemAcceptanceRunID") != nil
        #else
        false
        #endif
    }
    #if os(macOS)
    private let commandAuthentication: @MainActor (String) async throws -> Void
    #endif
    private let sessionService: SessionService
    private let unlockService: UnlockService
    private let syncService: SyncService
    private var vaultService: VaultService {
        VaultService(store: store) { [weak self] in await self?.refreshAccessToken(for: $0) }
    }
    private let store: VaultStore?
    private let tokenVault: TokenVault
    private let templateStore: TemplateStore
    /// User-defined new-item templates (structure only, encrypted at rest).
    private(set) var itemTemplates: [ItemTemplate] = []
    /// Unsaved editor drafts, kept **in memory only** so navigating away and
    /// back restores in-progress work. Keyed by item id ("new" for a blank new
    /// item). Deliberately never written to disk (a draft holds a plaintext
    /// password) and cleared whenever the vault locks or signs out.
    var pendingItemDrafts: [String: ItemDraft] = [:]

    /// Live push-notifications hub connection — present only while unlocked,
    /// online, and foregrounded. See `docs/design/PUSH_SYNC.md`.
    private var pushConnection: NotificationsConnection?
    private var pushTask: Task<Void, Never>?
    /// Debounces bursts of change events into a single resync.
    private var pendingPushSync: Task<Void, Never>?
    /// Set when that resync must pull, because the server reported a change.
    private var pushReportedChange = false
    /// Whether the app is foregrounded; the socket runs only when it is.
    private var isForeground = true

    /// Whether the user is demonstrably at the machine: no away period
    /// (screen lock / sleep / session switch) in progress, and system input
    /// seen recently. `UnlockView` gates its biometric auto-prompt on this so
    /// the Touch ID sheet never pops on an unattended Mac when the idle/away
    /// policy locks the vault mid-absence — it prompts on return instead.
    private(set) var isUserPresent = true

    /// Idle seconds below which the user counts as present. Above the 5 s
    /// sampling tick (so a briefly still user isn't marked away) and well
    /// below the shortest auto-lock timeout (60 s, so an idle-lock always
    /// fires with presence already false).
    private static let presenceIdleThreshold: Double = 15

    /// Monotonic timestamp of when the app was last backgrounded, so auto-lock
    /// cannot be deferred by moving the device clock.
    private var backgroundedAt: ContinuousClock.Instant?

    /// The in-flight offline→online upgrade, if any. Kept so a second attempt
    /// cannot double-spend the rotating refresh token, and so locking can
    /// cancel the work rather than let it hold the session (and its key) past
    /// the lock.
    private var onlineUpgradeTask: Task<Void, Never>?
    private var onlineUpgradeID: UUID?

    private static let timeoutDefaultsKey = "iwarden.vault-timeout"
    private static let timeoutActionDefaultsKey = "iwarden.vault-timeout-action"
    private static let sshAgentEnabledKey = "iwarden.ssh-agent-enabled"
    private static let cliEnabledKey = "iwarden.cli-enabled"

    init(
        configuration: VaultConfiguration = .shared,
        store: VaultStore? = nil,
        keychain: (any KeychainClient)? = nil,
        unlockService: UnlockService? = nil,
        sessionService: SessionService? = nil,
        syncService: SyncService? = nil,
        identityPublisher: CredentialIdentityPublisher? = nil,
        ssoAuthentication: (@MainActor (URL) async throws -> URL)? = nil,
        commandAuthentication: (@MainActor (String) async throws -> Void)? = nil
    ) {
        self.configuration = configuration
        self.preferences = configuration.makePreferences()
        self.ssoAuthentication = ssoAuthentication ?? { try await SSOWebAuthenticator().authenticate(authorizeURL: $0) }
        #if os(macOS)
        self.commandAuthentication = commandAuthentication ?? { reason in
            try await Self.confirmForCLI(reason: reason)
        }
        #endif
        // Shared App Group store and keychain access group so the AutoFill
        // extension reads the same vault and quick-unlock keys.
        let keychain = keychain ?? configuration.makeKeychain()
        self.keychain = keychain
        let identityPublisher = identityPublisher ?? .shared
        self.identityPublisher = identityPublisher
        suggestionPublisher = SuggestionPublisher(isEnabled: { await identityPublisher.isEnabled() })
        var store = store
        var storeFailure: StoreFailure?
        if store == nil {
            do { store = try configuration.makeStore() }
            catch VaultStoreError.createdByNewerVersion { storeFailure = .newerVersion }
            catch { storeFailure = .unreadable }
        }
        self.store = store
        self.storeFailure = storeFailure
        #if os(macOS)
        let localAgentAppGroup = configuration.localAgentAppGroupIdentifier
        sshAgentController = SshAgentController(store: store, appGroupIdentifier: localAgentAppGroup)
        commandAgentController = CommandAgentController(appGroupIdentifier: localAgentAppGroup)
        #endif
        credentialImport = CredentialImportModel(store: store)
        fileImport = FileImportModel(store: store)
        credentialExport = CredentialExportModel(store: store)
        tokenVault = TokenVault(keychain: keychain, coordinationDirectory: try? configuration.sessionLockDirectory(), requiresCoordination: true)
        self.sessionService = sessionService ?? SessionService(store: store, tokenVault: tokenVault,
            recoveryUnlockStore: configuration.makeVaultKeyStore(keychain: keychain))
        self.unlockService = unlockService ?? UnlockService(store: store, unlockStore: configuration.makeVaultKeyStore(keychain: keychain))
        self.syncService = syncService ?? SyncService(store: store, tokenVault: tokenVault)
        templateStore = TemplateStore(keychain: keychain)
        itemTemplates = templateStore.load()

        // One-time: re-home a pre-multi-account refresh token under the current
        // account's per-account slot so an existing session keeps working.
        if let profileId = ((try? store?.account()) ?? nil)?.profileId {
            tokenVault.migrateLegacyRefreshToken(toProfileId: profileId)
            self.unlockService.migrateLegacyQuickUnlock(toProfileId: profileId)
        }

        #if DEBUG
        // UI-test hook: start from a pristine device state so flow tests are
        // order-independent. Argument-gated and stripped from Release.
        if ProcessInfo.processInfo.arguments.contains("IWARDEN_UITEST_RESET") {
            let ids = ((try? store?.accounts()) ?? []).map(\.profileId)
            try? store?.clear()
            for id in ids {
                self.unlockService.removeAllQuickUnlock(profileId: id)
                try? tokenVault.removeRefreshToken(profileId: id)
                preferences.removeObject(forKey: Self.quickUnlockOfferDoneKey(id))
            }
            preferences.removeObject(forKey: Self.timeoutDefaultsKey)
        }
        #endif

        // `integer(forKey:)` returns 0 for an unset key, which collides with
        // `.immediately`; check for the key's presence so a fresh install gets
        // the intended 5-minute default instead of locking on every switch.
        let storedTimeout = preferences.object(forKey: Self.timeoutDefaultsKey) as? Int
        var timeout = storedTimeout.flatMap(VaultTimeout.init(rawValue:)) ?? .fiveMinutes
        #if DEBUG
        if let debugTimeout = ProcessInfo.processInfo.environment["IWARDEN_DEBUG_TIMEOUT"],
           let value = Int(debugTimeout), let override = VaultTimeout(rawValue: value) {
            timeout = override
        }
        #endif
        vaultTimeout = timeout
        // Defaults to .lock (rawValue 0) when unset, which is also the safe
        // fallback for any unrecognized stored value.
        vaultTimeoutAction = VaultTimeoutAction(
            rawValue: preferences.integer(forKey: Self.timeoutActionDefaultsKey)
        ) ?? .lock

        #if os(macOS)
        // Defaults to off; if it was on, bring the socket up (keys are fed once
        // the vault unlocks, via the state didSet).
        sshAgentEnabled = localAgentAppGroup != nil
            && preferences.bool(forKey: Self.sshAgentEnabledKey)
        // Initialize before the first `self` use below; the CLI socket itself
        // starts at the end of init (its source captures `self`, not ready here).
        cliEnabled = localAgentAppGroup != nil
            && preferences.bool(forKey: Self.cliEnabledKey)
        // Without a store there is nothing to serve, and the model that
        // replaces this one (see `reopeningStore`) needs the sockets free.
        if sshAgentEnabled, storeFailure == nil { sshAgentController.setEnabled(true) }
        #endif

        // Resolve the *active* account (multi-account): the persisted active
        // profile if it still exists, else the first cached account.
        if let store {
            let active = configuration.activeProfileId
            let stored = active.flatMap { try? store.account(profileId: $0) } ?? (try? store.account())
            if let stored, let locked = LockedAccount(stored: stored) {
                configuration.setActiveProfileId(stored.profileId)
                state = .locked(locked)
            }
        }
        refreshUnlockMethodFlags()
        AppModel.shared = self
        #if os(macOS)
        #if DEBUG
        // Debug-only: bring the CLI socket up at launch for headless testing
        // (the toggle lives in a sandboxed app's defaults). Stripped from Release.
        if localAgentAppGroup != nil, ProcessInfo.processInfo.environment["IWARDEN_DEBUG_ENABLE_CLI"] == "1" {
            cliEnabled = true
        }
        #endif
        // `self` is fully initialized now, so the CLI source (which captures it)
        // can be built and the socket brought up if the feature was left on.
        if cliEnabled, storeFailure == nil { commandAgentController.setEnabled(true, source: makeCommandSource()) }
        #endif
    }

    /// Why the vault store couldn't be opened at launch, if it couldn't.
    /// Without it nothing can sync or be saved, so ``ContentView`` shows the
    /// reason in place of sign-in.
    enum StoreFailure { case newerVersion, unreadable }
    let storeFailure: StoreFailure?
    private let keychain: any KeychainClient

    /// A model to use in place of this one if its store can be opened after
    /// all, else nil. iOS can start the app after a restart but before the
    /// first unlock, when the store is still protected. Everything else read
    /// at launch may have been unavailable too, so this starts over.
    func reopeningStore() -> AppModel? {
        guard storeFailure == .unreadable, let store = try? configuration.makeStore() else { return nil }
        return AppModel(configuration: configuration, store: store, keychain: keychain)
    }

    /// The app's live model, for App Intents (which run in this process but
    /// outside the SwiftUI tree). Weak: the `App` owns the model; tests and
    /// previews that make their own instances just replace the pointer.
    private(set) static weak var shared: AppModel?

    var isUnlocked: Bool {
        if case .unlocked = state { return true }
        return false
    }

    // MARK: Online sign-in

    func signIn(
        server: ServerChoice,
        selfHostedURL: String,
        email: String,
        masterPassword: String,
        twoFactorCode: String? = nil,
        twoFactorProvider: Int? = nil,
        rememberTwoFactor: Bool = false,
        newDeviceOtp: String? = nil
    ) async {
        let recoveryAttempt = rotationRecoveryAttempt
        await runAuthentication { authorization in
            await self.sessionService.signIn(
                server: server, selfHostedURL: selfHostedURL, email: email,
                masterPassword: masterPassword, twoFactorCode: twoFactorCode,
                twoFactorProvider: twoFactorProvider, rememberTwoFactor: rememberTwoFactor,
                newDeviceOtp: newDeviceOtp, deviceIdentifier: self.deviceIdentifier(),
                authorization: authorization, recovering: recoveryAttempt
            )
        }
    }

    /// Own the actual request task and a separate authentication authorization.
    /// A new attempt supersedes the old one even when the visible state has not
    /// changed. State transitions revoke before any queued callback can apply.
    private func runAuthentication(
        _ operation: @escaping @MainActor (SessionAuthorization) async -> SessionService.SignInOutcome
    ) async {
        cancelAuthentication()
        let authorization = SessionAuthorization()
        authenticationAttempt = authorization
        authError = nil
        isWorking = true
        let work = Task {
            let outcome = await operation(authorization)
            await self.applySignInOutcome(outcome, authorization: authorization)
        }
        authenticationWork = work
        defer {
            authorization.revoke()
            if authenticationAttempt === authorization {
                authenticationAttempt = nil
                authenticationWork = nil
                isWorking = false
            }
        }
        await withTaskCancellationHandler {
            await work.value
        } onCancel: { work.cancel() }
    }

    private func cancelAuthentication() {
        if authenticationAttempt != nil { isWorking = false }
        authenticationAttempt?.revoke()
        authenticationAttempt = nil
        authenticationWork?.cancel()
        authenticationWork = nil
    }

    /// Applies a ``SessionService/SignInOutcome`` to the published state — the
    /// shared tail of every online sign-in (password, second-factor, and SSO).
    private func applySignInOutcome(_ outcome: SessionService.SignInOutcome, authorization: SessionAuthorization) async {
        guard authenticationAttempt === authorization, authorization.isActive, !Task.isCancelled else {
            if case .unlocked(let session) = outcome { session.authorization.revoke() }
            return
        }
        // This attempt is committed before its unlocked-state transition. Its
        // session has a fresh authorization, independent of the login request.
        authenticationAttempt = nil
        authenticationWork = nil
        isWorking = false
        switch outcome {
        case .unlocked(let session):
            needsTwoFactor = false
            needsNewDeviceVerification = false
            availableTwoFactorProviders = []
            securityKeyChallenge = nil
            isAddingAccount = false
            if let profileId = session.profileId {
                configuration.setActiveProfileId(profileId)
            }
            state = .unlocked(session)
            // Refresh the enrollment flags for *this* account before deciding
            // whether to offer quick-unlock.
            refreshUnlockMethodFlags()
            updateQuickUnlockOffer()
            // Edits queued offline before this login: push them now (the
            // refresh drains before it syncs).
            if pendingWriteCount > 0 {
                Task { await refresh() }
            }
            #if DEBUG
            // Headless-test hooks; they mutate the signed-in account (PIN
            // enrollment, item creation), so they additionally require the
            // debug server override — they can never fire against an
            // account someone signed into by hand. Stripped from Release.
            if ProcessInfo.processInfo.environment["IWARDEN_DEBUG_SERVER_URL"] != nil {
                if let debugPin = ProcessInfo.processInfo.environment["IWARDEN_DEBUG_ENABLE_PIN"] {
                    _ = setPin(debugPin)
                }
                if let debugItemName = ProcessInfo.processInfo.environment["IWARDEN_DEBUG_CREATE_ITEM"] {
                    var draft = ItemDraft()
                    draft.name = debugItemName
                    draft.username = "debug-user"
                    draft.password = "debug password"
                    draft.primaryURI = "https://debug.iwarden.test"
                    draft.favorite = true
                    _ = await createItem(draft)
                }
            }
            #endif
        case let .twoFactorRequired(providers, securityKey, codeRejected):
            availableTwoFactorProviders = providers
            securityKeyChallenge = securityKey
            if !availableTwoFactorMethods.isEmpty {
                authError = codeRejected
                    ? "That verification code didn't work. Enter a fresh one."
                    : nil
                needsTwoFactor = true
            } else {
                authError = "This account requires a two-step login method iWarden doesn't support yet."
            }
        case let .newDeviceVerificationRequired(message, codeRejected):
            // Wrong code resubmitted vs. first challenge.
            authError = codeRejected
                ? "That code didn't work. Check your email for a new one."
                : (message ?? "Check your email for a verification code to confirm this device.")
            needsNewDeviceVerification = true
        case .captchaRequired:
            authError = "This login requires a CAPTCHA, which iWarden can't show yet. Log in on the web once to approve this account, or use an API key."
        case .failed(let error):
            authError = Self.describe(error)
        case .cancelled:
            break
        }
    }

    /// Signs in via SSO (OIDC authorization-code + PKCE): prepares the request,
    /// runs the browser ceremony, validates `state` and extracts the code, then
    /// completes the token exchange and master-password decrypt. A user cancel
    /// is silent; other failures surface. The master password is still required
    /// to decrypt the vault (Vaultwarden's default SSO keeps it — SSO only
    /// replaces authentication).
    func signInWithSSO(
        server: ServerChoice,
        selfHostedURL: String,
        email: String,
        masterPassword: String,
        ssoIdentifier: String = ""
    ) async {
        await runAuthentication { authorization in
            do {
                let request = try self.sessionService.ssoRequest(
                    server: server, selfHostedURL: selfHostedURL, ssoIdentifier: ssoIdentifier
                )
                let callback = try await self.ssoAuthentication(request.authorizeURL)
                try authorization.check()
                let code = try SSOCallback.authorizationCode(from: callback, expectedState: request.context.state)
                return await self.sessionService.signInWithSSO(
                    server: server, selfHostedURL: selfHostedURL, email: email,
                    masterPassword: masterPassword, authorizationCode: code,
                    codeVerifier: request.context.pkce.verifier,
                    deviceIdentifier: self.deviceIdentifier(), authorization: authorization
                )
            } catch SSOWebAuthenticator.Failure.canceled {
                return .cancelled
            } catch is CancellationError {
                return .cancelled
            } catch {
                return .failed(error)
            }
        }
    }

    /// Whether the "Create Account" sheet is presented.
    var isCreatingAccount = false

    /// Registers a new account, then signs into it. Errors (email taken, weak
    /// password rejected by the server, signups disabled, or a cloud captcha)
    /// surface on the create sheet via `authError`. On success the auto sign-in
    /// flips `state` to `.unlocked` and the sheet + sign-in screen are torn down.
    func createAccount(
        server: ServerChoice,
        selfHostedURL: String,
        email: String,
        masterPassword: String,
        hint: String?,
        name: String?
    ) async {
        authError = nil
        isWorking = true
        do {
            try await sessionService.createAccount(
                server: server, selfHostedURL: selfHostedURL,
                email: email, masterPassword: masterPassword, hint: hint, name: name
            )
        } catch {
            isWorking = false
            authError = Self.describe(error)
            return
        }
        isWorking = false
        isCreatingAccount = false
        // Sign straight into the account we just created.
        await signIn(server: server, selfHostedURL: selfHostedURL, email: email, masterPassword: masterPassword)
    }

    /// The challenge's providers narrowed to the methods iWarden can collect,
    /// in preference order (authenticator first). The FIDO2 Security Key method
    /// is only offered when its assertion challenge parsed — without it the
    /// native prompt can't run.
    var availableTwoFactorMethods: [TwoFactorMethod] {
        TwoFactorMethod.allCases.filter { method in
            guard availableTwoFactorProviders.contains(method.rawValue) else { return false }
            if method == .securityKey { return securityKeyChallenge != nil }
            return true
        }
    }

    /// Asks the server to email a login verification code (email 2FA).
    func requestTwoFactorEmailCode(
        server: ServerChoice,
        selfHostedURL: String,
        email: String,
        masterPassword: String
    ) async {
        authError = nil
        isWorking = true
        defer { isWorking = false }
        do {
            try await sessionService.requestTwoFactorEmailCode(
                server: server,
                selfHostedURL: selfHostedURL,
                email: email,
                masterPassword: masterPassword,
                deviceIdentifier: deviceIdentifier(), recovering: rotationRecoveryAccount
            )
        } catch {
            authError = Self.describe(error)
        }
    }

    /// Back out of a pending second-factor or device-verification challenge.
    func cancelTwoFactor() {
        cancelAuthentication()
        needsTwoFactor = false
        needsNewDeviceVerification = false
        availableTwoFactorProviders = []
        securityKeyChallenge = nil
        authError = nil
    }

    /// Completes a FIDO2 security-key second factor (provider 7): runs the
    /// native WebAuthn assertion over the server's challenge, then submits the
    /// resulting token. A user cancel is silent; other failures surface.
    func authenticateWithSecurityKey(
        server: ServerChoice,
        selfHostedURL: String,
        email: String,
        masterPassword: String,
        rememberTwoFactor: Bool
    ) async {
        guard let challenge = securityKeyChallenge else { return }
        authError = nil
        isWorking = true
        let token: String
        do {
            let assertion = try await SecurityKeyAuthenticator().assert(challenge: challenge)
            token = assertion.twoFactorToken()
        } catch SecurityKeyAuthenticator.Failure.canceled {
            isWorking = false
            return
        } catch {
            isWorking = false
            authError = "Couldn't read your security key. Make sure it's inserted and try again."
            return
        }
        isWorking = false
        await signIn(
            server: server,
            selfHostedURL: selfHostedURL,
            email: email,
            masterPassword: masterPassword,
            twoFactorCode: token,
            twoFactorProvider: TwoFactorMethod.securityKey.rawValue,
            rememberTwoFactor: rememberTwoFactor
        )
    }

    // MARK: Unlock (master password, PIN, biometrics)

    func unlock(masterPassword: String) async {
        guard case .locked(let account) = state else { return }
        let revision = stateRevision
        unlockError = nil
        isWorking = true
        defer { isWorking = false }
        do {
            let session = try await unlockService.unlock(masterPassword: masterPassword, account: account)
            finishUnlock(account: account, session: session, expectedRevision: revision)
        } catch CryptoError.macValidationFailed {
            guard stateRevision == revision else { return }
            unlockError = "Invalid master password."
        } catch {
            guard stateRevision == revision else { return }
            unlockError = Self.describe(error)
        }
    }

    func unlockWithPin(_ pin: String) async {
        guard case .locked(let account) = state else { return }
        let revision = stateRevision
        unlockError = nil
        isWorking = true
        defer { isWorking = false }
        do {
            let session = try await unlockService.unlockWithPin(pin, account: account)
            finishUnlock(account: account, session: session, expectedRevision: revision)
        } catch WardenSecurityError.invalidPin {
            guard stateRevision == revision else { return }
            let remaining = unlockService.remainingPinAttempts(profileId: account.profileId)
            unlockError = remaining > 0
                ? "Invalid PIN. \(remaining) attempt\(remaining == 1 ? "" : "s") remaining."
                : "Invalid PIN."
        } catch WardenSecurityError.pinLockedOut {
            guard stateRevision == revision else { return }
            // The limiter disabled PIN unlock; reflect that in the UI.
            refreshUnlockMethodFlags()
            unlockError = "Too many incorrect PIN attempts. Unlock with your master password."
        } catch WardenSecurityError.pinUnlockNotEnabled {
            guard stateRevision == revision else { return }
            refreshUnlockMethodFlags()
            unlockError = "PIN unlock isn't set up. Use your master password."
        } catch {
            guard stateRevision == revision else { return }
            unlockError = Self.describe(error)
        }
    }

    func unlockWithBiometrics() async {
        guard case .locked(let account) = state, isBiometricUnlockEnabled else { return }
        let revision = stateRevision
        unlockError = nil
        isWorking = true
        defer { isWorking = false }
        do {
            // nil means the user backed out of the prompt; not an error.
            guard let session = try await unlockService.unlockWithBiometrics(account: account) else { return }
            finishUnlock(account: account, session: session, expectedRevision: revision)
        } catch {
            guard stateRevision == revision else { return }
            unlockError = "\(biometryLabel) unlock failed. Use your master password."
        }
    }

    /// Applies the offline session, then tries to upgrade it to an online
    /// one in the background using the stored refresh token.
    private func finishUnlock(account: LockedAccount, session: VaultSession, expectedRevision: UUID) {
        guard stateRevision == expectedRevision, !Task.isCancelled,
              case .locked(let current) = state, current.profileId == account.profileId else {
            session.authorization.revoke()
            return
        }
        state = .unlocked(session)
        updateQuickUnlockOffer()
        attemptOnlineUpgradeAndDrain(account: account, session: session)
    }

    /// Upgrades a cache-unlocked (offline) session to online via the stored
    /// refresh token, then drains any queued offline edits. A nil result (server
    /// still unreachable) leaves the session offline; safe to call repeatedly.
    private func attemptOnlineUpgradeAndDrain(account: LockedAccount, session: VaultSession) {
        guard onlineUpgradeTask == nil, isCurrent(session.authorization) else { return }
        let id = UUID()
        onlineUpgradeID = id
        onlineUpgradeTask = Task {
            defer {
                if onlineUpgradeID == id { onlineUpgradeTask = nil; onlineUpgradeID = nil }
            }
            let needsBackfill = needsPostMigrationSync(profileId: account.profileId)
            let queued = pendingWriteIDs(profileId: account.profileId)
            let upgraded = await syncService.attemptOnlineUpgrade(
                account: account, session: session, needsFullPull: needsBackfill,
                isStillCurrent: { [weak self] in self?.isCurrent(session.authorization) == true }
            )
            guard !Task.isCancelled, isCurrent(session.authorization) else { return }
            guard let upgraded else {
                // Queued edits may have been sent before the pull failed.
                showDeliveredWrites(from: queued, profileId: account.profileId)
                return
            }
            state = .unlocked(upgraded)
            if needsBackfill { markCacheSchemaSynced(profileId: account.profileId) }
            refreshPendingWriteCount()
            if pendingWriteCount > 0 { await refresh() }
        }
    }

    /// Re-attempt the (otherwise one-shot, at-unlock) online upgrade for a
    /// session that unlocked from cache while the server was unreachable. Without
    /// this, such a session stays offline — `refresh()` no-ops with no client —
    /// so a queued edit would sit until the next unlock even after connectivity
    /// returns. Called on foreground; a no-op when already online.
    private func retryOnlineUpgradeIfOffline() {
        guard case .unlocked(let session) = state, !session.canSync,
              let profileId = session.profileId, let store,
              let stored = try? store.account(profileId: profileId),
              let account = LockedAccount(stored: stored) else { return }
        attemptOnlineUpgradeAndDrain(account: account, session: session)
    }

    // MARK: Post-migration backfill

    /// Kept per account: each one's rows are filled only by its own pull.
    private static func cacheSchemaVersionKey(_ profileId: String) -> String {
        "iWardenCacheSchemaVersion.\(profileId)"
    }

    /// True when this account's cache was last fully synced under a *different* store
    /// schema version — a migration ran and its new columns need a full pull to
    /// backfill in existing rows (a lightweight add leaves them empty until a
    /// sync rewrites the row, and the unchanged-revision fast path would keep
    /// reusing the stale cache). An absent marker (a new account, or the first
    /// unlock since the marker became per account) also counts, forcing one
    /// harmless backfill. Cleared by
    /// ``markCacheSchemaSynced`` after a full pull succeeds.
    private func needsPostMigrationSync(profileId: String) -> Bool {
        preferences.string(forKey: Self.cacheSchemaVersionKey(profileId)) != VaultStore.currentSchemaVersion
    }

    /// Records that this account's cache has been fully synced under the current schema,
    /// so the backfill pull runs once per migration, not on every unlock.
    private func markCacheSchemaSynced(profileId: String) {
        if needsPostMigrationSync(profileId: profileId) {
            preferences.set(VaultStore.currentSchemaVersion, forKey: Self.cacheSchemaVersionKey(profileId))
        }
    }

    // MARK: First-session onboarding

    /// Quick unlock is opt-in: nothing is enrolled silently. The first
    /// unlocked session gets a one-time sheet offering biometrics and PIN.
    private func updateQuickUnlockOffer() {
        guard let profileId = currentProfileId,
              !preferences.bool(forKey: Self.quickUnlockOfferDoneKey(profileId)),
              !isBiometricUnlockEnabled, !isPinUnlockEnabled else { return }
        quickUnlockOfferPending = true
    }

    /// Returns whether the one-time quick-unlock offer should be shown now,
    /// marking it delivered (for this account) either way so it never reappears.
    func consumeQuickUnlockOffer() -> Bool {
        guard quickUnlockOfferPending else { return false }
        quickUnlockOfferPending = false
        if let profileId = currentProfileId {
            preferences.set(true, forKey: Self.quickUnlockOfferDoneKey(profileId))
        }
        return true
    }

    /// Whether the current session is the seeded demo vault.
    var isDemoActive: Bool {
        if case .unlocked(let session) = state { return session.isDemo }
        return false
    }

    /// Opens the read-only demo vault (App Review / evaluation). Builds a
    /// fresh in-memory session with no server, token, or on-disk footprint;
    /// the state didSet's publish paths all no-op for a demo session.
    func enterDemoVault() {
        clearUnlockedSurfaceErrors()
        authError = nil
        do {
            state = .unlocked(try DemoVault.makeSession())
        } catch {
            authError = "Could not open the demo vault."
        }
    }

    /// Leaves the demo vault, returning to the sign-in screen. Nothing to
    /// persist or tear down beyond the session itself.
    func exitDemoVault() {
        Clipboard.clearIfPending()
        cancelSessionWork()
        state = .signedOut
    }

    // MARK: Session actions

    /// Sends queued edits, then syncs the vault.
    ///
    /// `onlyIfChanged` is for syncs nobody asked for (returning to the app,
    /// reconnecting): it asks the server whether anything changed and skips the
    /// pull if not.
    func refresh(onlyIfChanged: Bool = false) async {
        guard case .unlocked(let session) = state else { return }
        guard let client = session.client, let accessToken = session.accessToken else {
            // Offline (cache-unlocked with no live client): try to come back
            // online, which drains any queued edits on success. So manual ⌘R
            // doubles as "retry the connection" while offline, and foreground
            // activation recovers a session that unlocked before the server was
            // reachable — without waiting for a relaunch.
            retryOnlineUpgradeIfOffline()
            return
        }
        isWorking = true
        defer { isWorking = false }
        do {
            try await resync(session: session, client: client, accessToken: accessToken, onlyIfChanged: onlyIfChanged)
        } catch is CancellationError {
            return
        } catch {
            guard isCurrent(session.authorization) else { return }
            syncError = Self.describe(error)
        }
    }

    /// Offline pending changes for the active account, for the vault footer.
    private(set) var pendingWriteCount = 0
    private(set) var pendingWriteNeedsReview = false
    private(set) var pendingCipherIDs: Set<String> = []

    func pendingChangesModel() -> PendingChangesModel? {
        guard case .unlocked(let session) = state, let store else { return nil }
        return PendingChangesModel(session: session, store: store, sync: syncService,
            isCurrent: { [weak self] in self?.isCurrent(session.authorization) == true },
            didResolve: { [weak self] in
                guard let self, self.isCurrent(session.authorization) else { return }
                self.refreshSessionFromCache()
                self.syncError = nil
            })
    }

    var signOutWarning: String {
        let base = "Signing out removes this account's cached vault from this device."
            + (knownAccounts.count > 1 ? " Your other accounts stay signed in." : "")
        if keyRotationNeedsRecovery {
            return "This account's key rotation isn't confirmed. Signing out permanently removes this device's copy of the vault and its recovery data. If the rotation stopped partway, that may be your only complete copy. Save an encrypted recovery copy first, and check that your items open in the web vault."
        }
        guard let profile = currentProfileId, let store else { return base }
        guard let writes = try? store.pendingWrites(profileId: profile) else {
            return "Pending changes couldn't be checked. Signing out can permanently remove saved local edits. Keep this account signed in until you can review them."
        }
        let count = writes.count == 1 ? "1 pending local change" : "\(writes.count) pending local changes"
        return writes.isEmpty ? base : "This account has \(count). Signing out permanently removes pending edits, including unconfirmed saves. Review or save an encrypted recovery copy before signing out."
    }

    /// Rebuilds the in-memory session's items from the cache after an offline
    /// write (queued + optimistically applied), and refreshes the pending
    /// count. The offline counterpart of ``resync``.
    private func refreshSessionFromCache() {
        guard case .unlocked(let session) = state,
              let profileId = session.profileId, let store else { return }
        var updated = session
        let ciphers = (try? store.ciphers(profileId: profileId)) ?? []
        updated.allItems = VaultItem.items(fromStored: ciphers, userKey: session.userKey, keyring: session.orgKeyring)
        updated.serverRevisionMs = nil // may show edits the server doesn't have
        state = .unlocked(updated)
        refreshPendingWriteCount()
    }

    private func pendingWriteIDs(profileId: String?) -> Set<String> {
        guard let profileId, let store else { return [] }
        return Set((try? store.pendingWrites(profileId: profileId))?.map(\.writeId) ?? [])
    }

    /// Shows the cache's items if any write in `queued` has since been sent. A
    /// sent create goes by the server's ID, and the pull that would normally
    /// bring it in may fail; until then the item on screen must not keep a
    /// temporary ID that later actions would target. Skipped when nothing was
    /// sent, because retries while offline are frequent.
    private func showDeliveredWrites(from queued: Set<String>, profileId: String?) {
        if queued.isSubset(of: pendingWriteIDs(profileId: profileId)) { refreshPendingWriteCount() }
        else { refreshSessionFromCache() }
    }

    func refreshPendingWriteCount() {
        guard let profileId = currentProfileId, let store else {
            pendingWriteCount = 0
            pendingWriteNeedsReview = false
            pendingCipherIDs = []
            return
        }
        guard let writes = try? store.pendingWrites(profileId: profileId) else {
            pendingWriteNeedsReview = true
            pendingCipherIDs = []
            return
        }
        pendingWriteCount = writes.count
        pendingCipherIDs = Set(writes.map(\.cipherId))
        let unreadable = writes.contains {
            !SyncService.isReadable(operation: PendingWriteOperation(rawValue: $0.operation), payloadJSON: $0.payloadJSON)
        }
        if let attempt = try? store.pendingWriteAttempt(profileId: profileId) {
            pendingWriteNeedsReview = unreadable || !SyncService.isAttemptActive(attempt.attemptId)
        } else { pendingWriteNeedsReview = unreadable }
        startPendingDrainRetryIfNeeded()
    }

    private var pendingDrainRetryTask: Task<Void, Never>?
    private var pendingDrainRetryID: UUID?

    /// While offline edits are queued, quietly retry the drain every few seconds
    /// so they push **promptly** once the server is reachable again — without the
    /// user foregrounding or hitting Sync. The push socket also triggers a resync
    /// on reconnect, but its backoff can be ~a minute (Round 18a A.6 saw the
    /// drain lag ~60–85 s), and in the warm case the session never learns it went
    /// offline, so nothing else notices reconnection. Runs only while the queue
    /// is non-empty; self-terminates when it drains or the vault locks. The retry
    /// is silent (no spinner, no error banner) — it only surfaces on success,
    /// when the footer clears.
    private func startPendingDrainRetryIfNeeded() {
        guard isUnlocked, pendingWriteCount > 0, !pendingWriteNeedsReview, pendingDrainRetryTask == nil else { return }
        let id = UUID()
        pendingDrainRetryID = id
        pendingDrainRetryTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(10))
                guard !Task.isCancelled, let self, case .unlocked = self.state,
                      self.pendingWriteCount > 0, !self.pendingWriteNeedsReview else { break }
                await self.retryDrainQuietly()
            }
            if self?.pendingDrainRetryID == id {
                self?.pendingDrainRetryTask = nil
                self?.pendingDrainRetryID = nil
            }
        }
    }

    /// One silent drain attempt: on a warm session, drain + resync (a failure —
    /// still offline — is swallowed, keeping the queue); on a cold session,
    /// re-attempt the online upgrade. No `isWorking`/`syncError` side effects, so
    /// the periodic retry never flickers the UI while offline.
    private func retryDrainQuietly() async {
        guard case .unlocked(let session) = state else { return }
        if let client = session.client, let accessToken = session.accessToken {
            try? await resync(session: session, client: client, accessToken: accessToken)
        } else {
            retryOnlineUpgradeIfOffline()
        }
    }

    private let syncQueue = SessionWorkQueue()

    private func resync(session: VaultSession, client: WardenClient, accessToken: String,
                        onlyIfChanged: Bool = false) async throws {
        try await syncQueue.run(authorization: session.authorization) {
            guard self.isCurrent(session.authorization), case .unlocked(let current) = self.state,
                  let currentClient = current.client, let token = current.accessToken else {
                throw CancellationError()
            }
            // Earlier queued work may have rotated the access token.
            try await self.performResync(session: current, client: currentClient, accessToken: token,
                                         onlyIfChanged: onlyIfChanged)
        }
    }

    private func cancelSessionWork() {
        if accountSecurityActionID != nil {
            accountSecurityActionID = nil
            isWorking = false
        }
        syncQueue.cancelAll()
        onlineUpgradeTask?.cancel()
        onlineUpgradeTask = nil
        onlineUpgradeID = nil
        pendingDrainRetryTask?.cancel()
        pendingDrainRetryTask = nil
        pendingDrainRetryID = nil
        cancelPendingPushSync()
    }

    private func performResync(session: VaultSession, client: WardenClient, accessToken: String,
                               onlyIfChanged: Bool) async throws {
        try session.authorization.check()
        guard isCurrent(session.authorization) else { throw CancellationError() }
        // Push any queued offline writes first, so the sync that follows
        // reflects them (docs/design/OFFLINE_EDITING.md phase D). With an
        // empty queue this is a no-op.
        try await drainBeforePull(session: session, client: client, accessToken: accessToken)
        try session.authorization.check()
        do {
            guard let updated = try await pull(session: session, client: client, accessToken: accessToken,
                                               onlyIfChanged: onlyIfChanged) else { return }
            guard isCurrent(session.authorization) else { throw CancellationError() }
            state = .unlocked(updated)
        } catch WardenAPIError.httpFailure(401, _) {
            // The access token expired mid-session. Refresh it once via the
            // stored refresh token and retry, rather than forcing a re-login
            // (Round 14 observation). Only a dead/rejected refresh token
            // surfaces "session expired".
            guard let refreshed = await refreshAccessToken(for: session),
                  let newToken = refreshed.accessToken, let newClient = refreshed.client else {
                throw WardenAPIError.httpFailure(statusCode: 401, message: nil)
            }
            // The pre-refresh drain would have failed on the stale token too;
            // retry it with the fresh one before the sync.
            try await drainBeforePull(session: refreshed, client: newClient, accessToken: newToken)
            guard let updated = try await pull(session: refreshed, client: newClient, accessToken: newToken,
                                               onlyIfChanged: onlyIfChanged) else { return }
            guard isCurrent(session.authorization) else { throw CancellationError() }
            state = .unlocked(updated)
        }
        // A full pull just rewrote the cache under the current schema, so any
        // post-migration column backfill is now done.
        if let profileId = session.profileId { markCacheSchemaSynced(profileId: profileId) }
    }

    /// The updated session, or nil when `onlyIfChanged` found nothing new.
    private func pull(session: VaultSession, client: WardenClient, accessToken: String,
                      onlyIfChanged: Bool) async throws -> VaultSession? {
        // The drain before this may have put unsent or rejected edits on
        // screen, so judge the session showing now, not the one passed in.
        // Unsent edits and a cache from an older schema always need a pull.
        guard onlyIfChanged, let profileId = session.profileId, case .unlocked(let current) = state,
              current.serverRevisionMs != nil, pendingWriteIDs(profileId: profileId).isEmpty,
              !needsPostMigrationSync(profileId: profileId) else {
            return try await syncService.resync(session: session, client: client, accessToken: accessToken)
        }
        return try await syncService.resyncIfChanged(session: current, client: client, accessToken: accessToken)
    }

    private func drainBeforePull(session: VaultSession, client: WardenClient, accessToken: String) async throws {
        let queued = pendingWriteIDs(profileId: session.profileId)
        do {
            if try await syncService.drainPendingWrites(session: session, client: client, accessToken: accessToken),
               isCurrent(session.authorization) {
                showDeliveredWrites(from: queued, profileId: session.profileId)
            }
        } catch is SyncService.PendingWriteFailure {
            try session.authorization.check()
            guard isCurrent(session.authorization) else { throw CancellationError() }
            showDeliveredWrites(from: queued, profileId: session.profileId)
            // The persistent review status explains retained edits. A safe pull
            // must not present another modal "Sync Failed" on each unlock.
            // Pulling server state is safe. It must not resend the uncertain
            // mutation; the store continues overlaying all retained edits.
        }
    }

    /// Exchanges the stored refresh token for a fresh access token and applies
    /// it to the current in-memory session (persisting a rotated refresh token).
    /// Returns the updated session, or nil when the refresh token is
    /// missing/expired/rejected — in which case the caller falls back to
    /// surfacing "session expired". Refreshes the socket's token too.
    private func refreshAccessToken(for session: VaultSession) async -> VaultSession? {
        guard let client = session.client, let store, let account = session.accountContext else { return nil }
        do {
            try session.validateBoundAccount(in: store)
            let token = try await AccountSessionRefresher(store: store, tokens: tokenVault,
                makeClient: { _ in client }).refresh(account: account, authorization: session.authorization)
            try session.validateBoundAccount(in: store)
            guard isCurrent(session.authorization), case .unlocked(let current) = state else { return nil }
            var updated = current
            updated.accessToken = token.accessToken
            state = .unlocked(updated)
            return updated
        } catch {
            // The shared coordinator conditionally removes only its rejected
            // predecessor; a stale caller must never delete a newer login.
            return nil
        }
    }

    // MARK: Vault writes

    func createItem(_ draft: ItemDraft) async -> Bool {
        await writeItem(draft: draft, original: nil)
    }

    /// Creates a new item owned by an organization from the start, filed into
    /// `collectionIds`. Same validation/resync path as an ordinary create.
    func createItem(
        _ draft: ItemDraft, inOrganization organizationId: String, collectionIds: [String]
    ) async -> Bool {
        await writeItem(draft: draft, original: nil, orgTarget: (organizationId, collectionIds))
    }

    /// Moves an existing personal item into an organization (a one-way
    /// ownership transfer). Failures surface on the vault screen.
    func shareItem(
        _ item: VaultItem, toOrganization organizationId: String, collectionIds: [String]
    ) async -> Bool {
        guard case .unlocked(let session) = state,
              let client = session.client, let accessToken = session.accessToken else { return false }
        syncError = nil
        isWorking = true
        defer { isWorking = false }
        do {
            try await vaultService.shareItemToOrganization(
                item, organizationId: organizationId, collectionIds: collectionIds, session: session
            )
            try await resync(session: session, client: client, accessToken: accessToken)
            return true
        } catch {
            syncError = Self.describe(error)
            return false
        }
    }

    func updateItem(_ item: VaultItem, draft: ItemDraft) async -> Bool {
        await writeItem(draft: draft, original: item)
    }

    /// Reassigns an item to a folder (nil = No Folder), reusing the standard
    /// write path. Used by drag-and-drop; a no-op when already there. Failures
    /// surface on the vault screen.
    func moveItem(_ item: VaultItem, toFolder folderId: String?) async {
        guard !isDemoActive else { return }
        guard case .unlocked(let session) = state, item.folderId != folderId else { return }
        var draft = ItemDraft.from(item, session: session)
        draft.folderId = folderId
        _ = await writeItem(draft: draft, original: item, errorChannel: \.syncError)
    }

    /// Flips an item's favorite flag, reusing the standard write path (which
    /// preserves the item's other fields). Failures surface on the vault
    /// screen, not the (closed) editor.
    func toggleFavorite(_ item: VaultItem) async {
        guard !isDemoActive else { return }
        guard case .unlocked(let session) = state else { return }
        var draft = ItemDraft.from(item, session: session)
        draft.favorite.toggle()
        _ = await writeItem(draft: draft, original: item, errorChannel: \.syncError)
    }

    /// Restores a password from the item's history as its current password,
    /// via the standard write path. Because the password changes, the write
    /// pushes the *outgoing* current password onto the history (capped at 5),
    /// so a restore is itself reversible. Failures surface on the vault
    /// screen. `password` is the already-decrypted historical value.
    func restorePassword(_ item: VaultItem, to password: String) async -> Bool {
        guard case .unlocked(let session) = state else { return false }
        var draft = ItemDraft.from(item, session: session)
        draft.password = password
        return await writeItem(draft: draft, original: item, errorChannel: \.syncError)
    }

    private func writeItem(
        draft: ItemDraft,
        original: VaultItem?,
        orgTarget: (organizationId: String, collectionIds: [String])? = nil,
        errorChannel: ReferenceWritableKeyPath<AppModel, String?> = \.editorError
    ) async -> Bool {
        guard case .unlocked(let session) = state else { return false }
        if session.isDemo {
            self[keyPath: errorChannel] = "The demo vault is read-only."
            return false
        }
        let name = draft.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else {
            self[keyPath: errorChannel] = "A name is required."
            return false
        }
        self[keyPath: errorChannel] = nil
        isWorking = true
        defer { isWorking = false }
        do {
            let outcome: VaultService.WriteOutcome
            if let original {
                outcome = try await vaultService.updateItem(original, draft: draft, name: name, session: session)
            } else if let orgTarget {
                // Org creates are online-only (no offline queue for org items).
                try await vaultService.createItemInOrganization(
                    draft: draft, name: name, organizationId: orgTarget.organizationId,
                    collectionIds: orgTarget.collectionIds, session: session
                )
                outcome = .sent
            } else {
                outcome = try await vaultService.createItem(draft: draft, name: name, session: session)
            }
            // Drive refresh on what actually happened, not on canSync: a write
            // may have queued because the server went unreachable mid-session,
            // in which case an online resync would fail and mask the queued edit.
            if case .sent = outcome, let client = session.client, let accessToken = session.accessToken {
                try await resync(session: session, client: client, accessToken: accessToken)
            } else {
                // Queued and applied to the cache; rebuild the session from it.
                refreshSessionFromCache()
            }
            return true
        } catch SyncService.PendingWriteFailure.uncertain {
            guard isCurrent(session.authorization) else { return false }
            refreshSessionFromCache()
            syncError = Self.describe(SyncService.PendingWriteFailure.uncertain)
            // The edit is saved locally. Close the editor rather than invite
            // another create from repeated Save clicks.
            return true
        } catch {
            self[keyPath: errorChannel] = Self.describe(error)
            return false
        }
    }

    /// Merges a group of duplicate logins into one. The most-recently-updated
    /// item is kept as the primary (its name/username/password win); the others
    /// have their URIs, custom fields, tags, and any notes/TOTP the primary
    /// lacks folded in, then are moved to the trash (recoverable). Returns
    /// whether the merge succeeded.
    @discardableResult
    func mergeDuplicates(_ itemIds: [String]) async -> Bool {
        guard case .unlocked(let session) = state,
              let client = session.client, let accessToken = session.accessToken else { return false }
        let items = itemIds.compactMap { id in session.items.first { $0.id == id } }
        guard items.count >= 2 else { return false }
        // Primary = most recently updated, so the freshest data is kept.
        let primary = items.max { ($0.revisionDate ?? "") < ($1.revisionDate ?? "") } ?? items[0]
        let others = items.filter { $0.id != primary.id }
        syncError = nil
        isWorking = true
        defer { isWorking = false }
        do {
            var draft = ItemDraft.from(primary, session: session)
            for other in others {
                draft = ItemDraft.merged(draft, absorbing: ItemDraft.from(other, session: session))
            }
            let outcome = try await vaultService.updateItem(primary, draft: draft, name: draft.name, session: session)
            // Trashing a personal copy would queue behind the merged login, but
            // an organization copy is trashed at once. Keep them all until the
            // server has the merged login.
            if outcome == .queued, others.contains(where: \.isOrgItem) {
                refreshSessionFromCache()
                syncError = "The merged login is saved on this device and hasn't synced yet, so the duplicates were kept. Merge them again after it syncs."
                return false
            }
            for other in others {
                try await vaultService.deleteItem(other, session: session)
            }
            try await resync(session: session, client: client, accessToken: accessToken)
            return true
        } catch {
            syncError = Self.describe(error)
            return false
        }
    }

    /// Moves an organization item into the personal vault ("unshare"). The
    /// server forbids clearing `organizationId` on an existing cipher, so this
    /// re-creates the item under the user key as a *new* personal cipher and
    /// trashes the org copy (recoverable). Attachments do not transfer, and the
    /// caller warns about that. Requires write access to the org item.
    @discardableResult
    func moveToPersonalVault(_ item: VaultItem) async -> Bool {
        guard case .unlocked(let session) = state,
              let client = session.client, let accessToken = session.accessToken,
              item.isOrgItem, session.canEdit(item) else { return false }
        syncError = nil
        isWorking = true
        defer { isWorking = false }
        do {
            try await vaultService.copyToPersonalVault(item, session: session)
            try await vaultService.deleteItem(item, session: session)
            try await resync(session: session, client: client, accessToken: accessToken)
            return true
        } catch {
            syncError = Self.describe(error)
            return false
        }
    }

    /// Archives or restores an item (hidden from the main vault + AutoFill
    /// without trashing it). Failures surface on the vault screen.
    func setArchived(_ item: VaultItem, archived: Bool) async {
        guard !isDemoActive else { return }
        guard case .unlocked(let session) = state,
              let client = session.client, let accessToken = session.accessToken else { return }
        syncError = nil
        isWorking = true
        defer { isWorking = false }
        do {
            if archived {
                try await vaultService.archiveItem(item, session: session)
            } else {
                try await vaultService.unarchiveItem(item, session: session)
            }
            try await resync(session: session, client: client, accessToken: accessToken)
        } catch {
            syncError = Self.describe(error)
        }
    }

    /// Moves the item to the server-side trash (recoverable from other
    /// clients until purged there).
    func deleteItem(_ item: VaultItem) async {
        guard case .unlocked(let session) = state else { return }
        guard !session.isDemo else { return }
        syncError = nil
        isWorking = true
        defer { isWorking = false }
        do {
            let outcome = try await vaultService.deleteItem(item, session: session)
            if case .sent = outcome, let client = session.client, let accessToken = session.accessToken {
                try await resync(session: session, client: client, accessToken: accessToken)
            } else {
                refreshSessionFromCache()
            }
        } catch {
            syncError = Self.describe(error)
        }
    }

    /// Restores a trashed item to the active vault (`PUT /ciphers/{id}/restore`
    /// clears its server-side `deletedDate`). Online-only, like Archive — a
    /// server endpoint with no request body to queue. Failures surface on the
    /// vault screen.
    func restoreItem(_ item: VaultItem) async {
        guard !isDemoActive else { return }
        guard case .unlocked(let session) = state,
              let client = session.client, let accessToken = session.accessToken else { return }
        syncError = nil
        isWorking = true
        defer { isWorking = false }
        do {
            try await vaultService.withOnlineMutation(session: session) { client, token, _ in
                try await client.restoreCipher(id: item.id, accessToken: token)
            }
            try await resync(session: session, client: client, accessToken: accessToken)
        } catch {
            syncError = Self.describe(error)
        }
    }

    /// Permanently deletes a trashed item on the server (`DELETE /ciphers/{id}`).
    /// Unrecoverable — the UI confirms first. Online-only, like restore.
    func deleteItemPermanently(_ item: VaultItem) async {
        guard !isDemoActive else { return }
        guard case .unlocked(let session) = state,
              let client = session.client, let accessToken = session.accessToken else { return }
        syncError = nil
        isWorking = true
        defer { isWorking = false }
        do {
            try await vaultService.withOnlineMutation(session: session) { client, token, _ in
                try await client.permanentlyDeleteCipher(id: item.id, accessToken: token)
            }
            try await resync(session: session, client: client, accessToken: accessToken)
        } catch {
            syncError = Self.describe(error)
        }
    }

    /// Removes one passkey from a login and resyncs. The login's other data is
    /// preserved (standard write path with the passkey filtered out).
    func deletePasskey(_ passkey: Fido2Credential, from item: VaultItem) async {
        guard case .unlocked(let session) = state,
              let client = session.client, let accessToken = session.accessToken else { return }
        syncError = nil
        isWorking = true
        defer { isWorking = false }
        do {
            try await vaultService.deletePasskey(passkey, from: item, session: session)
            try await resync(session: session, client: client, accessToken: accessToken)
        } catch {
            syncError = Self.describe(error)
        }
    }

    // MARK: Attachments

    /// Encrypts and uploads a file to an item, then resyncs so the new
    /// attachment appears. Errors surface on the vault screen.
    func addAttachment(to item: VaultItem, fileName: String, data: Data) async {
        guard case .unlocked(let session) = state,
              let client = session.client, let accessToken = session.accessToken else { return }
        guard let contentKey = session.contentKey(for: item) else {
            syncError = Self.describe(AppError.organizationKeyUnavailable)
            return
        }
        syncError = nil
        isWorking = true
        defer { isWorking = false }
        do {
            try await vaultService.withOnlineMutation(session: session) { client, token, _ in
                _ = try await AttachmentEngine.upload(fileName: fileName, data: data, cipherId: item.id,
                    userKey: contentKey, client: client, accessToken: token, authorization: session.authorization)
            }
            try await resync(session: session, client: client, accessToken: accessToken)
        } catch AttachmentEngine.AttachmentError.fileTooLarge {
            syncError = "That file is larger than the 500 MB attachment limit."
        } catch {
            syncError = Self.describe(error)
        }
    }

    /// Downloads and decrypts an attachment. Returns nil on failure (the
    /// error surfaces on the vault screen).
    func downloadAttachment(_ attachment: Attachment, from item: VaultItem, authorization: SessionAuthorization) async
        -> (fileName: String, data: Data, fileAccess: VaultFileAccess)? {
        guard isCurrent(authorization), case .unlocked(let session) = state,
              let client = session.client, let accessToken = session.accessToken,
              let store, let account = session.accountContext else { return nil }
        syncError = nil
        do {
            try session.validateBoundAccount(in: store)
            let access = try await store.acquireSharedAccountSecurityAccess(timeout: .zero)
            defer { access?.release() }
            try session.validateBoundAccount(in: store)
            guard let contentKey = session.contentKey(for: item) else { throw AppError.organizationKeyUnavailable }
            let result = try await AttachmentEngine.download(
                attachment, cipherId: item.id,
                userKey: contentKey, client: client, accessToken: accessToken, authorization: authorization
            )
            try session.validateBoundAccount(in: store)
            return (result.fileName, result.data, VaultFileAccess(account: account, authorization: authorization, store: store))
        } catch {
            guard isCurrent(authorization), !Task.isCancelled else { return nil }
            syncError = Self.describe(error)
            return nil
        }
    }

    /// Removes an attachment from an item and resyncs.
    func deleteAttachment(_ attachment: Attachment, from item: VaultItem) async {
        guard case .unlocked(let session) = state,
              let client = session.client, let accessToken = session.accessToken else { return }
        syncError = nil
        isWorking = true
        defer { isWorking = false }
        do {
            try await vaultService.withOnlineMutation(session: session) { client, token, _ in
                try await AttachmentEngine.delete(attachment, cipherId: item.id, client: client, accessToken: token)
            }
            try await resync(session: session, client: client, accessToken: accessToken)
        } catch {
            syncError = Self.describe(error)
        }
    }

    // MARK: Custom icons

    /// Reserved attachment name marking an item's custom icon. The leading dot
    /// keeps it out of the ordinary attachments UI. See
    /// `docs/design/CUSTOM_ICONS_SECURITY.md`.
    static let reservedIconFileName = ".iwarden-icon.png"

    /// Sets a custom icon for `item`: downscale + strip metadata, upload as the
    /// reserved attachment (so it syncs), and cache the encrypted PNG for
    /// offline display. Replaces any existing icon.
    func setIcon(for item: VaultItem, imageData: Data) async {
        guard case .unlocked(let session) = state,
              let client = session.client, let accessToken = session.accessToken,
              let contentKey = session.contentKey(for: item) else { return }
        syncError = nil
        isWorking = true
        defer { isWorking = false }
        do {
            let png = try IconProcessing.makeIconPNG(from: imageData)
            // Upload the new icon *before* deleting the old one, so a failed
            // upload never leaves the item with no icon.
            try await vaultService.withOnlineMutation(session: session) { client, token, check in
                let existing = try iconAttachment(for: item, userKey: contentKey)
                let attachmentId = try await AttachmentEngine.upload(fileName: Self.reservedIconFileName, data: png,
                    cipherId: item.id, userKey: contentKey, client: client, accessToken: token,
                    authorization: session.authorization)
                try check()
                if let existing {
                    try? await AttachmentEngine.delete(existing, cipherId: item.id, client: client, accessToken: token)
                    try check()
                }
                if let profileId = session.profileId {
                    let encryptedPNG = try contentKey.encrypt(png).serialized
                    try store?.upsertIcon(profileId: profileId, itemId: item.id, attachmentId: attachmentId, encryptedPNG: encryptedPNG)
                }
            }
            try await resync(session: session, client: client, accessToken: accessToken)
        } catch IconProcessing.IconError.undecodable {
            syncError = "That image couldn't be read."
        } catch IconProcessing.IconError.tooLarge {
            syncError = "That image is too large to use as an icon."
        } catch {
            syncError = Self.describe(error)
        }
    }

    /// Decrypted icon PNG for `item`: the offline cache, else a download that
    /// refills the cache. Nil when the item has no custom icon.
    func iconData(for item: VaultItem) async -> Data? {
        guard case .unlocked(let session) = state, let profileId = session.profileId,
              let contentKey = session.contentKey(for: item) else { return nil }
        if let row = try? store?.icon(profileId: profileId, itemId: item.id),
           let data = try? contentKey.decrypt(EncString(parsing: row.encryptedPNG)) {
            return data
        }
        guard let client = session.client, let accessToken = session.accessToken,
              let attachment = try? iconAttachment(for: item, userKey: contentKey) else { return nil }
        guard let result = try? await AttachmentEngine.download(
            attachment, cipherId: item.id, userKey: contentKey, client: client, accessToken: accessToken
        ) else { return nil }
        if let encrypted = try? contentKey.encrypt(result.data).serialized {
            try? store?.upsertIcon(profileId: profileId, itemId: item.id, attachmentId: attachment.id, encryptedPNG: encrypted)
        }
        return result.data
    }

    /// Removes a custom icon: the reserved attachment and the cache row.
    func removeIcon(for item: VaultItem) async {
        guard case .unlocked(let session) = state,
              let client = session.client, let accessToken = session.accessToken,
              let contentKey = session.contentKey(for: item) else { return }
        syncError = nil
        isWorking = true
        defer { isWorking = false }
        do {
            try await vaultService.withOnlineMutation(session: session) { client, token, check in
                if let attachment = try iconAttachment(for: item, userKey: contentKey) {
                    try await AttachmentEngine.delete(attachment, cipherId: item.id, client: client, accessToken: token)
                    try check()
                }
                if let profileId = session.profileId {
                    try store?.deleteIcon(profileId: profileId, itemId: item.id)
                }
            }
            try await resync(session: session, client: client, accessToken: accessToken)
        } catch {
            syncError = Self.describe(error)
        }
    }

    /// Whether `item` carries a custom icon attachment (for showing set/remove
    /// affordances without a download).
    func hasCustomIcon(_ item: VaultItem) -> Bool {
        guard case .unlocked(let session) = state,
              let contentKey = session.contentKey(for: item) else { return false }
        return (try? iconAttachment(for: item, userKey: contentKey)) != nil
    }

    /// The item's reserved icon attachment, if present (name matched under the
    /// content key).
    private func iconAttachment(for item: VaultItem, userKey: SymmetricCryptoKey) throws -> Attachment? {
        for attachment in item.attachments ?? [] {
            if let name = try? AttachmentEngine.fileName(of: attachment, userKey: userKey),
               name == Self.reservedIconFileName {
                return attachment
            }
        }
        return nil
    }

    // MARK: Folder writes

    func createFolder(named name: String) async -> Bool {
        await performFolderWrite { session in
            try await self.vaultService.createFolder(named: name, session: session)
        }
    }

    func renameFolder(_ folder: VaultFolder, to name: String) async -> Bool {
        await performFolderWrite { session in
            try await self.vaultService.renameFolder(folder, to: name, session: session)
        }
    }

    /// Deletes the folder; its items survive with the folder cleared.
    func deleteFolder(_ folder: VaultFolder) async -> Bool {
        await performFolderWrite { session in
            try await self.vaultService.deleteFolder(folder, session: session)
        }
    }

    private func performFolderWrite(
        _ operation: @MainActor (VaultSession) async throws -> Void
    ) async -> Bool {
        guard case .unlocked(let session) = state,
              let client = session.client, let accessToken = session.accessToken else { return false }
        folderError = nil
        isWorking = true
        defer { isWorking = false }
        do {
            try await operation(session)
            try await resync(session: session, client: client, accessToken: accessToken)
            return true
        } catch {
            folderError = Self.describe(error)
            return false
        }
    }

    // MARK: Lock / sign out

    /// Drops key material and plaintext from memory; the encrypted cache
    /// stays so the vault can be unlocked again.
    func lock() {
        cancelVerificationCodeSetup()
        // The demo vault has no cached account to fall back to; locking it
        // just returns to sign-in.
        if isDemoActive { exitDemoVault(); return }
        clearUnlockedSurfaceErrors()
        // A password copied moments before the lock must not outlive it; the
        // changeCount guard makes this a no-op if the user copied something
        // else since.
        Clipboard.clearIfPending()
        cancelSessionWork()
        let active = currentProfileId ?? configuration.activeProfileId
        let stored = active.flatMap { try? store?.account(profileId: $0) } ?? (try? store?.account()) ?? nil
        if let stored, let locked = LockedAccount(stored: stored) {
            state = .locked(locked)
        } else {
            state = .signedOut
        }
    }

    /// Signs out just the active account (removing its cache/tokens/keys) and
    /// switches to another cached account, or fully signs out if it was the
    /// last one. This is what the UI's "Sign Out" and the timeout log-out use.
    func signOutActiveAccount() {
        if let profileId = currentProfileId {
            removeAccount(profileId: profileId)
        } else {
            signOut()
        }
    }

    /// Removes the cache and credential custody for all accounts.
    func signOut() {
        cancelAuthentication()
        do {
            try withLocalAccountCleanup { store in
                let accounts = try store.accounts().map { (profileId: $0.profileId, email: $0.email) }
                let profileId = currentProfileId
                let email = currentAccountEmail
                try store.clear()
                for account in accounts {
                    removeLocalCustody(profileId: account.profileId, email: account.email)
                }
                if let profileId, !accounts.contains(where: { $0.profileId == profileId }) {
                    removeLocalCustody(profileId: profileId, email: email)
                }
                finishLocalSignOut()
            }
        } catch {
            lock()
            unlockError = Self.describe(error)
        }
    }

    private func withLocalAccountCleanup(_ cleanup: (VaultStore) throws -> Void) throws {
        guard let store else { throw AccountSecurityRequest.Failure.unavailable }
        guard let security = store.accountSecurityLockURL, let delivery = store.pendingDeliveryLockURL else {
            return try cleanup(store) // In-memory stores have no other process.
        }
        do {
            try ProcessFileLock.withLock(at: security, timeout: .zero) {
                try ProcessFileLock.withLock(at: delivery, timeout: .zero) {
                    try cleanup(store)
                }
            }
        } catch ProcessFileLock.Failure.timeout {
            throw AccountSecurityRequest.Failure.busy
        }
    }

    private func removeLocalCustody(profileId: String, email: String?) {
        try? tokenVault.removeRefreshToken(profileId: profileId)
        if let email { try? tokenVault.removeTwoFactorRememberToken(email: email) }
        unlockService.removeAllQuickUnlock(profileId: profileId)
        preferences.removeObject(forKey: Self.quickUnlockOfferDoneKey(profileId))
        preferences.removeObject(forKey: Self.cacheSchemaVersionKey(profileId))
    }

    private func finishLocalSignOut() {
        cancelVerificationCodeSetup()
        cancelSessionWork()
        Clipboard.clearIfPending()
        clearRemovedAccountPresentation()
        configuration.setActiveProfileId(nil)
        quickUnlockOfferPending = false
        isAddingAccount = false
        clearUnlockedSurfaceErrors()
        authError = nil
        unlockError = nil
        state = .signedOut
        refreshUnlockMethodFlags()
    }

    /// A stale error from a previous session must not re-present when the
    /// vault screens next appear (e.g. a sync alert surviving an auto-lock).
    private func clearUnlockedSurfaceErrors() {
        // In-memory drafts must not survive a lock/sign-out (they can hold a
        // plaintext password).
        pendingItemDrafts.removeAll()
        verificationCodeSetupError = nil
        syncError = nil
        editorError = nil
        quickUnlockError = nil
        folderError = nil
    }

    /// The account's Bitwarden fingerprint phrase (five words) for confirming
    /// out of band that another signed-in client holds the same account keys.
    /// Derived from the account's public key and user id — it contains no
    /// secret (the public key is public). Nil while locked or if the key
    /// can't be unwrapped.
    func accountFingerprint() -> [String]? {
        // The ACTIVE account's id — not `.first` — so the phrase is computed
        // for the account whose key we hold (multi-account).
        guard let profileId = currentProfileId,
              let rsa = accountRsaPrivateKey(),
              let spki = try? rsa.publicKeySPKI() else { return nil }
        let phrase = Fingerprint.phrase(userId: profileId, publicKeySPKI: spki)
        return phrase.isEmpty ? nil : phrase
    }

    /// Rotates the account's user key: verifies the entered master password,
    /// generates a new user key, re-encrypts every personal item and the RSA
    /// private key under it, and commits atomically. On success the server
    /// deauthorizes every session, so the app signs out — a fresh sign-in with
    /// the unchanged master password picks up the rotated keys, and quick
    /// unlock is dropped (re-enroll after). Returns nil on success, else a
    /// user-facing error. See `docs/design/KEY_ROTATION.md`.
    func rotateAccountKey(masterPassword: String, request: AccountSecurityRequest) async -> String? {
        guard isCurrentAccountSecurityRequest(request) else { return AccountSecurityRequest.expiredMessage }
        guard accountSecurityActionID == nil else { return "Another account security action is still running." }
        guard case .unlocked(let session) = state,
              let client = session.client, let accessToken = session.accessToken,
              let profileId = session.profileId,
              let store, let account = try? store.account(profileId: profileId),
              let kdf = try? account.kdfConfiguration() else {
            return "The vault is unavailable."
        }
        do { try checkAccountSecurityAction(session: session, request: request, store: store) }
        catch { return Self.describe(error) }
        // Verify the master password by re-deriving and matching the user key.
        guard let masterKey = try? MasterKey.derive(masterPassword: masterPassword, salt: account.derivationSalt, kdf: kdf),
              let protected = try? EncString(parsing: account.protectedUserKey),
              let derived = try? masterKey.decryptUserKey(protected), derived == session.userKey else {
            return "Incorrect master password."
        }
        guard let encryptedPrivateKey = account.encryptedPrivateKey else {
            return "This account has no key to rotate."
        }
        guard let authentication = try? account.authenticationParameters(),
              let authenticationKdf = try? authentication.kdfConfiguration(), authenticationKdf == kdf,
              authentication.derivationSalt(email: session.email) == account.derivationSalt,
              account.derivationSalt == session.email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else {
            return "Key rotation for this account's unlock settings isn't supported yet. Use an official Bitwarden app."
        }
        isWorking = true
        let actionID = UUID()
        accountSecurityActionID = actionID
        defer { finishAccountSecurityAction(actionID) }
        var rotationJournaled = false
        do {
            let access = try await request.acquireExclusiveWriteAccess(store: store) {
                try self.checkAccountSecurityAction(session: session, request: request, store: store)
            }
            defer { access.release() }
            let newUserKey = try SymmetricCryptoKey.generate()
            // Re-wrap the RSA private key under the new user key (same keypair).
            var privateDER = try session.userKey.decrypt(EncString(parsing: encryptedPrivateKey))
            defer { privateDER.zeroize() }
            let newProtectedPrivateKey = try newUserKey.encrypt(privateDER).serialized
            let publicSPKI = try RsaPrivateKey(der: privateDER).publicKeySPKI()

            let kdfType: Int
            let kdfIterations: Int
            var kdfMemory: Int?
            var kdfParallelism: Int?
            switch kdf {
            case .pbkdf2(let iterations):
                kdfType = 0; kdfIterations = Int(iterations)
            case .argon2id(let iterations, let memoryMiB, let parallelism):
                kdfType = 1; kdfIterations = Int(iterations)
                kdfMemory = Int(memoryMiB); kdfParallelism = Int(parallelism)
            }
            let authentication = try account.authenticationParameters()
            let authenticationKey = try authentication.deriveMasterKey(masterPassword: masterPassword, email: session.email)
            let hash = try authenticationKey.serverAuthorizationHash(masterPassword: masterPassword)
            let unlock = KeyRotation.MasterPasswordUnlock(
                kdfType: kdfType, kdfIterations: kdfIterations, kdfMemory: kdfMemory, kdfParallelism: kdfParallelism,
                email: session.email, masterKeyAuthenticationHash: hash,
                masterKeyEncryptedUserKey: try masterKey.encryptUserKey(newUserKey).serialized
            )
            let rawSync = try await client.rawSync(accessToken: accessToken)
            try checkAccountSecurityAction(session: session, request: request, store: store)
            // Validate ownership without discarding unknown fields from the
            // raw payload that the rotation builder must preserve.
            try syncService.validateServerSnapshot(JSONDecoder().decode(SyncResponse.self, from: rawSync), session: session)
            let payload = try KeyRotation.buildPayload(
                rawSync: rawSync, oldUserKey: session.userKey, newUserKey: newUserKey,
                masterPasswordUnlock: unlock, accountPublicKey: publicSPKI.base64EncodedString(),
                userKeyEncryptedAccountPrivateKey: newProtectedPrivateKey,
                oldMasterKeyAuthenticationHash: hash
            )
            // Durable intent precedes the only mutation. The encrypted original
            // snapshot and both key wrappings survive a lost reply/process death;
            // authentication hashes from the payload never persist in plaintext.
            try checkAccountSecurityAction(session: session, request: request, store: store)
            let original = try KeyRotationAccount(account)
            let attemptId = try store.beginKeyRotation(account: original,
                candidateProtectedUserKey: unlock.masterKeyEncryptedUserKey,
                encryptedRecoverySnapshot: session.userKey.encrypt(rawSync).serialized,
                payloadSHA256: Data(SHA256.hash(data: payload)))
            rotationJournaled = true
            try request.check()
            try Task.checkCancellation()
            do {
                try await client.rotateUserAccountKeys(jsonPayload: payload, accessToken: accessToken)
            } catch let WardenAPIError.httpFailure(status, body) where (400..<500).contains(status) && status != 408 {
                try await confirmRotationRefused(client: client, accessToken: accessToken, original: original,
                    originalSync: rawSync, userKey: session.userKey)
                try store.clearRefusedKeyRotation(profileId: profileId, attemptId: attemptId)
                rotationJournaled = false
                let message = Self.rotationRefusedMessage(body: body)
                // The vault may have locked meanwhile, showing the recovery screen.
                if case .locked(let locked) = state, locked.profileId == profileId { unlockError = message }
                return message
            }
            // Even a known success needs durable reconciliation before the old
            // cache/custody can be replaced. Never remove another active account
            // or erase recovery material if the original request was revoked.
            if isCurrent(session.authorization) {
                lock()
                unlockError = "The server accepted key rotation. Check this account online before using its vault again."
            }
            return nil
        } catch {
            if rotationJournaled {
                if isCurrent(session.authorization) {
                    lock()
                    unlockError = KeyRotationRecoveryError.required.localizedDescription
                }
                return KeyRotationRecoveryError.required.localizedDescription
            }
            guard isCurrentAccountSecurityRequest(request), !Task.isCancelled else { return nil }
            return Self.describe(error)
        }
    }

    /// Throws unless a refused rotation provably changed nothing. The refusal
    /// alone isn't proof: a server that saves in steps can stop partway. So a
    /// snapshot read after the answer must have the original keys, and every
    /// original item must still open with them.
    private func confirmRotationRefused(client: WardenClient, accessToken: String, original: KeyRotationAccount,
                                        originalSync: Data, userKey: SymmetricCryptoKey) async throws {
        let (current, rawCurrent) = try await client.syncWithRawData(accessToken: accessToken)
        let before = try JSONDecoder().decode(SyncResponse.self, from: originalSync)
        guard current.profile.id == original.profileId, current.protectedUserKey == original.protectedUserKey,
              current.profile.privateKey == before.profile.privateKey else { throw KeyRotationRecoveryError.required }
        try KeyRotation.validateRecoverySnapshot(original: originalSync, current: rawCurrent, userKey: userKey)
    }

    private static func rotationRefusedMessage(body: String?) -> String {
        struct ServerError: Decodable { let message: String }
        let reason = body.flatMap { try? JSONDecoder().decode(ServerError.self, from: Data($0.utf8)).message }
        return "The server refused to rotate the key, and nothing was changed."
            + (reason.map { " The server said: \"\($0)\"" } ?? "")
    }

    /// Logs out **every** session on the account by rotating the security stamp,
    /// master-password gated. Per-device revocation isn't available on
    /// Vaultwarden, so this is the global "someone may have my session — kill
    /// them all" action. The current session is deauthorized too, so the app
    /// signs out for a fresh sign-in (same as key rotation). Returns nil on
    /// success, else an error message.
    func logOutAllSessions(masterPassword: String, request: AccountSecurityRequest) async -> String? {
        guard isCurrentAccountSecurityRequest(request) else { return AccountSecurityRequest.expiredMessage }
        guard accountSecurityActionID == nil else { return "Another account security action is still running." }
        guard case .unlocked(let session) = state,
              let client = session.client, let accessToken = session.accessToken,
              let profileId = session.profileId,
              let store, let account = try? store.account(profileId: profileId),
              let kdf = try? account.kdfConfiguration() else {
            return "The vault is unavailable."
        }
        do { try checkAccountSecurityAction(session: session, request: request, store: store) }
        catch { return Self.describe(error) }
        // Verify the master password by re-deriving and matching the user key.
        guard let masterKey = try? MasterKey.derive(masterPassword: masterPassword, salt: account.derivationSalt, kdf: kdf),
              let protected = try? EncString(parsing: account.protectedUserKey),
              let derived = try? masterKey.decryptUserKey(protected), derived == session.userKey else {
            return "Incorrect master password."
        }
        isWorking = true
        let actionID = UUID()
        accountSecurityActionID = actionID
        defer { finishAccountSecurityAction(actionID) }
        do {
            let access = try await request.acquireExclusiveWriteAccess(store: store) {
                try self.checkAccountSecurityAction(session: session, request: request, store: store)
            }
            defer { access.release() }
            let authentication = try account.authenticationParameters()
            let authenticationKey = try authentication.deriveMasterKey(masterPassword: masterPassword, email: session.email)
            let hash = try authenticationKey.serverAuthorizationHash(masterPassword: masterPassword)
            try await client.deauthorizeSessions(masterPasswordHash: hash, accessToken: accessToken)
            try checkAccountSecurityAction(session: session, request: request, store: store)
            // Our own session is deauthorized too; sign out for a fresh sign-in.
            return finishServerAccountRemoval(profileId: profileId, store: store)
        } catch {
            guard isCurrentAccountSecurityRequest(request), !Task.isCancelled else { return nil }
            return Self.describe(error)
        }
    }

    /// Permanently deletes the account and its entire vault on the server, then
    /// removes the (now-defunct) local cache and switches to another account if
    /// one remains. Irreversible. Returns an error message on failure, nil on
    /// success. Master-password gated: the password is verified locally before
    /// the server call, so a wrong password never reaches the server.
    func deleteAccount(masterPassword: String, request: AccountSecurityRequest) async -> String? {
        guard isCurrentAccountSecurityRequest(request) else { return AccountSecurityRequest.expiredMessage }
        guard accountSecurityActionID == nil else { return "Another account security action is still running." }
        guard case .unlocked(let session) = state,
              let client = session.client, let accessToken = session.accessToken,
              let profileId = session.profileId,
              let store, let account = try? store.account(profileId: profileId),
              let kdf = try? account.kdfConfiguration() else {
            return "The vault is unavailable."
        }
        do { try checkAccountSecurityAction(session: session, request: request, store: store) }
        catch { return Self.describe(error) }
        // Verify the master password by re-deriving and matching the user key.
        guard let masterKey = try? MasterKey.derive(masterPassword: masterPassword, salt: account.derivationSalt, kdf: kdf),
              let protected = try? EncString(parsing: account.protectedUserKey),
              let derived = try? masterKey.decryptUserKey(protected), derived == session.userKey else {
            return "Incorrect master password."
        }
        isWorking = true
        let actionID = UUID()
        accountSecurityActionID = actionID
        defer { finishAccountSecurityAction(actionID) }
        do {
            let access = try await request.acquireExclusiveWriteAccess(store: store) {
                try self.checkAccountSecurityAction(session: session, request: request, store: store)
            }
            defer { access.release() }
            let authentication = try account.authenticationParameters()
            let authenticationKey = try authentication.deriveMasterKey(masterPassword: masterPassword, email: session.email)
            let hash = try authenticationKey.serverAuthorizationHash(masterPassword: masterPassword)
            try await client.deleteAccount(masterPasswordHash: hash, accessToken: accessToken)
            try checkAccountSecurityAction(session: session, request: request, store: store)
            // The account is gone server-side; drop its local cache and move to
            // another account if one remains (else the sign-in screen).
            return finishServerAccountRemoval(profileId: profileId, store: store)
        } catch {
            guard isCurrentAccountSecurityRequest(request), !Task.isCancelled else { return nil }
            return Self.describe(error)
        }
    }

    func accountSecurityRequest() -> AccountSecurityRequest? {
        guard case .unlocked(let session) = state, isCurrent(session.authorization),
              let store, let account = session.accountContext,
              (try? session.validateBoundAccount(in: store)) != nil else { return nil }
        return AccountSecurityRequest(account: account, sessionAuthorization: session.authorization)
    }

    func isCurrentAccountSecurityRequest(_ request: AccountSecurityRequest?) -> Bool {
        guard let request else { return false }
        return request.isActive && isCurrent(request.sessionAuthorization)
    }

    private func checkAccountSecurityAction(session: VaultSession, request: AccountSecurityRequest, store: VaultStore) throws {
        try request.check()
        guard isCurrentAccountSecurityRequest(request), session.profileId == request.account.profileId,
              let environment = session.client?.environment,
              environment.apiBaseURL == request.account.apiBaseURL,
              environment.identityBaseURL == request.account.identityBaseURL else { throw CancellationError() }
        try request.account.validate(in: store)
    }

    private func finishAccountSecurityAction(_ id: UUID) {
        guard accountSecurityActionID == id else { return }
        accountSecurityActionID = nil
        isWorking = false
    }

    /// The account's RSA private key, reconstructed on demand from the cached
    /// protected key and the session user key. Used for fingerprints and for
    /// unwrapping keys shared to this account (emergency-access recovery).
    func accountRsaPrivateKey() -> RsaPrivateKey? {
        // Must read the ACTIVE account's row: `.first` could be another
        // cached account under multi-account, whose protected private key
        // won't unwrap with this session's user key (fails closed as nil,
        // breaking fingerprints/emergency access for non-first accounts).
        guard case .unlocked(let session) = state, let profileId = session.profileId,
              let account = try? store?.account(profileId: profileId),
              let encrypted = account.encryptedPrivateKey,
              let protected = try? EncString(parsing: encrypted) else { return nil }
        return try? RsaPrivateKey(protectedPrivateKey: protected, userKey: session.userKey)
    }

    func resetEmergencyAccessPassword(grantor: EmergencyAccessGrantor, newPassword: String, session: VaultSession) async throws {
        try await withVaultMutation(session: session) { client, token, check in
            guard let rsa = accountRsaPrivateKey() else { throw AppError.emergencyAccessKeyUnavailable }
            let takeover = try await client.emergencyAccessTakeover(id: grantor.id, accessToken: token)
            try check()
            let grantorKey = try rsa.decryptSharedKey(EncString(parsing: takeover.keyEncrypted))
            let kdf = try KdfConfiguration.validated(
                kdf: takeover.kdf,
                iterations: takeover.kdfIterations,
                memoryMiB: takeover.kdfMemory,
                parallelism: takeover.kdfParallelism
            )
            let masterKey = try MasterKey.derive(masterPassword: newPassword, email: grantor.email, kdf: kdf)
            let protectedKey = try masterKey.encryptUserKey(grantorKey).serialized
            let passwordHash = try masterKey.serverAuthorizationHash(masterPassword: newPassword)
            try check()
            try await client.emergencyAccessSetPassword(
                id: grantor.id, newMasterPasswordHash: passwordHash, key: protectedKey, accessToken: token
            )
        }
    }

    private var currentAccountEmail: String? {
        switch state {
        case .locked(let account): return account.email
        case .unlocked(let session): return session.email
        case .signedOut: return (try? store?.account())?.email
        }
    }

    // MARK: Push notifications

    /// Connects the notifications socket when unlocked + online + foreground,
    /// and disconnects otherwise. Idempotent — called on every state and
    /// foreground transition. The socket is an optimization; on-demand sync
    /// remains the correctness backstop, so a dropped connection is harmless.
    private func refreshPushConnection() {
        guard isForeground, case .unlocked(let session) = state,
              session.canSync, let environment = session.client?.environment else {
            stopPushConnection()
            return
        }
        guard pushConnection == nil else { return } // already connected
        let connection = NotificationsConnection(
            environment: environment,
            tokenProvider: { [weak self] in await self?.currentPushAccessToken(authorization: session.authorization) }
        )
        pushConnection = connection
        let events = connection.events()
        pushTask = Task { [weak self] in
            for await note in events {
                guard let self, self.isCurrent(session.authorization), !Task.isCancelled else { break }
                self.handlePush(note)
            }
        }
    }

    private func stopPushConnection() {
        pushTask?.cancel()
        pushTask = nil
        cancelPendingPushSync()
        if let connection = pushConnection {
            pushConnection = nil
            Task { await connection.stop() }
        }
    }

    private func cancelPendingPushSync() {
        pendingPushSync?.cancel()
        pendingPushSync = nil
        pushReportedChange = false
    }

    /// The access token used for the socket's (re)connects; nil aborts it.
    private func currentPushAccessToken(authorization: SessionAuthorization) -> String? {
        if isCurrent(authorization), case .unlocked(let session) = state { return session.accessToken }
        return nil
    }

    /// Reacts to a server push: a `LogOut` signs out; any change coalesces
    /// (750 ms) into a single resync so a burst of edits pulls once.
    ///
    /// Connecting only checks for changes. A reported change always pulls:
    /// Vaultwarden before 1.38.0 on MySQL or MariaDB keeps its revision date in
    /// whole seconds, so a second change in the same second looks like none.
    func handlePush(_ note: PushNotification) {
        switch note {
        case .logOut(let userId):
            // Scoped to the account whose socket delivered this. `signOut()`
            // wipes *every* account's cache, tokens, quick-unlock enrollment,
            // and queued offline writes — so left unscoped, a hostile
            // self-hosted server used by one account could destroy the local
            // state of an unrelated account on another server. The push is
            // also honoured only when the server's user id matches the
            // connected one, so a shared server can't aim it at a bystander.
            guard case .unlocked(let session) = state, let profileId = session.profileId,
                  userId == nil || userId == profileId else { return }
            removeAccount(profileId: profileId)
        case .connected, .sync:
            guard case .unlocked(let session) = state else { return }
            if case .sync = note { pushReportedChange = true }
            guard pendingPushSync == nil else { return }
            pendingPushSync = Task { [weak self] in
                do { try await Task.sleep(for: .milliseconds(750)) }
                catch { return }
                guard let self, self.isCurrent(session.authorization) else { return }
                let mustPull = self.pushReportedChange
                self.pendingPushSync = nil
                self.pushReportedChange = false
                await self.refresh(onlyIfChanged: !mustPull)
            }
        }
    }

    // MARK: Auto-lock

    /// Applies the configured timeout action — lock, or full log-out — used by
    /// every auto-lock path so the "Log Out" setting takes effect uniformly.
    private func applyTimeout() {
        switch vaultTimeoutAction {
        case .lock: lock()
        case .logOut: signOutActiveAccount()
        }
    }

    /// Enforces the auto-lock deadline *during* an away period rather than
    /// only on return, so the key does not sit in memory past the timeout
    /// while the Mac is screen-locked or asleep. Driven by `MacAutoLock`'s
    /// idle timer, which keeps running while away.
    func enforceAwayTimeoutIfNeeded() {
        guard case .unlocked = state, let backgroundedAt else { return }
        let elapsedSeconds = Double(backgroundedAt.duration(to: .now).components.seconds)
        guard AutoLockPolicy.shouldLock(timeout: vaultTimeout, elapsedSeconds: elapsedSeconds) else { return }
        self.backgroundedAt = nil
        applyTimeout()
    }

    func sceneDidEnterBackground() {
        isForeground = false
        isUserPresent = false
        refreshPushConnection()
        guard case .unlocked = state else { return }
        if vaultTimeout == .immediately {
            // Drop the in-memory key immediately instead of leaving it in RAM
            // while suspended.
            backgroundedAt = nil
            applyTimeout()
        } else {
            // Keep the earliest timestamp: on macOS the away events overlap
            // (lid close locks the screen, sleeps the displays, and sleeps
            // the system), and a later event must not restart the clock.
            backgroundedAt = backgroundedAt ?? ContinuousClock.now
        }
    }

    func sceneDidBecomeActive() {
        isForeground = true
        // Ending the away period is proof of presence (the user unlocked the
        // screen / foregrounded the app) — don't wait for the next idle tick.
        isUserPresent = true
        retryCredentialIdentityPublishIfNeeded()
        refreshPushConnection()
        guard case .unlocked = state, let backgroundedAt else { return }
        self.backgroundedAt = nil
        let elapsedSeconds = Double(backgroundedAt.duration(to: .now).components.seconds)
        if AutoLockPolicy.shouldLock(timeout: vaultTimeout, elapsedSeconds: elapsedSeconds) {
            applyTimeout()
        } else {
            // The push socket was down while backgrounded, so any change pushed
            // in that window was missed. Catch up with one sync on return —
            // the socket (reconnected above) only carries *future* pushes.
            Task { await refresh(onlyIfChanged: true) }
        }
    }

    /// macOS app activation (unhide / bring to front). Unlike iOS, macOS
    /// `scenePhase` doesn't reliably transition to `.active` when the app is
    /// unhidden, so `NSApplication.didBecomeActiveNotification` is the
    /// dependable foreground signal (fed by `MacAutoLock`). Reconnect push and
    /// catch up with one sync so a change made while the app was hidden shows
    /// without a manual Sync (Round 13 A.1). Hiding the app alone never locks —
    /// that's the idle / screen-lock policy's job — so no timeout is applied.
    func appBecameActive() {
        isForeground = true
        // Activation is a user gesture (click / ⌘-tab), so it proves presence
        // immediately rather than waiting for the next idle tick.
        isUserPresent = true
        retryCredentialIdentityPublishIfNeeded()
        refreshPushConnection()
        // Drains + syncs a warm/online session; for an offline (cache-unlocked)
        // session it re-attempts the online upgrade, so queued edits drain once
        // the server is reachable again. No-ops when locked.
        Task { await refresh(onlyIfChanged: true) }
    }

    /// macOS: periodic check of the system-wide idle time, so walking away
    /// without locking the screen still locks the vault. `.immediately`
    /// is driven by the screen-lock/sleep events instead — treating it as
    /// "zero idle seconds" would lock on every tick.
    func systemIdleTick(idleSeconds: Double, now: ContinuousClock.Instant = .now) {
        // Presence is sampled on every tick, locked or not: an idle-lock fires
        // while the user is away (below), and input resuming afterwards is what
        // re-enables the lock screen's biometric auto-prompt. The equality
        // check keeps the steady state from dirtying observation each tick.
        let present = idleSeconds < Self.presenceIdleThreshold
        if present != isUserPresent { isUserPresent = present }
        guard case .unlocked = state, vaultTimeout != .immediately else { return }
        let age = unlockedAt.map { started -> Double in
            let components = started.duration(to: now).components
            return max(0, Double(components.seconds) + Double(components.attoseconds) / 1e18)
        } ?? idleSeconds
        if AutoLockPolicy.shouldLock(timeout: vaultTimeout, elapsedSeconds: min(idleSeconds, age)) {
            applyTimeout()
        }
    }

    // MARK: Quick-unlock configuration

    var biometricsAvailable: Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    /// The device's biometry hardware; fixed for the process lifetime, so
    /// views can derive labels and symbols without string-matching.
    let biometryType: LABiometryType = {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return context.biometryType
    }()

    var biometryLabel: String {
        switch biometryType {
        case .faceID: "Face ID"
        case .touchID: "Touch ID"
        default: "Biometrics"
        }
    }

    func enableBiometricUnlock() {
        guard case .unlocked(let session) = state else { return }
        do {
            try unlockService.enableBiometricUnlock(session: session)
        } catch WardenSecurityError.keychain(let status) {
            // The OSStatus is non-secret and is the difference between a
            // diagnosable report and "it just turns itself off".
            quickUnlockError = "Could not enable \(biometryLabel) unlock (Keychain error \(status))."
        } catch {
            quickUnlockError = "Could not enable \(biometryLabel) unlock."
        }
        refreshUnlockMethodFlags()
    }

    func disableBiometricUnlock() {
        if let profileId = currentProfileId { unlockService.disableBiometricUnlock(profileId: profileId) }
        refreshUnlockMethodFlags()
    }

    @discardableResult
    func setPin(_ pin: String) -> Bool {
        guard case .unlocked(let session) = state else { return false }
        guard pin.count >= 4, pin.allSatisfy(\.isNumber) else {
            quickUnlockError = "The PIN must be at least 4 digits."
            return false
        }
        do {
            try unlockService.enablePinUnlock(session: session, pin: pin)
            refreshUnlockMethodFlags()
            return true
        } catch {
            quickUnlockError = "Could not enable PIN unlock."
            refreshUnlockMethodFlags()
            return false
        }
    }

    func removePin() {
        if let profileId = currentProfileId { unlockService.disablePinUnlock(profileId: profileId) }
        refreshUnlockMethodFlags()
    }

    /// The active account's profile id, resolved from the current state — the
    /// key for its per-account tokens and quick-unlock material.
    var currentProfileId: String? {
        switch state {
        case .unlocked(let session): return session.profileId
        case .locked(let account): return account.profileId
        default: return nil
        }
    }

    // MARK: Multiple accounts

    /// A signed-in account for the switcher (email + id; no secrets).
    struct AccountSummary: Identifiable, Equatable {
        let profileId: String
        let email: String
        let server: String
        var id: String { profileId }
        var menuTitle: String {
            guard let url = URL(string: server), let host = url.host else { return "\(email) · Server unavailable" }
            let port = url.port.map { ":\($0)" } ?? ""
            let path = url.path == "/api" ? "" : url.path
            return "\(email) · \(host)\(port)\(path)"
        }
    }

    /// All accounts cached on this device, for the account switcher.
    var knownAccounts: [AccountSummary] {
        (((try? store?.accounts()) ?? [])
            .map { AccountSummary(profileId: $0.profileId, email: $0.email, server: $0.apiBaseURL) })
            .sorted { $0.email.localizedCaseInsensitiveCompare($1.email) == .orderedAscending }
    }

    /// Switches the active account. The current account is locked (its
    /// in-memory keys dropped) and the target is presented locked, to be
    /// unlocked with its own biometrics/PIN/master password — at most one
    /// account is ever unlocked at a time. A no-op if already active or the
    /// target isn't cached.
    func switchTo(profileId: String) {
        guard profileId != currentProfileId,
              let store, let stored = try? store.account(profileId: profileId),
              let locked = LockedAccount(stored: stored) else { return }
        stopPushConnection()
        clearUnlockedSurfaceErrors()
        configuration.setActiveProfileId(profileId)
        state = .locked(locked)
        isAddingAccount = false
        refreshUnlockMethodFlags()
    }

    /// Presents the sign-in screen to add another account without signing out
    /// the current one.
    func addAccount() {
        cancelVerificationCodeSetup()
        cancelAuthentication()
        rotationRecoveryAttempt = nil
        authError = nil
        isAddingAccount = true
    }

    /// Backs out of adding an account, returning to the active account.
    func cancelAddAccount() {
        let wasRecovery = rotationRecoveryAttempt != nil
        cancelAuthentication()
        rotationRecoveryAttempt = nil
        isAddingAccount = false
        if wasRecovery { lock() }
        if credentialImport.phase == .waitingForUnlock { credentialImport.cancel() }
    }

    /// Removes one account entirely (its cached vault, tokens, and quick-unlock
    /// keys). If it was active, switches to another cached account or signs out.
    func removeAccount(profileId: String) {
        removeAccount(profileId: profileId, discardingKeyRotation: false)
    }

    private func removeAccount(profileId: String, discardingKeyRotation: Bool) {
        do {
            try withLocalAccountCleanup { store in
                try removeAccountWithExclusiveAccess(profileId: profileId, store: store,
                    discardingKeyRotation: discardingKeyRotation)
            }
        } catch {
            if profileId == currentProfileId { lock() }
            unlockError = Self.describe(error)
        }
    }

    /// Both server security actions already hold security and delivery access.
    private func finishServerAccountRemoval(profileId: String, store: VaultStore) -> String? {
        do {
            try removeAccountWithExclusiveAccess(profileId: profileId, store: store)
            return nil
        } catch {
            lock()
            let message = "The server completed the request. iWarden couldn't remove the vault from this device. Try signing out again."
            unlockError = message
            return message
        }
    }

    private func removeAccountWithExclusiveAccess(profileId: String, store: VaultStore,
                                                  discardingKeyRotation: Bool = false) throws {
        let wasActive = profileId == currentProfileId
        let email = try store.account(profileId: profileId)?.email ?? (wasActive ? currentAccountEmail : nil)
        try store.deleteAccount(profileId: profileId, discardingKeyRotation: discardingKeyRotation)
        removeLocalCustody(profileId: profileId, email: email)

        guard wasActive else {
            if configuration.allowsSystemCredentialPublishing {
                Task { try? await identityPublisher.update(store: store, configuration: configuration) }
            }
            return
        }
        if let next = knownAccounts.first,
           let stored = try? store.account(profileId: next.profileId),
           let locked = LockedAccount(stored: stored) {
            clearRemovedAccountPresentation()
            configuration.setActiveProfileId(next.profileId)
            clearUnlockedSurfaceErrors()
            isAddingAccount = false
            state = .locked(locked)
            refreshUnlockMethodFlags()
        } else {
            finishLocalSignOut()
        }
    }

    private func clearRemovedAccountPresentation() {
        // Clear the removed active account's cached presentation before
        // showing another vault. The state transition refreshes AutoFill.
        IconStore.shared.clearAll()
        if configuration.ephemeralStoreDirectory == nil {
            suggestionPublisher.reset()
            publishedFavorites = nil
            FavoritesSnapshot.clear(appGroupIdentifier: Self.widgetAppGroup)
        }
    }

    private func refreshUnlockMethodFlags() {
        // Called on every account/state transition, so refresh the offline
        // pending-changes count alongside the unlock flags.
        refreshPendingWriteCount()
        guard let profileId = currentProfileId else {
            isBiometricUnlockEnabled = false
            isPinUnlockEnabled = false
            return
        }
        isBiometricUnlockEnabled = unlockService.isBiometricUnlockEnabled(profileId: profileId)
        isPinUnlockEnabled = unlockService.isPinUnlockEnabled(profileId: profileId)
    }

    // MARK: QuickType suggestions

    /// Keeps the system's AutoFill suggestion index (the QuickType bar) in
    /// sync with the vault's logins. Only non-secret metadata — domain,
    /// username, and record id — is published; passwords never leave the
    /// app. Suggestions persist while locked so the extension can offer them
    /// and unlock on demand; they are removed on sign-out.
    /// Only successful publications are cached; disabled providers retry
    /// after enablement. Suggestions for other cached vaults are retained.
    private let suggestionPublisher: SuggestionPublisher
    private let identityPublisher: CredentialIdentityPublisher
    private var publishedFavorites: [FavoritesSnapshot.Item]?

    private func updateCredentialIdentities() {
        guard configuration.allowsSystemCredentialPublishing, !isDemoActive, let store else { return }
        switch state {
        case .unlocked(let session):
            guard let account = session.accountContext else { return }
            let configuration = configuration, identityPublisher = identityPublisher
            suggestionPublisher.update(source: .init(account: account, itemsRevision: session.itemsRevision)) { [weak self] in
                guard let self, self.isCurrent(session.authorization),
                      (try? session.validateBoundAccount(in: store)) != nil else { return nil }
                return try? VaultUnlocker(store: store, keychain: configuration.makeKeychain())
                    .suggestions(account: account, userKey: session.userKey)
            } publish: {
                try await identityPublisher.update($0.map { $0.identity }, account: account,
                    store: store, configuration: configuration)
            }
        case .signedOut, .locked:
            if case .signedOut = state { suggestionPublisher.reset() } else { suggestionPublisher.stop() }
            Task { try? await identityPublisher.update(store: store, configuration: configuration) }
        }
    }

    /// Mirrors the favorites launcher widget's sidecar to the current state
    /// (docs/design/WIDGETS_SECURITY.md). Favorite *names* only — the reviewed
    /// scope — written to the App Group so the widget can read them without any
    /// path to keys or ciphertext. Lifecycle matches the AutoFill identity
    /// store above: published while unlocked, kept through lock (the names are
    /// display-redacted by the widget's `.privacySensitive()`), cleared on
    /// sign-out. Only the app writes this file; the widget is read-only.
    private func updateFavoritesWidget() {
        // Same isolation as updateCredentialIdentities: never rewrite the
        // real widget sidecar from an ephemeral capture/demo session.
        if configuration.ephemeralStoreDirectory != nil { return }
        if isDemoActive { return }
        switch state {
        case .unlocked(let session):
            let items = session.items
                .filter(\.favorite)
                .map { FavoritesSnapshot.Item(id: $0.id, name: $0.name) }
            guard items != publishedFavorites else { return }
            publishedFavorites = items
            FavoritesSnapshot.write(FavoritesSnapshot(items: items), appGroupIdentifier: Self.widgetAppGroup)
            WidgetRefresh.reloadAll()
        case .locked:
            break // keep the launcher populated while locked
        case .signedOut:
            guard publishedFavorites != [] else { return }
            publishedFavorites = []
            FavoritesSnapshot.clear(appGroupIdentifier: Self.widgetAppGroup)
            WidgetRefresh.reloadAll()
        }
    }

    /// App Group the favorites widget reads its sidecar from.
    private static let widgetAppGroup = "group.net.1x0.iWarden"

    /// Decodes unpadded base64url to `Data`, for passkey credential/user-handle
    /// ids fed to `ASPasskeyCredentialIdentity`.
    private static func base64URLDecode(_ string: String) -> Data? {
        var normalized = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = normalized.count % 4
        if remainder > 0 { normalized += String(repeating: "=", count: 4 - remainder) }
        return Data(base64Encoded: normalized)
    }

    /// Republishes the AutoFill suggestions if no publish is known to have
    /// landed — the user may have just enabled iWarden as a provider in
    /// system settings, which is invisible to the app except by retrying.
    /// Called on app activation (scenePhase on iOS, MacAutoLock on macOS).
    func retryCredentialIdentityPublishIfNeeded() {
        guard case .unlocked = state else { return }
        suggestionPublisher.retryIfUnpublished()
        updateCredentialIdentities()
    }

    /// In-memory fallback so a run whose Keychain is unavailable still
    /// presents one device id throughout (the email-code request and the
    /// sign-in that follows must look like the same device).
    private var fallbackDeviceIdentifier: String?

    private func deviceIdentifier() -> String {
        if let stored = try? tokenVault.deviceIdentifier() { return stored }
        let fallback = fallbackDeviceIdentifier ?? UUID().uuidString
        fallbackDeviceIdentifier = fallback
        return fallback
    }

    /// This device's identifier, so the devices list can flag "this device".
    var currentDeviceIdentifier: String { deviceIdentifier() }

    // MARK: Item templates

    /// Saves a new-item template capturing `draft`'s structure (no secrets).
    func saveTemplate(named name: String, from draft: ItemDraft) {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        var templates = itemTemplates.filter { $0.name.caseInsensitiveCompare(trimmed) != .orderedSame }
        templates.append(ItemTemplate(name: trimmed, draft: draft))
        templates.sort { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
        itemTemplates = templates
        templateStore.save(templates)
    }

    func deleteTemplate(_ id: String) {
        itemTemplates.removeAll { $0.id == id }
        templateStore.save(itemTemplates)
    }

    /// Fetches the account's registered devices (read-only). Returns nil when
    /// offline; throws are surfaced by the caller.
    func accountDevices() async throws -> [Device]? {
        guard case .unlocked(let session) = state,
              let client = session.client, let accessToken = session.accessToken else { return nil }
        return try await client.devices(accessToken: accessToken)
    }

    /// User-facing error text; never includes credentials or key material.
    static func describe(_ error: Error) -> String {
        switch error {
        case AppError.invalidServerURL:
            return "Enter a valid server address, such as vault.example.com. Connections use https:// (http:// is only allowed for localhost)."
        case WardenAPIError.registrationVerificationRequired:
            return "Check your email and finish creating the account in your server's web vault, then sign in here."
        case WardenAPIError.unsupportedAccountEncryption:
            return "This account uses an encryption format iWarden doesn't support yet. Open it in an official Bitwarden app."
        case WardenAPIError.unsupportedAccountUnlock:
            return "This account requires an unlock method iWarden doesn't support yet. Open it in an official Bitwarden app."
        case SyncService.PendingWriteFailure.unreadable:
            return "An offline edit couldn't be read. Your pending changes are still saved on this device. Keep this device signed in until they're recovered."
        case SyncService.PendingWriteFailure.uncertain:
            return "A save couldn't be confirmed. Your edit is kept on this device and won't be sent again automatically. Review pending changes before retrying or signing out."
        case let error as VaultKeyStore.Failure:
            return error.localizedDescription
        case let error as AccountSecurityRequest.Failure:
            return error.localizedDescription
        case let error as KeyRotationRecoveryError:
            return error.localizedDescription
        case let error as KeyRotation.RotationError:
            return error.localizedDescription
        case VaultStoreError.accountSecurityActionInProgress:
            return "An account security change is in progress. Try again when it finishes."
        case VaultUnlockError.accountChanged:
            return "The account changed while this action was running. Unlock it again before continuing."
        case AppError.organizationKeyUnavailable:
            return "This organization's key isn't available on this device, so the shared item can't be saved. Sync and try again."
        case AppError.unsupportedItemType:
            return "This version of iWarden doesn't support this item type, so it can't change the item without losing data. Edit it in an official Bitwarden app."
        case AppError.attachmentCannotMove:
            return "This item wasn't moved. One of its attachments can't be re-encrypted for the organization. Download the attachment, remove it from the item, then try again."
        case AppError.emergencyAccessKeyUnavailable:
            return "Your key is unavailable."
        case WardenAPIError.insecureKdfParameters:
            return "This server requested unsafe password-security settings, so iWarden stopped to protect your master password. Double-check you're connecting to the right server."
        case WardenAPIError.refreshTokenExpired:
            return "Your session expired. Please sign in again."
        case let WardenAPIError.httpFailure(status, message):
            // A 401 on an authenticated call means the access token expired
            // (its body is often raw server HTML — never surface that). Give a
            // clear recovery instead. Login failures come back as 400.
            if status == 401 {
                return "Your session expired. Sign out and back in to continue."
            }
            // Prefer the server's own message (e.g. captcha, device
            // verification, rate limiting) over a guess; fall back only when
            // it says nothing useful.
            if let message, !message.isEmpty,
               !message.lowercased().contains("invalid_username_or_password") {
                return message
            }
            if status == 400 {
                return "Invalid email address or master password."
            }
            return "The server returned an error (HTTP \(status))."
        case WardenAPIError.decodingFailure:
            return "The server sent an unexpected response. Is this a Bitwarden-compatible server?"
        case SSOWebAuthenticator.Failure.timedOut:
            return "Single sign-on timed out. Please try again."
        case is SSOWebAuthenticator.Failure:
            return "Couldn't complete single sign-on. Please try again."
        case WardenAPIError.ssoAuthorizationFailed:
            return "Your identity provider didn't approve the sign-in."
        case WardenAPIError.ssoStateMismatch:
            return "Single sign-on returned an unexpected response. Please try again."
        case is URLError:
            return "Could not reach the server. Check the address and your connection."
        case CryptoError.macValidationFailed:
            return "Vault data failed its integrity check."
        default:
            return "Something went wrong. Please try again."
        }
    }
}
