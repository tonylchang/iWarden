import Foundation
import LocalAuthentication
import Observation
import WardenCrypto
import WardenSecurity
import WardenVault

/// Drives the share sheet: unlock the shared vault, prefill a login from the
/// shared page, save it online, done. A slimmer sibling of the AutoFill
/// extension's model — sharing is a single linear flow.
@MainActor
@Observable
final class ShareModel {
    enum Phase {
        case loading
        /// No vault has been synced on this device yet.
        case noVault
        case unlock(VaultUnlocker.AccountInfo)
        case form
        case failed(String)
    }

    private(set) var phase: Phase = .loading
    private(set) var isWorking = false
    var errorMessage: String?
    /// PIN unlock reported lockout: the unlock form switches itself to the
    /// master-password field instead of leaving the user on a dead PIN
    /// field (UX-45, mirrored from the AutoFill extension).
    private(set) var pinLockedOut = false

    // Prefilled from the shared page; all editable in the form.
    var name: String
    var urlString: String
    var username = ""
    var password = ""

    /// Retained after unlock to encrypt the new login.
    private var account: VaultAccountContext?
    private let authorization = SessionAuthorization()
    private var userKey: SymmetricCryptoKey?
    private let unlocker: VaultUnlocker?
    private let saver: LoginSaver?
    private let onDone: () -> Void
    private let onCancel: () -> Void

    let biometryLabel: String
    let biometrySystemImage: String

    init(
        configuration: VaultConfiguration,
        pageTitle: String?,
        pageURL: URL?,
        onDone: @escaping () -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.unlocker = try? VaultUnlocker(configuration: configuration)
        self.saver = try? LoginSaver(configuration: configuration)
        self.onDone = onDone
        self.onCancel = onCancel
        self.urlString = pageURL?.absoluteString ?? ""
        // Page title, falling back to the host ("github.com") — the same
        // naming a user would pick by hand.
        self.name = pageTitle ?? pageURL?.host ?? ""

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

    /// Prefills the login name and URL from the shared page once the host has
    /// extracted them (asynchronously, after the UI is already on screen).
    /// Only fills empty fields, so it never clobbers anything typed in the
    /// brief window before extraction completes.
    func applySharedPage(title: String?, url: URL?) {
        if urlString.isEmpty { urlString = url?.absoluteString ?? "" }
        if name.isEmpty { name = title ?? url?.host ?? "" }
    }

    func start() {
        guard let unlocker else {
            phase = .failed("iWarden can't open its data on this device. Open iWarden to see why.")
            return
        }
        do {
            guard let info = try unlocker.accountInfo() else {
                phase = .noVault
                return
            }
            account = info.account
            phase = .unlock(info)
            if info.biometricUnlockAvailable {
                Task { await unlockWithBiometrics() }
            }
        } catch {
            phase = .failed("Could not open the vault.")
        }
    }

    // MARK: Unlock

    func unlockWithBiometrics() async {
        guard let unlocker, authorization.isActive, !isWorking else { return }
        errorMessage = nil
        isWorking = true
        defer { isWorking = false }
        do {
            try authorization.check()
            guard let account else { return }
            try unlocker.validate(account)
            let context = LAContext()
            guard try await context.evaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics,
                localizedReason: "Unlock your vault to save this login"
            ) else { return }
            try authorization.check()
            try unlocker.validate(account)
            didUnlock(try unlocker.userKeyWithBiometrics(context: context, profileId: account.profileId))
        } catch let error as LAError where error.code == .userCancel || error.code == .systemCancel {
            // Stay on the unlock screen.
        } catch {
            errorMessage = "\(biometryLabel) unlock failed. Use your master password."
        }
    }

    func unlockWithPin(_ pin: String) async {
        guard let unlocker, authorization.isActive, !isWorking else { return }
        errorMessage = nil
        isWorking = true
        defer { isWorking = false }
        do {
            guard let account else { return }
            try unlocker.validate(account)
            let profileId = account.profileId
            // The Argon2id PIN unwrap runs genuinely off the main actor via
            // the nonisolated seam, so it never freezes the extension UI.
            let userKey = try await Task.detached(priority: .userInitiated) {
                try unlocker.userKeyFromPin(pin, profileId: profileId)
            }.value
            try authorization.check()
            try unlocker.validate(account)
            didUnlock(userKey)
        } catch WardenSecurityError.invalidPin {
            errorMessage = "Invalid PIN."
        } catch WardenSecurityError.pinLockedOut {
            pinLockedOut = true
            errorMessage = "Too many incorrect PIN attempts. Use your master password."
        } catch WardenSecurityError.pinUnlockNotEnabled {
            errorMessage = "PIN unlock isn't set up. Use your master password."
        } catch {
            errorMessage = "Could not unlock the vault."
        }
    }

    func unlockWithMasterPassword(_ masterPassword: String) async {
        guard let unlocker, authorization.isActive, !isWorking else { return }
        errorMessage = nil
        isWorking = true
        defer { isWorking = false }
        do {
            guard let account else { return }
            let context = try unlocker.unlockContext(account: account)
            let userKey = try await Task.detached(priority: .userInitiated) {
                try VaultUnlocker.deriveUserKey(masterPassword: masterPassword, context: context)
            }.value
            try authorization.check()
            try unlocker.validate(account)
            didUnlock(userKey)
        } catch CryptoError.macValidationFailed {
            errorMessage = "Invalid master password."
        } catch {
            errorMessage = "Could not unlock the vault."
        }
    }

    private func didUnlock(_ userKey: SymmetricCryptoKey) {
        self.userKey = userKey
        phase = .form
    }

    func clearError() {
        errorMessage = nil
    }

    // MARK: Save

    var canSave: Bool {
        !isWorking && !name.trimmingCharacters(in: .whitespaces).isEmpty
    }

    /// Both credential fields are empty: a bookmark-shaped save. Allowed —
    /// the form's footer just confirms the intent (UX-48).
    var savesWithoutCredentials: Bool {
        username.trimmingCharacters(in: .whitespaces).isEmpty && password.isEmpty
    }

    func save() async {
        guard authorization.isActive, !isWorking, let saver, let userKey, let account else {
            phase = .failed("The vault is locked.")
            return
        }
        errorMessage = nil
        isWorking = true
        defer { isWorking = false }
        do {
            try await saver.save(
                name: name,
                username: username,
                password: password,
                uri: urlString,
                userKey: userKey, account: account, authorization: authorization
            )
            try authorization.check()
            authorization.revoke()
            self.userKey = nil
            onDone()
        } catch LoginSaver.SaveError.notAuthenticated {
            errorMessage = "Sign in to iWarden on this device before saving."
        } catch let error as PersonalWriteDelivery.Failure {
            guard authorization.isActive else { return }
            errorMessage = error.localizedDescription
        } catch {
            errorMessage = "Couldn't save the login."
        }
    }

    func cancel() {
        guard authorization.isActive else { return }
        authorization.revoke()
        userKey = nil
        onCancel()
    }
}
