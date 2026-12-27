import Foundation
import SwiftData
import WardenAPI
import WardenSecurity
import WardenStore

/// Public account metadata captured before unlock. An extension keeps this
/// alongside its key; changing the app's active account cannot redirect it.
public struct VaultAccountContext: Equatable, Sendable, Identifiable {
    public var id: String { profileId }
    public let profileId: String
    public let email: String
    public let apiBaseURL: URL
    public let identityBaseURL: URL
    public var environment: ServerEnvironment { ServerEnvironment(apiBaseURL: apiBaseURL, identityBaseURL: identityBaseURL) }
    let protectedUserKey: String
    let unlockParameters: PreloginResponse
    let authenticationParameters: PreloginResponse

    public init(_ account: StoredAccount) throws {
        guard let environment = account.serverEnvironment else { throw VaultUnlockError.noCachedVault }
        try self.init(profileId: account.profileId, email: account.email, environment: environment,
            protectedUserKey: account.protectedUserKey, unlockParameters: account.unlockParameters,
            authenticationParameters: account.authenticationParameters())
    }

    /// Builds the binding directly from the key wrapping that authenticated
    /// this session, even if a subsequent cache save failed.
    public init(profileId: String, email: String, environment: ServerEnvironment, protectedUserKey: String,
                unlockParameters: PreloginResponse, authenticationParameters: PreloginResponse) {
        self.profileId = profileId
        self.email = email
        apiBaseURL = environment.apiBaseURL
        identityBaseURL = environment.identityBaseURL
        self.protectedUserKey = protectedUserKey
        self.unlockParameters = unlockParameters
        self.authenticationParameters = authenticationParameters
    }

    @MainActor
    public func validate(in store: VaultStore) throws {
        try store.requireNoKeyRotation(profileId: profileId)
        // A separate context reads persisted state instead of trusting a model
        // cached before another app/extension removed or replaced this account.
        let context = ModelContext(store.container)
        context.autosaveEnabled = false
        try validateAccount(in: context)
    }

    /// For system callbacks that run off the main actor. Use a new context on
    /// the callback's executor and retain shared security access throughout.
    public func validatePersisted(in container: ModelContainer) throws {
        let context = ModelContext(container)
        context.autosaveEnabled = false
        let id = profileId
        let descriptor = FetchDescriptor<StoredKeyRotationAttempt>(predicate: #Predicate { $0.accountProfileId == id })
        guard try context.fetchCount(descriptor) == 0 else { throw KeyRotationRecoveryError.required }
        try validateAccount(in: context)
    }

    private func validateAccount(in context: ModelContext) throws {
        let id = profileId
        guard let account = try context.fetch(FetchDescriptor<StoredAccount>(predicate: #Predicate { $0.profileId == id })).first,
              try VaultAccountContext(account) == self else { throw VaultUnlockError.accountChanged }
    }

    /// Older snapshots may omit a key. A supplied wrapping must match the
    /// original session; the caller must independently validate local custody.
    public func matchesSnapshot(_ sync: SyncResponse) throws -> Bool {
        let normalize = { (value: String) in value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        guard sync.profile.id == profileId, normalize(sync.profile.email) == normalize(email) else { return false }
        if let unlock = sync.masterPasswordUnlock {
            return try unlock.matches(parameters: unlockParameters, wrappedUserKey: protectedUserKey, email: email)
        }
        return sync.profile.key == nil || sync.profile.key == protectedUserKey
    }
}

/// Common online boundary for extension writes. The refreshed credential must
/// belong to the account whose key was unlocked, before any ciphertext is sent.
@MainActor
struct ExtensionWriteSession {
    let client: WardenClient
    let accessToken: String

    static func open(account: VaultAccountContext, store: VaultStore, tokens: TokenVault,
                     authorization: SessionAuthorization,
                     makeClient: @escaping @Sendable (ServerEnvironment) -> WardenClient) async throws -> Self {
        try authorization.check()
        try account.validate(in: store)
        let client = makeClient(account.environment)
        let token: IdentityTokenResponse
        do {
            token = try await AccountSessionRefresher(store: store, tokens: tokens, makeClient: makeClient)
                .refresh(account: account, authorization: authorization)
        } catch AccountSessionRefresher.Failure.notAuthenticated {
            throw LoginSaver.SaveError.notAuthenticated
        }
        return Self(client: client, accessToken: token.accessToken)
    }
}
