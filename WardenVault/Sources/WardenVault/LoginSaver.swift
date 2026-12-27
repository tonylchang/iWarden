import Foundation
import WardenAPI
import WardenCrypto
import WardenSecurity
import WardenStore

/// Saves a new login to the vault from an app extension (the share
/// extension's "Save to iWarden"). Like ``PasskeyRegistrar``, the write must
/// persist online — it refreshes the stored session token, creates the
/// cipher through ``WardenClient``, and mirrors it into the local cache so
/// the item is visible (and fillable) before the app's next full sync.
@MainActor
public struct LoginSaver {
    private let store: VaultStore
    private let tokenVault: TokenVault
    private let publishSuggestions: @MainActor (VaultAccountContext, SymmetricCryptoKey) async -> Void
    private let makeClient: @Sendable (ServerEnvironment) -> WardenClient
    public init(configuration: VaultConfiguration) throws {
        let store = try configuration.makeStore()
        let keychain = configuration.makeKeychain()
        self.init(store: store, keychain: keychain, tokens: configuration.makeTokenVault(), publishSuggestions: { account, key in
            await CredentialIdentityPublisher.shared.publish(account: account, store: store, keychain: keychain,
                userKey: key, configuration: configuration)
        })
    }

    /// Test seam: inject an in-memory store and fake keychain.
    init(store: VaultStore, keychain: any KeychainClient, tokens: TokenVault? = nil, makeClient: @escaping @Sendable (ServerEnvironment) -> WardenClient = { WardenClient(environment: $0) },
         publishSuggestions: @escaping @MainActor (VaultAccountContext, SymmetricCryptoKey) async -> Void = { _, _ in }) {
        self.store = store
        self.tokenVault = tokens ?? TokenVault(keychain: keychain)
        self.makeClient = makeClient
        self.publishSuggestions = publishSuggestions
    }

    public enum SaveError: Error, Sendable {
        case noAccount
        case notAuthenticated
        case emptyName
    }

    /// Encrypts and creates a login cipher; empty optional fields are omitted.
    public func save(
        name: String,
        username: String?,
        password: String?,
        uri: String?,
        notes: String? = nil,
        userKey: SymmetricCryptoKey,
        account: VaultAccountContext,
        authorization: SessionAuthorization = SessionAuthorization()
    ) async throws {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { throw SaveError.emptyName }
        let session: ExtensionWriteSession
        do {
            session = try await ExtensionWriteSession.open(account: account, store: store, tokens: tokenVault,
                authorization: authorization, makeClient: makeClient)
        } catch LoginSaver.SaveError.notAuthenticated {
            throw SaveError.notAuthenticated
        }
        let client = session.client
        try authorization.check()

        func encrypt(_ value: String?) throws -> String? {
            guard let value, !value.isEmpty else { return nil }
            return try userKey.encrypt(Data(value.utf8)).serialized
        }
        let address = uri?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let request = CipherWriteRequest(
            type: 1,
            name: try userKey.encrypt(Data(name.utf8)).serialized,
            notes: try encrypt(notes),
            login: .init(
                username: try encrypt(username),
                password: try encrypt(password),
                uris: address.isEmpty ? nil : [try .encrypting(address, using: userKey)]
            )
        )
        try await PersonalWriteDelivery.deliver(store: store, profileId: account.profileId,
            authorization: authorization, client: client, accessToken: session.accessToken,
            operation: .create, cipherId: "local-\(UUID())", request: request, account: account,
            discardRejectedWrite: true, retainSafeOfflineFailures: false, mirrorWhileRevoked: false)
        try authorization.check()
        try account.validate(in: store)
        await publishSuggestions(account, userKey)
        try authorization.check()
        try account.validate(in: store)
    }
}
