import Foundation
import WardenAPI
import WardenCrypto
import WardenPasskey
import WardenSecurity
import WardenStore

/// Creates a new passkey and stores it in the vault as a new Login cipher, then
/// returns the WebAuthn registration response. Used by the AutoFill extension's
/// passkey-registration flow.
///
/// Registration must persist online (the credential has to survive the
/// extension's lifetime and sync to other clients), so it refreshes the stored
/// session token and writes through ``WardenClient``.
@MainActor
public struct PasskeyRegistrar {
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

    /// The parameters the system supplies for a passkey registration.
    public struct Request: Sendable {
        public let relyingPartyIdentifier: String
        public let relyingPartyName: String?
        public let userName: String
        public let userHandle: Data
        public let clientDataHash: Data
        public let userVerified: Bool

        public init(
            relyingPartyIdentifier: String,
            relyingPartyName: String?,
            userName: String,
            userHandle: Data,
            clientDataHash: Data,
            userVerified: Bool
        ) {
            self.relyingPartyIdentifier = relyingPartyIdentifier
            self.relyingPartyName = relyingPartyName
            self.userName = userName
            self.userHandle = userHandle
            self.clientDataHash = clientDataHash
            self.userVerified = userVerified
        }
    }

    /// The WebAuthn registration response returned to the system.
    public struct Result: Sendable {
        public let credentialId: Data
        public let attestationObject: Data
        public let relyingParty: String
        public let clientDataHash: Data
    }

    public enum RegistrationError: Error, Sendable {
        case noAccount
        case notAuthenticated
        case destinationUnavailable
        case confirmationRequired
    }

    /// Generates a passkey in the requested algorithm, stores it as a new
    /// login on the server, and returns the registration response.
    public func register(_ request: Request, userKey: SymmetricCryptoKey, account: VaultAccountContext,
                         destinationCipherId: String? = nil,
                         algorithm: PasskeyAlgorithm = .es256,
                         confirmReprompt: @MainActor () async throws -> Bool = { false },
                         authorization: SessionAuthorization = SessionAuthorization()) async throws -> Result {
        try authorization.check()
        try account.validate(in: store)
        let security = try await store.acquireSharedAccountSecurityAccess()
        defer { security?.release() }
        let session: ExtensionWriteSession
        do {
            session = try await ExtensionWriteSession.open(account: account, store: store, tokens: tokenVault,
                authorization: authorization, makeClient: makeClient)
        } catch LoginSaver.SaveError.notAuthenticated {
            throw RegistrationError.notAuthenticated
        }
        let client = session.client
        try authorization.check()

        let snapshot: CipherUpdateSnapshot?
        let contentKey: SymmetricCryptoKey
        if let id = destinationCipherId {
            let current = try await client.cipherUpdateSnapshot(id: id, accessToken: session.accessToken)
            try authorization.check()
            try account.validate(in: store)
            let cipher = current.cipher
            guard cipher.type == 1, cipher.organizationId == nil, cipher.deletedDate == nil, cipher.archivedDate == nil else {
                throw RegistrationError.destinationUnavailable
            }
            if cipher.reprompt == 1 {
                guard try await confirmReprompt() else { throw RegistrationError.confirmationRequired }
                try authorization.check()
                try account.validate(in: store)
            }
            guard let key = OrgKeyring().contentKey(forOrganization: nil, cipherKey: cipher.key, userKey: userKey) else {
                throw RegistrationError.destinationUnavailable
            }
            snapshot = current
            contentKey = key
        } else {
            snapshot = nil
            contentKey = userKey
        }

        let registration = try PasskeyAuthenticator().makeCredential(
            algorithm: algorithm,
            rpId: request.relyingPartyIdentifier,
            userHandle: request.userHandle,
            userVerification: request.userVerified
        )

        func encrypt(_ value: String) throws -> String {
            try contentKey.encrypt(Data(value.utf8)).serialized
        }

        let relyingPartyName = request.relyingPartyName ?? request.relyingPartyIdentifier
        let fido2Credential = Fido2Credential(
            credentialId: try encrypt(BitwardenCredentialIdentifier.encode(registration.credentialId)),
            keyType: try encrypt("public-key"),
            keyAlgorithm: try encrypt(algorithm.bitwardenKeyAlgorithm),
            keyCurve: try encrypt(algorithm.bitwardenKeyCurve),
            keyValue: try encrypt(registration.privateKeyPKCS8Base64URL),
            rpId: try encrypt(request.relyingPartyIdentifier),
            userHandle: try encrypt(request.userHandle.base64URLEncodedString),
            userName: try encrypt(request.userName),
            userDisplayName: try encrypt(request.userName),
            counter: try encrypt("0"),
            rpName: try encrypt(relyingPartyName),
            discoverable: try encrypt("true"),
            creationDate: Self.iso8601Now()
        )

        try authorization.check()
        try account.validate(in: store)
        let created: Cipher
        if let snapshot {
            created = try await client.appendPasskey(fido2Credential, to: snapshot,
                encryptedFor: account.profileId, accessToken: session.accessToken)
        } else {
            var write = CipherWriteRequest(type: 1, name: try encrypt(relyingPartyName),
                login: .init(username: try encrypt(request.userName),
                    uris: [try .encrypting("https://" + request.relyingPartyIdentifier, using: contentKey)],
                    fido2Credentials: [fido2Credential]))
            write.encryptedFor = account.profileId
            created = try await client.createCipher(write, accessToken: session.accessToken)
        }
        try authorization.check()
        guard !created.id.isEmpty, destinationCipherId == nil || created.id == destinationCipherId,
              created.login?.fido2Credentials?.contains(where: {
                  $0.credentialId == fido2Credential.credentialId && $0.keyValue == fido2Credential.keyValue
              }) == true else { throw RegistrationError.destinationUnavailable }
        // Reflect the new credential in the local cache right away, so a
        // generic assertion ("More from iWarden…") started before the main
        // app next syncs still finds this just-registered passkey.
        try authorization.check()
        try account.validate(in: store)
        try store.upsertCipher(profileId: account.profileId, cipher: created)
        try authorization.check()
        await publishSuggestions(account, userKey)
        try authorization.check()
        try account.validate(in: store)

        return Result(
            credentialId: registration.credentialId,
            attestationObject: registration.attestationObject,
            relyingParty: request.relyingPartyIdentifier,
            clientDataHash: request.clientDataHash
        )
    }

    private static func iso8601Now() -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter.string(from: Date())
    }
}
