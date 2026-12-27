import AuthenticationServices
import Foundation
import WardenCrypto
import WardenStore
import WardenSecurity

/// Comparable public metadata for the system suggestion store. No password,
/// private key or encrypted vault payload is included.
public enum CredentialSuggestion: Equatable, Sendable {
    case password(uri: String, username: String, record: String)
    case passkey(rpId: String, username: String, credentialId: Data, userHandle: Data, record: String)

    @MainActor
    public var identity: any ASCredentialIdentity {
        switch self {
        case let .password(uri, username, record):
            ASPasswordCredentialIdentity(serviceIdentifier: .init(identifier: uri, type: .URL),
                user: username, recordIdentifier: record)
        case let .passkey(rpId, username, credentialId, userHandle, record):
            ASPasskeyCredentialIdentity(relyingPartyIdentifier: rpId, userName: username,
                credentialID: credentialId, userHandle: userHandle, recordIdentifier: record)
        }
    }
}

extension VaultUnlocker {
    @MainActor
    public func suggestions(account: VaultAccountContext, userKey: SymmetricCryptoKey) throws -> [CredentialSuggestion] {
        try validate(account)
        let logins = try loginCredentials(profileId: account.profileId, userKey: userKey).credentials
        let passwords = logins.flatMap { login -> [CredentialSuggestion] in
            guard !login.username.isEmpty else { return [] }
            let record = CredentialRecordIdentifier(account: account, cipherId: login.id).serialized
            return login.uris.filter { !$0.uri.isEmpty && $0.match != .never }.map {
                .password(uri: $0.uri, username: login.username, record: record)
            }
        }
        let passkeys = try passkeyCredentials(profileId: account.profileId, userKey: userKey).map { passkey in
            CredentialSuggestion.passkey(rpId: passkey.rpId, username: passkey.userName,
                credentialId: passkey.credentialId, userHandle: passkey.userHandle,
                record: CredentialRecordIdentifier(account: account, cipherId: passkey.id, passkeyId: passkey.credentialId).serialized)
        }
        return passwords + passkeys
    }
}

extension CredentialIdentityPublisher {
    @MainActor
    func publish(account: VaultAccountContext, store: WardenStore.VaultStore,
                 keychain: any WardenSecurity.KeychainClient, userKey: SymmetricCryptoKey,
                 configuration: VaultConfiguration) async {
        guard configuration.allowsSystemCredentialPublishing else { return }
        do {
            let suggestions = try VaultUnlocker(store: store, keychain: keychain).suggestions(account: account, userKey: userKey)
            try await update(suggestions.map { $0.identity }, account: account, store: store, configuration: configuration)
        } catch {
            // A disabled/failing OS suggestion store must not undo a credential
            // already persisted on the server and in the local vault.
        }
    }
}
