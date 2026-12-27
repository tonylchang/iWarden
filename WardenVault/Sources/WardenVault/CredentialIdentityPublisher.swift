import AuthenticationServices
import Foundation
import WardenStore

@MainActor
protocol CredentialIdentityStoreClient {
    func enabled() async -> Bool
    func entries() async throws -> [any ASCredentialIdentity]
    func save(_ entries: [any ASCredentialIdentity]) async throws
    func remove(_ entries: [any ASCredentialIdentity]) async throws
}

@MainActor
private struct SystemIdentityStore: CredentialIdentityStoreClient {
    func enabled() async -> Bool { await ASCredentialIdentityStore.shared.state().isEnabled }
    func entries() async throws -> [any ASCredentialIdentity] {
        await ASCredentialIdentityStore.shared.credentialIdentities(forService: nil, credentialIdentityTypes: [.password, .passkey])
    }
    func save(_ entries: [any ASCredentialIdentity]) async throws {
        try await ASCredentialIdentityStore.shared.saveCredentialIdentities(entries)
    }
    func remove(_ entries: [any ASCredentialIdentity]) async throws {
        try await ASCredentialIdentityStore.shared.removeCredentialIdentities(entries)
    }
}

/// Incremental, per-account publishing. Unlocking a different vault preserves
/// suggestions for other cached accounts, and sign-out removes only stale ones.
@MainActor
public final class CredentialIdentityPublisher {
    public static let shared = CredentialIdentityPublisher(client: SystemIdentityStore())
    private let client: any CredentialIdentityStoreClient
    private var tail: Task<Bool, Error>?
    init(client: any CredentialIdentityStoreClient) { self.client = client }

    /// Whether the user has turned on iWarden as an AutoFill provider.
    public func isEnabled() async -> Bool { await client.enabled() }

    @discardableResult
    public func update(_ entries: [any ASCredentialIdentity] = [], account: VaultAccountContext? = nil,
                       store: VaultStore, configuration: VaultConfiguration) async throws -> Bool {
        guard configuration.allowsSystemCredentialPublishing else { return false }
        return try await update(entries, account: account, store: store)
    }

    // Internal seam for tests with an injected identity store. External callers
    // must supply their configuration, including account-removal cleanup.
    @discardableResult
    func update(_ entries: [any ASCredentialIdentity] = [], account: VaultAccountContext? = nil,
                       store: VaultStore) async throws -> Bool {
        let previous = tail
        let operation = Task { @MainActor in
            _ = await previous?.result
            try Task.checkCancellation()
            guard await self.client.enabled() else { return false }
            if let account { try account.validate(in: store) }
            let existing = try await self.client.entries()
            try Task.checkCancellation()
            if let account { try account.validate(in: store) }
            let desired = entries.filter { entry in
                guard let account, let id = entry.recordIdentifier.flatMap(CredentialRecordIdentifier.parse) else { return false }
                return id.belongs(to: account)
            }
            let desiredKeys = Set(desired.map(Self.key))
            let existingKeys = Set(existing.map(Self.key))
            let additions = desired.filter { !existingKeys.contains(Self.key($0)) }
            let accounts = try store.accounts().map { try VaultAccountContext($0) }
            let obsolete = existing.filter { entry in
                guard let id = entry.recordIdentifier.flatMap(CredentialRecordIdentifier.parse),
                      accounts.contains(where: { id.belongs(to: $0) }) else { return true }
                return account.map { id.belongs(to: $0) && !desiredKeys.contains(Self.key(entry)) } ?? false
            }
            // Remove old versions before adding replacements. The OS may use
            // the record id when removing an identity whose username changed.
            if !obsolete.isEmpty { try await self.client.remove(obsolete) }
            try Task.checkCancellation()
            if let account { try account.validate(in: store) }
            if !additions.isEmpty { try await self.client.save(additions) }
            if let account {
                do { try account.validate(in: store) }
                catch {
                    if !additions.isEmpty { try await self.client.remove(additions) }
                    throw error
                }
            }
            return true
        }
        tail = operation
        return try await withTaskCancellationHandler { try await operation.value } onCancel: { operation.cancel() }
    }

    private static func key(_ identity: any ASCredentialIdentity) -> String {
        var values = [identity.recordIdentifier ?? "", identity.user, identity.serviceIdentifier.identifier,
                      String(identity.serviceIdentifier.type.rawValue), String(identity.rank)]
        if let passkey = identity as? ASPasskeyCredentialIdentity {
            values += ["passkey", passkey.credentialID.base64EncodedString(), passkey.userHandle.base64EncodedString()]
        } else { values.append("password") }
        // Encoding a [String] cannot fail; try? avoids a crash if that ever
        // changes. An empty array encodes to "[]" which is a safe fallback.
        let encoded = (try? JSONEncoder().encode(values)) ?? Data("[]".utf8)
        return String(decoding: encoded, as: UTF8.self)
    }
}
