import Foundation
import LocalAuthentication
import WardenAPI
import WardenCrypto
import WardenSecurity
import WardenStore
import WardenVault

/// One personal SSH key made ready for the agent: the public blob (resolved
/// from the item's public line) and comment for listing, and the **still
/// encrypted** private key plus the key to decrypt it, so the private key is
/// only materialized transiently at sign time — never held decrypted.
///
/// Built where the session lives (`VaultSession.sshAgentKeyMaterial()`) and
/// handed to the actor; `Sendable` so it crosses the actor boundary.
struct SshAgentKeyMaterial: Sendable, Equatable {
    let publicKeyBlob: Data
    /// What goes on the wire in a `REQUEST_IDENTITIES` answer. Listing is
    /// unauthenticated by protocol design (OpenSSH's agent behaves the same),
    /// so any local process running as the user can read it — which means it
    /// must not be the vault item's name. Names like "acme-corp prod bastion"
    /// would hand over the user's whole SSH inventory and their labels for it.
    let comment: String
    /// The vault item's name, for the local Touch ID prompt only. Never sent
    /// to a client.
    let displayName: String
    let encryptedPrivateKey: String
    let userKey: SymmetricCryptoKey
    let account: VaultAccountContext
    var authorization: SessionAuthorization = SessionAuthorization()
}

/// Per-signature user confirmation. Injectable so the source's key-matching and
/// lock logic test without Touch ID.
protocol SshSignAuthenticator: Sendable {
    /// Authorize a signature with `keyName`. False on denial/cancel/absence.
    func confirm(keyName: String) async -> Bool
}

/// Real confirm-on-use: a biometric prompt naming the key, a **fresh** context
/// per call with zero reuse window — every signature is its own approval, with
/// no caching (review §3).
struct BiometricSignAuthenticator: SshSignAuthenticator {
    func confirm(keyName: String) async -> Bool {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        do {
            // deviceOwnerAuthentication: Touch ID, falling back to the login
            // password, so signing works on Macs without a Touch ID sensor.
            return try await context.evaluatePolicy(
                .deviceOwnerAuthentication,
                localizedReason: "Sign an SSH request with “\(keyName)”"
            )
        } catch {
            return false
        }
    }
}

/// The agent's key source over the unlocked vault (`SshAgentKeySource`). An
/// actor so the socket server can reach it from off-main safely, and so lock
/// state is a single serialized truth: a locked vault holds no material, lists
/// nothing, and signs nothing.
actor VaultSshKeySource: SshAgentKeySource {
    private var material: [SshAgentKeyMaterial] = []
    private var materialAuthorization = SessionAuthorization()
    private let authenticator: SshSignAuthenticator
    private let store: VaultStore?

    init(store: VaultStore?, authenticator: SshSignAuthenticator = BiometricSignAuthenticator()) {
        self.store = store
        self.authenticator = authenticator
    }

    /// Replace the served keys (call on unlock/sync). Locked ⇒ pass `[]`.
    func setMaterial(
        _ material: [SshAgentKeyMaterial],
        authorization: SessionAuthorization = SessionAuthorization()
    ) {
        // A controller may already have superseded this queued update.
        guard authorization.isActive else { return }
        materialAuthorization.revoke()
        materialAuthorization = authorization
        self.material = material.filter { $0.authorization.isActive }
    }

    func clear() {
        materialAuthorization.revoke()
        material = []
    }

    func identities() async -> [SshAgentIdentity] {
        guard materialAuthorization.isActive else { return [] }
        return material.filter { $0.authorization.isActive }
            .map { SshAgentIdentity(publicKeyBlob: $0.publicKeyBlob, comment: $0.comment) }
    }

    func sign(publicKeyBlob: Data, data: Data, flags: UInt32) async -> Data? {
        guard let store, let entry = material.first(where: { $0.publicKeyBlob == publicKeyBlob }),
              materialAuthorization.isActive,
              entry.authorization.isActive, !Task.isCancelled else { return nil }
        let requestAuthorization = materialAuthorization
        // Confirm-on-use before any private-key material is touched.
        // The prompt is local and names the item, unlike the wire comment.
        guard await authenticator.confirm(keyName: entry.displayName) else { return nil }
        return await MainActor.run {
            try? store.withSharedAccountSecurityAccess {
                try entry.account.validate(in: store)
                return try requestAuthorization.withAuthorization {
                    try entry.authorization.withAuthorization {
                        let enc = try EncString(parsing: entry.encryptedPrivateKey)
                        let pem = try entry.userKey.decryptUTF8(enc)
                        let key = try SshKey(openSSHPrivateKey: pem)
                        return try key.signature(over: data, flags: flags)
                    }
                }
            }
        }
    }

    /// Parses an `authorized_keys` line — `ssh-ed25519 AAAA… comment` — to the
    /// base64-decoded public-key blob.
    static func publicKeyBlob(fromAuthorizedLine line: String) -> Data? {
        let parts = line.split(separator: " ", omittingEmptySubsequences: true)
        guard parts.count >= 2, let blob = Data(base64Encoded: String(parts[1])) else { return nil }
        return blob
    }
}

extension VaultSession {
    /// Personal SSH-key items as agent material. The public line decrypts here
    /// (non-secret); the private key stays encrypted for the source to open only
    /// at sign time. Org-shared SSH keys are not served.
    func sshAgentKeyMaterial() -> [SshAgentKeyMaterial] {
        guard let accountContext, accountContext.profileId == profileId else { return [] }
        return items.compactMap { item in
            // Resolve the item's content key (its own per-cipher key under
            // cipher-key encryption, else the user key). The private key stays
            // encrypted, so the source keeps this key to open it at sign time.
            guard item.type == .sshKey, item.organizationId == nil,
                  let ssh = item.sshKey,
                  let encryptedPrivateKey = ssh.privateKey,
                  let contentKey = contentKey(for: item),
                  let publicLine = decryptField(ssh.publicKey, for: item),
                  let blob = VaultSshKeySource.publicKeyBlob(fromAuthorizedLine: publicLine)
            else { return nil }
            return SshAgentKeyMaterial(
                publicKeyBlob: blob,
                comment: "iWarden",
                displayName: item.name,
                encryptedPrivateKey: encryptedPrivateKey,
                userKey: contentKey,
                account: accountContext,
                authorization: authorization
            )
        }
    }
}
