import Foundation
import WardenAPI
import WardenCrypto

/// The organization keys available to an unlocked session.
///
/// Each org membership carries the user's copy of that org's 64-byte
/// symmetric key, RSA-OAEP-encrypted to the user's public key. Unwrapping
/// needs the user's RSA private key, which itself arrives wrapped under the
/// user key — so building a keyring requires an unlocked vault, never less.
///
/// Org-owned ciphers (and collection names) decrypt with the org key; the
/// keyring's ``contentKey(forOrganization:userKey:)`` resolves the right key
/// per item so personal and shared items flow through one decrypt path.
public struct OrgKeyring: Sendable {
    /// Organization id → unwrapped org key.
    public let keys: [String: SymmetricCryptoKey]
    /// Memo for ``contentKey(forOrganization:cipherKey:userKey:)``: per-cipher
    /// key unwrapping is an HMAC verify plus AES decrypt, and the list and
    /// detail views ask for the same item's key many times per render. Shared
    /// by reference across this struct's copies.
    private let cipherKeyCache: CipherKeyCache

    /// Unwraps every usable org key in the profile. Memberships without a
    /// key, or whose key fails to unwrap (e.g. not yet confirmed, or a
    /// rotated keypair this client can't follow), are skipped — one broken
    /// membership must not take down the rest of the vault.
    public init(profile: Profile, userKey: SymmetricCryptoKey) {
        self.init(
            encryptedPrivateKey: profile.privateKey,
            organizations: (profile.organizations ?? []).map { ($0.id, $0.key) },
            userKey: userKey
        )
    }

    /// Cache-path variant: the same inputs as the profile init, but from
    /// stored fields (offline unlock).
    public init(
        encryptedPrivateKey: String?,
        organizations: [(id: String, wrappedKey: String?)],
        userKey: SymmetricCryptoKey
    ) {
        cipherKeyCache = CipherKeyCache()
        guard !organizations.isEmpty,
              let encryptedPrivateKey,
              let protected = try? EncString(parsing: encryptedPrivateKey),
              let rsaKey = try? RsaPrivateKey(protectedPrivateKey: protected, userKey: userKey) else {
            keys = [:]
            return
        }
        var unwrapped: [String: SymmetricCryptoKey] = [:]
        for organization in organizations {
            guard let wrapped = organization.wrappedKey,
                  let encString = try? EncString(parsing: wrapped),
                  let orgKey = try? rsaKey.decryptSharedKey(encString) else { continue }
            unwrapped[organization.id] = orgKey
        }
        keys = unwrapped
    }

    /// Empty keyring (no org memberships).
    public init() {
        keys = [:]
        cipherKeyCache = CipherKeyCache()
    }

    /// Direct construction from already-unwrapped keys (tests, previews).
    public init(keys: [String: SymmetricCryptoKey]) {
        self.keys = keys
        cipherKeyCache = CipherKeyCache()
    }

    /// The key that decrypts content owned by `organizationId`: the org key
    /// when held, the user key for personal items (`nil` id), and `nil` when
    /// the item belongs to an org whose key this session couldn't unwrap —
    /// callers surface those as undecryptable rather than mis-decrypting.
    public func contentKey(forOrganization organizationId: String?, userKey: SymmetricCryptoKey) -> SymmetricCryptoKey? {
        guard let organizationId else { return userKey }
        return keys[organizationId]
    }

    /// The content key for one cipher: its per-cipher key — unwrapped under the
    /// org/user key — when the cipher carries one ("cipher key encryption",
    /// used by default by current Bitwarden clients), otherwise the org/user
    /// key directly. `nil` when the base key is unavailable (unheld org key) or
    /// the per-cipher key fails to unwrap, so the item surfaces as
    /// undecryptable rather than mis-decrypting.
    public func contentKey(
        forOrganization organizationId: String?, cipherKey: String?, userKey: SymmetricCryptoKey
    ) -> SymmetricCryptoKey? {
        guard let base = contentKey(forOrganization: organizationId, userKey: userKey) else { return nil }
        guard let cipherKey else { return base }
        // The wrapped key is the cipher's own encrypted key: the same string
        // always unwraps to the same result under the same base key, and a
        // changed key string (rotation, cipher-key replacement) is a different
        // cache entry. The org id is part of the key so personal and org items
        // that happen to share a wrapped string can't collide. The base key is
        // not: a wrapped string only ever opens to one key, whoever asks.
        return cipherKeyCache.key(id: "\(organizationId ?? "")|\(cipherKey)") {
            try? base.contentKey(wrappedKey: cipherKey)
        }
    }
}

/// Thread-safe memo of unwrapped per-cipher content keys, keyed by the
/// wrapped-key identity (see ``OrgKeyring/contentKey(forOrganization:cipherKey:userKey:)``).
///
/// The wrapped key is encrypted material already held by the item, and the
/// unwrapped key is the same zeroing ``SymmetricCryptoKey`` the keyring would
/// otherwise hand out. Bounded by a count cap, and freed with its keyring:
/// every sync builds a new one, and locking drops the session that holds it.
final class CipherKeyCache: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [String: SymmetricCryptoKey] = [:]
    private var order: [String] = []

    private static let limit = 4096

    func key(id: String, unwrap: () -> SymmetricCryptoKey?) -> SymmetricCryptoKey? {
        lock.lock()
        if let cached = entries[id] {
            lock.unlock()
            return cached
        }
        lock.unlock()

        guard let unwrapped = unwrap() else { return nil }

        lock.lock()
        if entries[id] == nil {
            entries[id] = unwrapped
            order.append(id)
            if order.count > Self.limit {
                entries.removeValue(forKey: order.removeFirst())
            }
        }
        let result = entries[id]
        lock.unlock()
        return result
    }
}
