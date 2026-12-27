import Foundation
import SwiftData
import WardenAPI
import WardenCrypto

/// The signed-in account and everything needed to unlock offline: the KDF
/// configuration and the protected (encrypted) user key. No plaintext key
/// material is ever stored.
@Model
public final class StoredAccount {
    @Attribute(.unique) public var profileId: String
    public var email: String
    public var apiBaseURL: String
    public var identityBaseURL: String
    public var kdfType: Int
    public var kdfIterations: Int
    public var kdfMemory: Int?
    public var kdfParallelism: Int?
    /// EncString: the user key wrapped by the (stretched) master key.
    public var protectedUserKey: String
    /// EncString: the RSA private key wrapped by the user key.
    public var encryptedPrivateKey: String?
    public var lastSyncDate: Date?
    /// The server's revision-date timestamp at the last sync, used to skip
    /// pulling an unchanged vault.
    public var serverRevisionMs: Int64?
    /// Literal key-recovery salt; nil means normalized email for legacy data.
    public var masterPasswordSalt: String?
    /// Public prelogin parameters for server authentication, independent of
    /// the unlock KDF/salt above. Nil preserves pre-V13 legacy behavior.
    public var authenticationKdfJSON: Data?

    public init(
        profileId: String,
        email: String,
        apiBaseURL: String,
        identityBaseURL: String,
        kdfType: Int,
        kdfIterations: Int,
        kdfMemory: Int?,
        kdfParallelism: Int?,
        protectedUserKey: String,
        encryptedPrivateKey: String?,
        lastSyncDate: Date?,
        serverRevisionMs: Int64? = nil,
        masterPasswordSalt: String? = nil,
        authenticationKdfJSON: Data? = nil
    ) {
        self.profileId = profileId
        self.email = email
        self.apiBaseURL = apiBaseURL
        self.identityBaseURL = identityBaseURL
        self.kdfType = kdfType
        self.kdfIterations = kdfIterations
        self.kdfMemory = kdfMemory
        self.kdfParallelism = kdfParallelism
        self.protectedUserKey = protectedUserKey
        self.encryptedPrivateKey = encryptedPrivateKey
        self.lastSyncDate = lastSyncDate
        self.serverRevisionMs = serverRevisionMs
        self.masterPasswordSalt = masterPasswordSalt
        self.authenticationKdfJSON = authenticationKdfJSON
    }
}

extension StoredAccount {
    public func authenticationParameters() throws -> PreloginResponse {
        if let authenticationKdfJSON {
            return try JSONDecoder().decode(PreloginResponse.self, from: authenticationKdfJSON)
        }
        return PreloginResponse(configuration: try kdfConfiguration(), salt: masterPasswordSalt)
    }

    public var unlockParameters: PreloginResponse {
        get throws { PreloginResponse(configuration: try kdfConfiguration(), salt: masterPasswordSalt) }
    }
    public var derivationSalt: String {
        masterPasswordSalt ?? email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    public func kdfConfiguration() throws -> KdfConfiguration {
        switch kdfType {
        case 0:
            return .pbkdf2(iterations: try uint32(kdfIterations, field: "kdfIterations"))
        case 1:
            guard let kdfMemory, let kdfParallelism else {
                throw WardenStoreError.corruptAccount("Argon2id account missing memory or parallelism")
            }
            return .argon2id(
                iterations: try uint32(kdfIterations, field: "kdfIterations"),
                memoryMiB: try uint32(kdfMemory, field: "kdfMemory"),
                parallelism: try uint32(kdfParallelism, field: "kdfParallelism")
            )
        default:
            throw WardenStoreError.corruptAccount("unknown KDF type \(kdfType)")
        }
    }

    /// Narrowing to UInt32 that throws on a corrupt (negative or oversized)
    /// persisted value instead of trapping and taking down the process
    /// (including the AutoFill extension).
    private func uint32(_ value: Int, field: String) throws -> UInt32 {
        guard let narrowed = UInt32(exactly: value) else {
            throw WardenStoreError.corruptAccount("\(field) out of range: \(value)")
        }
        return narrowed
    }

    public var serverEnvironment: ServerEnvironment? {
        guard let api = URL(string: apiBaseURL), let identity = URL(string: identityBaseURL) else {
            return nil
        }
        return ServerEnvironment(apiBaseURL: api, identityBaseURL: identity)
    }
}

/// A vault item exactly as the server delivers it: every content field is
/// EncString ciphertext under the user key, so the cache is encrypted at
/// rest independent of file protection.
@Model
public final class StoredCipher {
    // Uniqueness is per-account. The same org-owned cipher id legitimately
    // appears in two locally-cached accounts that share the org on one server;
    // a bare `.unique(cipherId)` made the later sync upsert-overwrite the other
    // account's row, so its shared items vanished. The composite key scopes
    // uniqueness to (account, id). (Migrated at VaultSchemaV10.)
    #Unique<StoredCipher>([\.accountProfileId, \.cipherId])
    public var cipherId: String
    public var accountProfileId: String
    public var type: Int
    public var name: String?
    public var notes: String?
    public var username: String?
    public var password: String?
    public var totp: String?
    /// The first login URI (EncString), kept for simple single-URI display.
    /// The full list with per-URI match settings lives in ``urisJSON``.
    public var uri: String?
    /// JSON-encoded `[Cipher.Uri]`: every login URI (EncString ciphertext)
    /// with its Bitwarden match type, so AutoFill can honor per-URI matching
    /// (including `never`) and edits echo the full list back instead of
    /// collapsing to a single default-matched URI.
    public var urisJSON: String?
    public var favorite: Bool
    public var folderId: String?
    public var organizationId: String?
    /// The item's own encryption key (an EncString wrapped under the org/user
    /// key) when the cipher uses "cipher key encryption"; nil otherwise. Its
    /// other fields then decrypt under this key, not the org/user key directly.
    /// Optional so SwiftData migrates existing caches automatically (nil until
    /// the next sync re-writes the row). (Added at VaultSchemaV11.)
    public var key: String?
    /// Master-password re-prompt flag (0/1), persisted so edits can echo it
    /// back rather than silently clearing it.
    public var reprompt: Int?
    public var revisionDate: String?
    /// When the item was created (ISO8601), for "recently added" sorting.
    /// Optional so SwiftData migrates existing caches automatically (nil until
    /// the next sync repopulates it).
    public var creationDate: String?
    /// Set when the item is archived (hidden from the main vault + AutoFill).
    /// Optional so SwiftData migrates existing caches automatically.
    public var archivedDate: String?
    /// Set when the item is in the trash.
    public var deletedDate: String?
    /// JSON-encoded ``Cipher/Card`` / ``Cipher/Identity`` payloads; every
    /// value inside remains EncString ciphertext.
    public var cardJSON: String?
    public var identityJSON: String?
    /// JSON-encoded ``Cipher/SshKey`` payload (private/public key + fingerprint,
    /// all EncString ciphertext), persisted so SSH-key items survive an offline
    /// unlock and the ssh-agent can serve them from a cache-rebuilt session.
    public var sshKeyJSON: String?
    /// JSON-encoded `[CustomField]` (names/values are EncString ciphertext),
    /// persisted so custom fields survive offline unlocks and edits.
    public var fieldsJSON: String?
    /// JSON-encoded `[Fido2Credential]` (passkeys; every value is EncString
    /// ciphertext), persisted so passkeys survive offline unlocks and edits.
    public var fido2CredentialsJSON: String?
    /// JSON-encoded `[Attachment]` metadata (names/keys are EncString
    /// ciphertext; content is never cached), persisted so an item's
    /// attachments are listed offline. Downloads always go to the server.
    public var attachmentsJSON: String?
    /// JSON-encoded `[String]`: the organization collections this cipher is
    /// shared into (org-owned ciphers only).
    public var collectionIdsJSON: String?
    /// JSON-encoded `[PasswordHistoryEntry]` (passwords are EncString
    /// ciphertext). An update replaces the whole item on the server, so an edit
    /// made from the cache must echo the history or it is erased. Nil in rows
    /// cached before this column existed, until the next full sync. (Added at
    /// VaultSchemaV18.)
    public var passwordHistoryJSON: String?

    public init(
        cipherId: String,
        accountProfileId: String,
        type: Int,
        name: String?,
        notes: String?,
        username: String?,
        password: String?,
        totp: String?,
        uri: String?,
        urisJSON: String? = nil,
        favorite: Bool,
        folderId: String?,
        organizationId: String? = nil,
        reprompt: Int? = nil,
        revisionDate: String?,
        creationDate: String? = nil,
        archivedDate: String? = nil,
        deletedDate: String?,
        cardJSON: String? = nil,
        identityJSON: String? = nil,
        sshKeyJSON: String? = nil,
        fieldsJSON: String? = nil,
        fido2CredentialsJSON: String? = nil,
        attachmentsJSON: String? = nil,
        collectionIdsJSON: String? = nil
    ) {
        self.cipherId = cipherId
        self.accountProfileId = accountProfileId
        self.type = type
        self.name = name
        self.notes = notes
        self.username = username
        self.password = password
        self.totp = totp
        self.uri = uri
        self.urisJSON = urisJSON
        self.favorite = favorite
        self.folderId = folderId
        self.organizationId = organizationId
        self.reprompt = reprompt
        self.revisionDate = revisionDate
        self.creationDate = creationDate
        self.archivedDate = archivedDate
        self.deletedDate = deletedDate
        self.cardJSON = cardJSON
        self.identityJSON = identityJSON
        self.sshKeyJSON = sshKeyJSON
        self.fieldsJSON = fieldsJSON
        self.fido2CredentialsJSON = fido2CredentialsJSON
        self.attachmentsJSON = attachmentsJSON
        self.collectionIdsJSON = collectionIdsJSON
    }

    public convenience init(accountProfileId: String, cipher: Cipher) {
        func encodeJSON(_ value: (some Encodable)?) -> String? {
            guard let value, let data = try? JSONEncoder().encode(value) else { return nil }
            return String(data: data, encoding: .utf8)
        }
        self.init(
            cipherId: cipher.id,
            accountProfileId: accountProfileId,
            type: cipher.type,
            name: cipher.name,
            notes: cipher.notes,
            username: cipher.login?.username,
            password: cipher.login?.password,
            totp: cipher.login?.totp,
            uri: cipher.login?.uris?.first?.uri,
            urisJSON: encodeJSON(cipher.login?.uris),
            favorite: cipher.favorite ?? false,
            folderId: cipher.folderId,
            organizationId: cipher.organizationId,
            reprompt: cipher.reprompt,
            revisionDate: cipher.revisionDate,
            creationDate: cipher.creationDate,
            archivedDate: cipher.archivedDate,
            deletedDate: cipher.deletedDate,
            cardJSON: encodeJSON(cipher.card),
            identityJSON: encodeJSON(cipher.identity),
            sshKeyJSON: encodeJSON(cipher.sshKey),
            fieldsJSON: encodeJSON(cipher.fields),
            fido2CredentialsJSON: encodeJSON(cipher.login?.fido2Credentials),
            attachmentsJSON: encodeJSON(cipher.attachments),
            collectionIdsJSON: encodeJSON(cipher.collectionIds)
        )
        self.key = cipher.key
        self.passwordHistoryJSON = encodeJSON(cipher.passwordHistory)
    }

    /// The full login-URI list with match types. Falls back to the single
    /// ``uri`` for caches written before ``urisJSON`` existed.
    public var uris: [Cipher.Uri] {
        if let urisJSON, let decoded: [Cipher.Uri] = decodeJSON(urisJSON) {
            return decoded
        }
        guard let uri else { return [] }
        return [Cipher.Uri(uri: uri, match: nil)]
    }

    public var card: Cipher.Card? {
        decodeJSON(cardJSON)
    }

    public var identity: Cipher.Identity? {
        decodeJSON(identityJSON)
    }

    /// The SSH-key payload, or nil when the item isn't an SSH key (or was cached
    /// before this column existed).
    public var sshKey: Cipher.SshKey? {
        decodeJSON(sshKeyJSON)
    }

    /// The custom fields, or nil when none were cached.
    public var fields: [CustomField]? {
        decodeJSON(fieldsJSON)
    }

    /// The passkeys, or nil when none were cached.
    public var fido2Credentials: [Fido2Credential]? {
        decodeJSON(fido2CredentialsJSON)
    }

    /// The attachment metadata, or nil when none were cached.
    public var attachments: [Attachment]? {
        decodeJSON(attachmentsJSON)
    }

    /// Previous passwords, or nil when none were cached.
    public var passwordHistory: [PasswordHistoryEntry]? {
        decodeJSON(passwordHistoryJSON)
    }

    /// The collection memberships, or nil when none were cached.
    public var collectionIds: [String]? {
        decodeJSON(collectionIdsJSON)
    }

    private func decodeJSON<Value: Decodable>(_ json: String?) -> Value? {
        guard let json else { return nil }
        return try? JSONDecoder().decode(Value.self, from: Data(json.utf8))
    }
}

@Model
public final class StoredFolder {
    // Per-account uniqueness, matching StoredCipher/StoredOrganization (V10+).
    // Two locally-cached accounts can share a folder id; a bare
    // `.unique(folderId)` would upsert-overwrite the other account's row.
    // (Migrated at VaultSchemaV17; prior versions use the frozen
    // VaultSchemaV1.StoredFolder shape.)
    #Unique<StoredFolder>([\.accountProfileId, \.folderId])
    public var folderId: String
    public var accountProfileId: String
    /// EncString ciphertext.
    public var name: String

    public init(folderId: String, accountProfileId: String, name: String) {
        self.folderId = folderId
        self.accountProfileId = accountProfileId
        self.name = name
    }
}

/// An organization membership, cached so org keys can be unwrapped during
/// offline unlocks. `wrappedKey` stays RSA ciphertext at rest.
@Model
public final class StoredOrganization {
    // Per-account uniqueness: two cached accounts can share the same org.
    #Unique<StoredOrganization>([\.accountProfileId, \.orgId])
    public var orgId: String
    public var accountProfileId: String
    /// Plaintext — org names are not encrypted in the Bitwarden protocol.
    public var name: String?
    /// The user's copy of the org key, RSA-wrapped (EncString type 4).
    public var wrappedKey: String?

    public init(orgId: String, accountProfileId: String, name: String?, wrappedKey: String?) {
        self.orgId = orgId
        self.accountProfileId = accountProfileId
        self.name = name
        self.wrappedKey = wrappedKey
    }
}

/// An organization collection. `name` is EncString ciphertext under the
/// organization key.
@Model
public final class StoredCollection {
    // Per-account uniqueness: a shared org's collection ids are identical
    // across the accounts that belong to it.
    #Unique<StoredCollection>([\.accountProfileId, \.collectionId])
    public var collectionId: String
    public var accountProfileId: String
    public var organizationId: String
    public var name: String
    public var readOnly: Bool

    public init(
        collectionId: String,
        accountProfileId: String,
        organizationId: String,
        name: String,
        readOnly: Bool
    ) {
        self.collectionId = collectionId
        self.accountProfileId = accountProfileId
        self.organizationId = organizationId
        self.name = name
        self.readOnly = readOnly
    }
}

/// A vault write made while offline, queued for the next online session.
/// `payloadJSON` is an encoded `CipherWriteRequest` whose every content value
/// is already EncString ciphertext (the same bytes the online path POSTs);
/// no plaintext is ever stored. See docs/design/OFFLINE_EDITING_SECURITY.md.
@Model
public final class StoredPendingWrite {
    @Attribute(.unique) public var writeId: String
    public var accountProfileId: String
    /// Monotonic order within the account; drained ascending.
    public var sequence: Int
    /// Raw ``PendingWriteOperation``.
    public var operation: Int
    /// The target cipher id; creates use a `local-<uuid>` placeholder until
    /// the server assigns one.
    public var cipherId: String
    /// Encoded `CipherWriteRequest` — ciphertext-only content.
    public var payloadJSON: String?
    /// The item's `revisionDate` when the edit was made, for the server's
    /// optimistic-concurrency conflict check on drain.
    public var baseRevisionDate: String?
    public var queuedAt: Date

    public init(
        writeId: String = UUID().uuidString,
        accountProfileId: String,
        sequence: Int,
        operation: Int,
        cipherId: String,
        payloadJSON: String?,
        baseRevisionDate: String?,
        queuedAt: Date = .now
    ) {
        self.writeId = writeId
        self.accountProfileId = accountProfileId
        self.sequence = sequence
        self.operation = operation
        self.cipherId = cipherId
        self.payloadJSON = payloadJSON
        self.baseRevisionDate = baseRevisionDate
        self.queuedAt = queuedAt
    }
}

/// Durable boundary written BEFORE a queued mutation starts. An orphaned
/// attempt means the server outcome is unknown, not that it is safe to resend.
/// Payload content is already encrypted, like StoredPendingWrite.
@Model
public final class StoredPendingWriteAttempt {
    @Attribute(.unique) public var accountProfileId: String
    public var attemptId: String
    public var operation: Int
    public var cipherId: String
    public var payloadJSON: String?
    public var writeIdsJSON: String
    public var startedAt: Date

    public init(accountProfileId: String, operation: PendingWriteOperation,
                cipherId: String, payloadJSON: String?, writeIdsJSON: String) {
        self.accountProfileId = accountProfileId
        self.attemptId = UUID().uuidString
        self.operation = operation.rawValue
        self.cipherId = cipherId
        self.payloadJSON = payloadJSON
        self.writeIdsJSON = writeIdsJSON
        self.startedAt = .now
    }

    public func writeIds() throws -> [String] {
        try JSONDecoder().decode([String].self, from: Data(writeIdsJSON.utf8))
    }
}

/// A custom item icon, cached locally so the vault list renders offline. The
/// icon itself lives server-side as a cipher attachment (so it syncs); this row
/// is the downscaled PNG re-encoded to strip metadata and **encrypted under the
/// account user key** (`encryptedPNG` is an EncString). Decrypt-to-display only;
/// never plaintext on disk. See `docs/design/CUSTOM_ICONS_SECURITY.md`.
@Model
public final class StoredIcon {
    /// `"<profileId>|<itemId>"` — one icon per item per account.
    @Attribute(.unique) public var iconKey: String
    public var accountProfileId: String
    public var itemId: String
    /// The server attachment id backing this icon (to re-download or delete it).
    public var attachmentId: String
    /// EncString of the downscaled PNG under the account user key.
    public var encryptedPNG: String

    public init(accountProfileId: String, itemId: String, attachmentId: String, encryptedPNG: String) {
        self.iconKey = "\(accountProfileId)|\(itemId)"
        self.accountProfileId = accountProfileId
        self.itemId = itemId
        self.attachmentId = attachmentId
        self.encryptedPNG = encryptedPNG
    }
}

/// What a queued offline write does when drained.
public enum PendingWriteOperation: Int, Sendable {
    case create = 0
    case update = 1
    case softDelete = 2
}

/// V15 durable fence. One unresolved attempt per account; no generic deletion
/// API. Recovery must explicitly reconcile it before cache/key replacement.
@Model
public final class StoredKeyRotationAttempt {
    @Attribute(.unique) public var accountProfileId: String
    public var attemptId: String
    public var formatVersion: Int
    public var accountJSON: Data
    public var candidateProtectedUserKey: String
    public var encryptedRecoverySnapshot: String
    public var payloadSHA256: Data
    public var startedAt: Date

    public init(accountProfileId: String, attemptId: String = UUID().uuidString,
                formatVersion: Int = 1, accountJSON: Data, candidateProtectedUserKey: String,
                encryptedRecoverySnapshot: String, payloadSHA256: Data, startedAt: Date = .now) {
        self.accountProfileId = accountProfileId; self.attemptId = attemptId
        self.formatVersion = formatVersion; self.accountJSON = accountJSON
        self.candidateProtectedUserKey = candidateProtectedUserKey
        self.encryptedRecoverySnapshot = encryptedRecoverySnapshot
        self.payloadSHA256 = payloadSHA256; self.startedAt = startedAt
    }
}

/// V16 preserves the original encrypted recovery material after successful
/// reconciliation. It is no longer a fence, and leaves with explicit sign-out.
@Model
public final class StoredKeyRotationReceipt {
    @Attribute(.unique) public var attemptId: String
    public var accountProfileId: String
    /// Ciphertext fields and public routing metadata, with no plaintext vault
    /// content, passwords, tokens or authentication hashes.
    public var encryptedRecoveryJSON: Data
    public var reconciledAt: Date
    public init(attemptId: String, accountProfileId: String, encryptedRecoveryJSON: Data, reconciledAt: Date = .now) {
        self.attemptId = attemptId; self.accountProfileId = accountProfileId
        self.encryptedRecoveryJSON = encryptedRecoveryJSON; self.reconciledAt = reconciledAt
    }
}

public enum WardenStoreError: Error, Sendable {
    case corruptAccount(String)
}

public enum VaultStoreError: Error, Sendable {
    case appGroupUnavailable(String)
    /// A newer iWarden upgraded the store. Its data is intact, but only a
    /// version that knows the newer schema can read it.
    case createdByNewerVersion
    case pendingWriteAttemptExists
    case pendingWriteAttemptChanged
    case invalidPendingWriteAttempt
    case accountSecurityActionInProgress
}
