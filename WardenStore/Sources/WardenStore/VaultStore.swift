import CoreData
import Foundation
import os
import SwiftData
import WardenAPI
import WardenCrypto
import WardenSecurity

/// The original on-disk schema (before custom-field persistence). Its
/// `StoredCipher` is a frozen copy of the V1 shape: each schema version
/// must hash differently, so versions cannot share a changed model type
/// ("Duplicate version checksums detected" otherwise). The nested class
/// keeps the same entity name, which is what migration matches on.
public enum VaultSchemaV1: VersionedSchema {
    public static var versionIdentifier: Schema.Version { Schema.Version(1, 0, 0) }
    public static var models: [any PersistentModel.Type] {
        [VaultSchemaV11.StoredAccount.self, StoredCipher.self, VaultSchemaV1.StoredFolder.self]
    }

    /// The V1 cipher shape (no `fieldsJSON`). Only exists so the migration
    /// plan can describe V1; never instantiated by app code.
    @Model
    public final class StoredCipher {
        @Attribute(.unique) public var cipherId: String
        public var accountProfileId: String
        public var type: Int
        public var name: String?
        public var notes: String?
        public var username: String?
        public var password: String?
        public var totp: String?
        public var uri: String?
        public var urisJSON: String?
        public var favorite: Bool
        public var folderId: String?
        public var organizationId: String?
        public var reprompt: Int?
        public var revisionDate: String?
        public var deletedDate: String?
        public var cardJSON: String?
        public var identityJSON: String?

        init(cipherId: String, accountProfileId: String, type: Int, favorite: Bool) {
            self.cipherId = cipherId
            self.accountProfileId = accountProfileId
            self.type = type
            self.favorite = favorite
        }
    }

    /// The V1 folder shape (global `.unique(folderId)`). Frozen here so all
    /// prior versions can reference `VaultSchemaV1.StoredFolder.self` and keep
    /// their checksums stable when the live `StoredFolder` gains per-account
    /// composite uniqueness at V17. Same entity name, same shape — migration
    /// matches on entity name.
    @Model
    public final class StoredFolder {
        @Attribute(.unique) public var folderId: String
        public var accountProfileId: String
        /// EncString ciphertext.
        public var name: String

        public init(folderId: String, accountProfileId: String, name: String) {
            self.folderId = folderId
            self.accountProfileId = accountProfileId
            self.name = name
        }
    }
}

/// V1 plus `StoredCipher.fieldsJSON` (custom fields). Frozen like V1 — its
/// nested `StoredCipher` preserves the V2 shape so V3 can add the passkey
/// column via a lightweight migration.
public enum VaultSchemaV2: VersionedSchema {
    public static var versionIdentifier: Schema.Version { Schema.Version(2, 0, 0) }
    public static var models: [any PersistentModel.Type] {
        [VaultSchemaV11.StoredAccount.self, StoredCipher.self, VaultSchemaV1.StoredFolder.self]
    }

    /// The V2 cipher shape (V1 + `fieldsJSON`, no `fido2CredentialsJSON`).
    /// Only exists so the migration plan can describe V2; never instantiated.
    @Model
    public final class StoredCipher {
        @Attribute(.unique) public var cipherId: String
        public var accountProfileId: String
        public var type: Int
        public var name: String?
        public var notes: String?
        public var username: String?
        public var password: String?
        public var totp: String?
        public var uri: String?
        public var urisJSON: String?
        public var favorite: Bool
        public var folderId: String?
        public var organizationId: String?
        public var reprompt: Int?
        public var revisionDate: String?
        public var deletedDate: String?
        public var cardJSON: String?
        public var identityJSON: String?
        public var fieldsJSON: String?

        init(cipherId: String, accountProfileId: String, type: Int, favorite: Bool) {
            self.cipherId = cipherId
            self.accountProfileId = accountProfileId
            self.type = type
            self.favorite = favorite
        }
    }
}

/// V2 plus `StoredCipher.fido2CredentialsJSON` (passkeys). Frozen like V1/V2 —
/// its nested `StoredCipher` preserves the V3 shape so V4 can add the
/// attachments column via a lightweight migration.
public enum VaultSchemaV3: VersionedSchema {
    public static var versionIdentifier: Schema.Version { Schema.Version(3, 0, 0) }
    public static var models: [any PersistentModel.Type] {
        [VaultSchemaV11.StoredAccount.self, StoredCipher.self, VaultSchemaV1.StoredFolder.self]
    }

    /// The V3 cipher shape (V2 + `fido2CredentialsJSON`, no
    /// `attachmentsJSON`). Only exists so the migration plan can describe V3;
    /// never instantiated.
    @Model
    public final class StoredCipher {
        @Attribute(.unique) public var cipherId: String
        public var accountProfileId: String
        public var type: Int
        public var name: String?
        public var notes: String?
        public var username: String?
        public var password: String?
        public var totp: String?
        public var uri: String?
        public var urisJSON: String?
        public var favorite: Bool
        public var folderId: String?
        public var organizationId: String?
        public var reprompt: Int?
        public var revisionDate: String?
        public var deletedDate: String?
        public var cardJSON: String?
        public var identityJSON: String?
        public var fieldsJSON: String?
        public var fido2CredentialsJSON: String?

        init(cipherId: String, accountProfileId: String, type: Int, favorite: Bool) {
            self.cipherId = cipherId
            self.accountProfileId = accountProfileId
            self.type = type
            self.favorite = favorite
        }
    }
}

/// V3 plus `StoredCipher.attachmentsJSON`. Frozen like V1–V3 — its nested
/// `StoredCipher` preserves the V4 shape so V5 can add the collections
/// column via a lightweight migration.
public enum VaultSchemaV4: VersionedSchema {
    public static var versionIdentifier: Schema.Version { Schema.Version(4, 0, 0) }
    public static var models: [any PersistentModel.Type] {
        [VaultSchemaV11.StoredAccount.self, StoredCipher.self, VaultSchemaV1.StoredFolder.self]
    }

    /// The V4 cipher shape (V3 + `attachmentsJSON`, no `collectionIdsJSON`).
    /// Only exists so the migration plan can describe V4; never instantiated.
    @Model
    public final class StoredCipher {
        @Attribute(.unique) public var cipherId: String
        public var accountProfileId: String
        public var type: Int
        public var name: String?
        public var notes: String?
        public var username: String?
        public var password: String?
        public var totp: String?
        public var uri: String?
        public var urisJSON: String?
        public var favorite: Bool
        public var folderId: String?
        public var organizationId: String?
        public var reprompt: Int?
        public var revisionDate: String?
        public var deletedDate: String?
        public var cardJSON: String?
        public var identityJSON: String?
        public var fieldsJSON: String?
        public var fido2CredentialsJSON: String?
        public var attachmentsJSON: String?

        init(cipherId: String, accountProfileId: String, type: Int, favorite: Bool) {
            self.cipherId = cipherId
            self.accountProfileId = accountProfileId
            self.type = type
            self.favorite = favorite
        }
    }
}

/// The current versioned schema: V4 plus organization support —
/// `StoredCipher.collectionIdsJSON` and the new `StoredOrganization` /
/// `StoredCollection` models (added tables migrate lightweight). Bumping
/// this (and adding a `MigrationStage`) is how a model change migrates an
/// existing store instead of failing to open.
public enum VaultSchemaV5: VersionedSchema {
    public static var versionIdentifier: Schema.Version { Schema.Version(5, 0, 0) }
    public static var models: [any PersistentModel.Type] {
        [VaultSchemaV11.StoredAccount.self, StoredCipher.self, VaultSchemaV1.StoredFolder.self,
         VaultSchemaV9.StoredOrganization.self, VaultSchemaV9.StoredCollection.self]
    }

    /// The V5 cipher shape (V4 + `collectionIdsJSON`, **no** `creationDate` /
    /// `archivedDate`). Frozen so V5 hashes differently from V6 — without this,
    /// V5 and V6 shared the (now-extended) live `StoredCipher`, so the V5→V6
    /// lightweight stage was degenerate and threw at `ModelContainer` init,
    /// crashing the app on launch (Round 16).
    @Model
    public final class StoredCipher {
        @Attribute(.unique) public var cipherId: String
        public var accountProfileId: String
        public var type: Int
        public var name: String?
        public var notes: String?
        public var username: String?
        public var password: String?
        public var totp: String?
        public var uri: String?
        public var urisJSON: String?
        public var favorite: Bool
        public var folderId: String?
        public var organizationId: String?
        public var reprompt: Int?
        public var revisionDate: String?
        public var deletedDate: String?
        public var cardJSON: String?
        public var identityJSON: String?
        public var fieldsJSON: String?
        public var fido2CredentialsJSON: String?
        public var attachmentsJSON: String?
        public var collectionIdsJSON: String?

        init(cipherId: String, accountProfileId: String, type: Int, favorite: Bool) {
            self.cipherId = cipherId
            self.accountProfileId = accountProfileId
            self.type = type
            self.favorite = favorite
        }
    }
}

/// Adds `StoredCipher.creationDate` and `.archivedDate` (both optional) for the
/// sort-by-added and archive features. Bumping the version is mandatory: adding
/// properties to a model without a new schema version makes SwiftData reject
/// the store (the live model no longer matches the recorded v5), which surfaced
/// as a broken "Locked" state (no cached account → full sign-in) in Round 15.
public enum VaultSchemaV6: VersionedSchema {
    public static var versionIdentifier: Schema.Version { Schema.Version(6, 0, 0) }
    public static var models: [any PersistentModel.Type] {
        [VaultSchemaV11.StoredAccount.self, StoredCipher.self, VaultSchemaV1.StoredFolder.self,
         VaultSchemaV9.StoredOrganization.self, VaultSchemaV9.StoredCollection.self]
    }

    /// The V6/V7 cipher shape (V5 + `creationDate` / `archivedDate`, **no**
    /// `sshKeyJSON`). Frozen for the same reason V5 was: V6 and V7 both
    /// referenced the live `StoredCipher`, so adding `sshKeyJSON` to it for V8
    /// would change their checksums and make the V7→V8 stage degenerate
    /// (identical cipher shape → throws at `ModelContainer` init). This snapshot
    /// pins the pre-SSH shape; V7 reuses it (its only change from V6 is the
    /// added `StoredPendingWrite` table).
    @Model
    public final class StoredCipher {
        @Attribute(.unique) public var cipherId: String
        public var accountProfileId: String
        public var type: Int
        public var name: String?
        public var notes: String?
        public var username: String?
        public var password: String?
        public var totp: String?
        public var uri: String?
        public var urisJSON: String?
        public var favorite: Bool
        public var folderId: String?
        public var organizationId: String?
        public var reprompt: Int?
        public var revisionDate: String?
        public var creationDate: String?
        public var archivedDate: String?
        public var deletedDate: String?
        public var cardJSON: String?
        public var identityJSON: String?
        public var fieldsJSON: String?
        public var fido2CredentialsJSON: String?
        public var attachmentsJSON: String?
        public var collectionIdsJSON: String?

        init(cipherId: String, accountProfileId: String, type: Int, favorite: Bool) {
            self.cipherId = cipherId
            self.accountProfileId = accountProfileId
            self.type = type
            self.favorite = favorite
        }
    }
}

/// V6 plus the `StoredPendingWrite` offline-write queue table. Reuses V6's
/// frozen cipher shape (its only change from V6 is the new table), so bumping
/// the live `StoredCipher` for V8 leaves V7's checksum untouched.
public enum VaultSchemaV7: VersionedSchema {
    public static var versionIdentifier: Schema.Version { Schema.Version(7, 0, 0) }
    public static var models: [any PersistentModel.Type] {
        [VaultSchemaV11.StoredAccount.self, VaultSchemaV6.StoredCipher.self, VaultSchemaV1.StoredFolder.self,
         VaultSchemaV9.StoredOrganization.self, VaultSchemaV9.StoredCollection.self, StoredPendingWrite.self]
    }
}

/// V7 plus `StoredCipher.sshKeyJSON` (the cached SSH-key payload), so SSH-key
/// items survive an offline unlock and the ssh-agent can serve them from a
/// cache-rebuilt session. The live `StoredCipher` carries this column; V6/V7
/// keep the frozen pre-SSH shape, so the V7→V8 stage is a genuine (non-
/// degenerate) lightweight add.
public enum VaultSchemaV8: VersionedSchema {
    public static var versionIdentifier: Schema.Version { Schema.Version(8, 0, 0) }
    public static var models: [any PersistentModel.Type] {
        [VaultSchemaV11.StoredAccount.self, VaultSchemaV9.StoredCipher.self, VaultSchemaV1.StoredFolder.self,
         VaultSchemaV9.StoredOrganization.self, VaultSchemaV9.StoredCollection.self, StoredPendingWrite.self]
    }
}

/// V8 plus the `StoredIcon` custom-icon cache table. Also the last version
/// before **per-account uniqueness** (V10): the live `StoredCipher` /
/// `StoredOrganization` / `StoredCollection` used to carry a single-attribute
/// `.unique(id)`, so this version freezes those shapes as nested snapshots.
/// Without the freeze, changing the live models would silently mutate V9's
/// checksum and there would be nothing for the V9→V10 stage to migrate *from*.
public enum VaultSchemaV9: VersionedSchema {
    public static var versionIdentifier: Schema.Version { Schema.Version(9, 0, 0) }
    public static var models: [any PersistentModel.Type] {
        [VaultSchemaV11.StoredAccount.self, StoredCipher.self, VaultSchemaV1.StoredFolder.self,
         StoredOrganization.self, StoredCollection.self, StoredPendingWrite.self,
         StoredIcon.self]
    }

    /// Frozen V9 `StoredCipher`: the current columns with the old
    /// `.unique(cipherId)` constraint.
    @Model
    public final class StoredCipher {
        @Attribute(.unique) public var cipherId: String
        public var accountProfileId: String
        public var type: Int
        public var name: String?
        public var notes: String?
        public var username: String?
        public var password: String?
        public var totp: String?
        public var uri: String?
        public var urisJSON: String?
        public var favorite: Bool
        public var folderId: String?
        public var organizationId: String?
        public var reprompt: Int?
        public var revisionDate: String?
        public var creationDate: String?
        public var archivedDate: String?
        public var deletedDate: String?
        public var cardJSON: String?
        public var identityJSON: String?
        public var sshKeyJSON: String?
        public var fieldsJSON: String?
        public var fido2CredentialsJSON: String?
        public var attachmentsJSON: String?
        public var collectionIdsJSON: String?
        init(cipherId: String, accountProfileId: String, type: Int, favorite: Bool) {
            self.cipherId = cipherId
            self.accountProfileId = accountProfileId
            self.type = type
            self.favorite = favorite
        }
    }

    /// Frozen V9 `StoredOrganization` with the old `.unique(orgId)`.
    @Model
    public final class StoredOrganization {
        @Attribute(.unique) public var orgId: String
        public var accountProfileId: String
        public var name: String?
        public var wrappedKey: String?
        init(orgId: String, accountProfileId: String, name: String?, wrappedKey: String?) {
            self.orgId = orgId
            self.accountProfileId = accountProfileId
            self.name = name
            self.wrappedKey = wrappedKey
        }
    }

    /// Frozen V9 `StoredCollection` with the old `.unique(collectionId)`.
    @Model
    public final class StoredCollection {
        @Attribute(.unique) public var collectionId: String
        public var accountProfileId: String
        public var organizationId: String
        public var name: String
        public var readOnly: Bool
        init(collectionId: String, accountProfileId: String, organizationId: String, name: String, readOnly: Bool) {
            self.collectionId = collectionId
            self.accountProfileId = accountProfileId
            self.organizationId = organizationId
            self.name = name
            self.readOnly = readOnly
        }
    }
}

/// V9 with **per-account uniqueness**: `StoredCipher` / `StoredOrganization` /
/// `StoredCollection` move from `.unique(id)` to a composite
/// `#Unique(accountProfileId, id)`, so two locally-cached accounts that share
/// an organization on one server no longer upsert-overwrite each other's rows
/// (org items previously vanished from whichever account synced least
/// recently). The constraint only *relaxes*, so existing rows always satisfy
/// it. The live models carry the new shape.
public enum VaultSchemaV10: VersionedSchema {
    public static var versionIdentifier: Schema.Version { Schema.Version(10, 0, 0) }
    public static var models: [any PersistentModel.Type] {
        [VaultSchemaV11.StoredAccount.self, VaultSchemaV10.StoredCipher.self, VaultSchemaV1.StoredFolder.self,
         StoredOrganization.self, StoredCollection.self, StoredPendingWrite.self,
         StoredIcon.self]
    }

    /// Frozen V10 `StoredCipher`: the composite-unique shape *before* the
    /// per-cipher `key` column (V11). Freezing it here keeps V10's checksum
    /// stable when the live model gains `key`, so the V10→V11 stage has a
    /// genuine older shape to migrate *from* rather than a degenerate,
    /// identical one (which would make `ModelContainer` init throw).
    @Model
    public final class StoredCipher {
        #Unique<StoredCipher>([\.accountProfileId, \.cipherId])
        public var cipherId: String
        public var accountProfileId: String
        public var type: Int
        public var name: String?
        public var notes: String?
        public var username: String?
        public var password: String?
        public var totp: String?
        public var uri: String?
        public var urisJSON: String?
        public var favorite: Bool
        public var folderId: String?
        public var organizationId: String?
        public var reprompt: Int?
        public var revisionDate: String?
        public var creationDate: String?
        public var archivedDate: String?
        public var deletedDate: String?
        public var cardJSON: String?
        public var identityJSON: String?
        public var sshKeyJSON: String?
        public var fieldsJSON: String?
        public var fido2CredentialsJSON: String?
        public var attachmentsJSON: String?
        public var collectionIdsJSON: String?
        init(cipherId: String, accountProfileId: String, type: Int, favorite: Bool) {
            self.cipherId = cipherId
            self.accountProfileId = accountProfileId
            self.type = type
            self.favorite = favorite
        }
    }
}

/// V11 adds the optional `StoredCipher.key` column — the per-cipher content
/// key ("cipher key encryption") an item carries so its own fields decrypt
/// under it rather than the org/user key. Optional, so every existing row
/// already satisfies V11: a lightweight stage.
public enum VaultSchemaV11: VersionedSchema {
    public static var versionIdentifier: Schema.Version { Schema.Version(11, 0, 0) }
    public static var models: [any PersistentModel.Type] {
        [VaultSchemaV11.StoredAccount.self, VaultSchemaV17.StoredCipher.self, VaultSchemaV1.StoredFolder.self,
         StoredOrganization.self, StoredCollection.self, StoredPendingWrite.self,
         StoredIcon.self]
    }

    // Frozen account shape before explicit password-derivation salts.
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
            serverRevisionMs: Int64? = nil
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
        }
    }

}

/// V12 adds an optional password derivation salt. Old accounts keep nil and
/// continue deriving with their normalized email until a successful login.
public enum VaultSchemaV12: VersionedSchema {
    public static var versionIdentifier: Schema.Version { Schema.Version(12, 0, 0) }
    public static var models: [any PersistentModel.Type] {
        [StoredAccount.self, VaultSchemaV17.StoredCipher.self, VaultSchemaV1.StoredFolder.self,
         StoredOrganization.self, StoredCollection.self, StoredPendingWrite.self, StoredIcon.self]
    }

    // Frozen V12 account, before separate authentication metadata.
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
        public var protectedUserKey: String
        public var encryptedPrivateKey: String?
        public var lastSyncDate: Date?
        public var serverRevisionMs: Int64?
        public var masterPasswordSalt: String?

        public init(profileId: String, email: String, apiBaseURL: String, identityBaseURL: String,
                    kdfType: Int, kdfIterations: Int, kdfMemory: Int?, kdfParallelism: Int?,
                    protectedUserKey: String, encryptedPrivateKey: String?, lastSyncDate: Date?,
                    serverRevisionMs: Int64? = nil, masterPasswordSalt: String? = nil) {
            self.profileId = profileId; self.email = email
            self.apiBaseURL = apiBaseURL; self.identityBaseURL = identityBaseURL
            self.kdfType = kdfType; self.kdfIterations = kdfIterations
            self.kdfMemory = kdfMemory; self.kdfParallelism = kdfParallelism
            self.protectedUserKey = protectedUserKey; self.encryptedPrivateKey = encryptedPrivateKey
            self.lastSyncDate = lastSyncDate; self.serverRevisionMs = serverRevisionMs
            self.masterPasswordSalt = masterPasswordSalt
        }
    }
}

/// V13 separates authentication metadata from cached key-recovery parameters.
public enum VaultSchemaV13: VersionedSchema {
    public static var versionIdentifier: Schema.Version { Schema.Version(13, 0, 0) }
    public static var models: [any PersistentModel.Type] {
        [StoredAccount.self, VaultSchemaV17.StoredCipher.self, VaultSchemaV1.StoredFolder.self,
         StoredOrganization.self, StoredCollection.self, StoredPendingWrite.self, StoredIcon.self]
    }
}

/// V14 adds a durable delivery boundary without changing the older queue model.
public enum VaultSchemaV14: VersionedSchema {
    public static var versionIdentifier: Schema.Version { Schema.Version(14, 0, 0) }
    public static var models: [any PersistentModel.Type] {
        VaultSchemaV13.models + [StoredPendingWriteAttempt.self]
    }
}

/// V15 adds a separate durable account-key rotation journal; V14 stays frozen.
public enum VaultSchemaV15: VersionedSchema {
    public static var versionIdentifier: Schema.Version { Schema.Version(15, 0, 0) }
    public static var models: [any PersistentModel.Type] {
        VaultSchemaV14.models + [StoredKeyRotationAttempt.self]
    }
}

/// V16 archives resolved recovery records; it does not change V15's journal.
public enum VaultSchemaV16: VersionedSchema {
    public static var versionIdentifier: Schema.Version { Schema.Version(16, 0, 0) }
    public static var models: [any PersistentModel.Type] {
        VaultSchemaV15.models + [StoredKeyRotationReceipt.self]
    }
}

/// V17 gives `StoredFolder` per-account composite uniqueness, matching the
/// V10 change for ciphers/orgs/collections. Prior versions reference the
/// frozen `VaultSchemaV1.StoredFolder` (global `.unique(folderId)`); the live
/// model now uses `#Unique(accountProfileId, folderId)`. The constraint only
/// relaxes, so every existing row already satisfies V17 — a lightweight stage.
public enum VaultSchemaV17: VersionedSchema {
    public static var versionIdentifier: Schema.Version { Schema.Version(17, 0, 0) }
    public static var models: [any PersistentModel.Type] {
        // Explicit list (not chained from V16) because StoredFolder must be
        // the live composite-unique model, not the frozen VaultSchemaV1 shape
        // that V13-V16 reference.
        [StoredAccount.self, StoredCipher.self, StoredFolder.self,
         StoredOrganization.self, StoredCollection.self, StoredPendingWrite.self,
         StoredIcon.self, StoredPendingWriteAttempt.self,
         StoredKeyRotationAttempt.self, StoredKeyRotationReceipt.self]
    }

    /// Frozen shape shared by V11 through V17, before the password-history
    /// column. V11 to V16 name this type explicitly.
    @Model
    public final class StoredCipher {
        #Unique<StoredCipher>([\.accountProfileId, \.cipherId])
        public var cipherId: String
        public var accountProfileId: String
        public var type: Int
        public var name: String?
        public var notes: String?
        public var username: String?
        public var password: String?
        public var totp: String?
        public var uri: String?
        public var urisJSON: String?
        public var favorite: Bool
        public var folderId: String?
        public var organizationId: String?
        public var key: String?
        public var reprompt: Int?
        public var revisionDate: String?
        public var creationDate: String?
        public var archivedDate: String?
        public var deletedDate: String?
        public var cardJSON: String?
        public var identityJSON: String?
        public var sshKeyJSON: String?
        public var fieldsJSON: String?
        public var fido2CredentialsJSON: String?
        public var attachmentsJSON: String?
        public var collectionIdsJSON: String?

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
    }
}

/// V18 adds the optional `StoredCipher.passwordHistoryJSON` column, so edits
/// made from the cache keep an item's password history. Existing rows carry nil
/// until the full sync that follows a schema change: a lightweight stage.
public enum VaultSchemaV18: VersionedSchema {
    public static var versionIdentifier: Schema.Version { Schema.Version(18, 0, 0) }
    public static var models: [any PersistentModel.Type] {
        [StoredAccount.self, StoredCipher.self, StoredFolder.self,
         StoredOrganization.self, StoredCollection.self, StoredPendingWrite.self,
         StoredIcon.self, StoredPendingWriteAttempt.self,
         StoredKeyRotationAttempt.self, StoredKeyRotationReceipt.self]
    }
}

/// Migration plan for the vault cache. Each step adds optional columns or
/// whole new tables, so lightweight stages suffice.
public enum VaultMigrationPlan: SchemaMigrationPlan {
    public static var schemas: [any VersionedSchema.Type] {
        [VaultSchemaV1.self, VaultSchemaV2.self, VaultSchemaV3.self,
         VaultSchemaV4.self, VaultSchemaV5.self, VaultSchemaV6.self,
         VaultSchemaV7.self, VaultSchemaV8.self, VaultSchemaV9.self,
         VaultSchemaV10.self, VaultSchemaV11.self, VaultSchemaV12.self, VaultSchemaV13.self, VaultSchemaV14.self, VaultSchemaV15.self, VaultSchemaV16.self, VaultSchemaV17.self,
         VaultSchemaV18.self]
    }
    public static var stages: [MigrationStage] {
        [
            .lightweight(fromVersion: VaultSchemaV1.self, toVersion: VaultSchemaV2.self),
            .lightweight(fromVersion: VaultSchemaV2.self, toVersion: VaultSchemaV3.self),
            .lightweight(fromVersion: VaultSchemaV3.self, toVersion: VaultSchemaV4.self),
            .lightweight(fromVersion: VaultSchemaV4.self, toVersion: VaultSchemaV5.self),
            .lightweight(fromVersion: VaultSchemaV5.self, toVersion: VaultSchemaV6.self),
            .lightweight(fromVersion: VaultSchemaV6.self, toVersion: VaultSchemaV7.self),
            .lightweight(fromVersion: VaultSchemaV7.self, toVersion: VaultSchemaV8.self),
            .lightweight(fromVersion: VaultSchemaV8.self, toVersion: VaultSchemaV9.self),
            // Uniqueness only relaxes (`.unique(id)` → `#Unique(account, id)`),
            // so every existing row already satisfies V10 — a lightweight stage.
            .lightweight(fromVersion: VaultSchemaV9.self, toVersion: VaultSchemaV10.self),
            // V11 adds the optional StoredCipher.key column (cipher key
            // encryption); existing rows carry it as nil — a lightweight stage.
            .lightweight(fromVersion: VaultSchemaV10.self, toVersion: VaultSchemaV11.self),
            .lightweight(fromVersion: VaultSchemaV11.self, toVersion: VaultSchemaV12.self),
            .lightweight(fromVersion: VaultSchemaV12.self, toVersion: VaultSchemaV13.self),
            .lightweight(fromVersion: VaultSchemaV13.self, toVersion: VaultSchemaV14.self),
            .lightweight(fromVersion: VaultSchemaV14.self, toVersion: VaultSchemaV15.self),
            .lightweight(fromVersion: VaultSchemaV15.self, toVersion: VaultSchemaV16.self),
            // V17 relaxes StoredFolder uniqueness from global `.unique(folderId)`
            // to composite `#Unique(accountProfileId, folderId)`. Existing rows
            // already satisfy the relaxed constraint — a lightweight stage.
            .lightweight(fromVersion: VaultSchemaV16.self, toVersion: VaultSchemaV17.self),
            .lightweight(fromVersion: VaultSchemaV17.self, toVersion: VaultSchemaV18.self),
        ]
    }
}

/// The encrypted local vault cache. Content stays EncString ciphertext at
/// rest; the on-disk file is additionally marked
/// `completeUntilFirstUserAuthentication` (readable only after the device has
/// been unlocked once since boot) and excluded from iCloud/iTunes backups so
/// the wrapped key and KDF parameters never leave the device. Single-account
/// in v1.
@MainActor
public final class VaultStore {
    public let container: ModelContainer
    /// Sibling advisory lock for delivery/recovery across processes. No secrets
    /// are written to it; in-memory test stores need no filesystem lease.
    public let pendingDeliveryLockURL: URL?
    /// Shared by personal queue staging/delivery; exclusive for an account
    /// security action. Always acquired before the delivery lease.
    public let accountSecurityLockURL: URL?
    private var context: ModelContext { container.mainContext }
    enum PendingWritePersistenceStep { case begin, clear, acknowledge, resolve }
    var checkPendingWritePersistence: ((PendingWritePersistenceStep) throws -> Void)?
    var checkKeyRotationPersistence: (() throws -> Void)?
    var checkAccountRemovalPersistence: (() throws -> Void)?

    /// The cache's current schema version as a "major.minor.patch" string. The
    /// app records the version its cache was last fully synced under and, when
    /// this differs on a later launch, forces a full pull — a lightweight
    /// migration (a new optional column) leaves that column empty in existing
    /// rows until a sync rewrites them, and the unchanged-revision fast path
    /// would otherwise keep reusing the stale cache.
    public static var currentSchemaVersion: String {
        let v = VaultSchemaV18.versionIdentifier
        return "\(v.major).\(v.minor).\(v.patch)"
    }

    /// Opens the vault cache. When `appGroupIdentifier` is set, the store
    /// lives in the shared App Group container so the AutoFill extension can
    /// read the same vault; otherwise it uses the default per-app location.
    /// `directURL` overrides the location entirely (used by tests).
    public init(inMemory: Bool = false, appGroupIdentifier: String? = nil, directURL: URL? = nil) throws {
        let schema = Schema(versionedSchema: VaultSchemaV18.self)
        let configuration: ModelConfiguration
        if inMemory {
            configuration = ModelConfiguration("iWardenVault", schema: schema, isStoredInMemoryOnly: true)
        } else if let directURL {
            configuration = ModelConfiguration(schema: schema, url: directURL)
        } else if let appGroupIdentifier {
            guard let containerURL = FileManager.default
                .containerURL(forSecurityApplicationGroupIdentifier: appGroupIdentifier) else {
                throw VaultStoreError.appGroupUnavailable(appGroupIdentifier)
            }
            configuration = ModelConfiguration(
                schema: schema,
                url: containerURL.appending(path: "iWardenVault.store")
            )
        } else {
            configuration = ModelConfiguration("iWardenVault", schema: schema)
        }
        pendingDeliveryLockURL = inMemory ? nil : configuration.url.appendingPathExtension("delivery.lock")
        accountSecurityLockURL = inMemory ? nil : configuration.url.appendingPathExtension("security.lock")
        do {
            container = try ModelContainer(for: schema, migrationPlan: VaultMigrationPlan.self, configurations: [configuration])
        } catch {
            let isNewer = !inMemory && Self.isFromNewerVersion(at: configuration.url)
            let cause = error as NSError
            Self.logger.error("Couldn't open the vault store (newer version: \(isNewer)): \(cause.domain, privacy: .public) \(cause.code)")
            throw isNewer ? VaultStoreError.createdByNewerVersion : error
        }
        if !inMemory {
            VaultStore.hardenStoreFile(at: configuration.url)
        }
    }

    /// Whether the store records a schema version later than this build's.
    /// SwiftData itself reports only that the version is unknown, which a
    /// damaged store can cause too.
    private static func isFromNewerVersion(at url: URL) -> Bool {
        let metadata = try? NSPersistentStoreCoordinator.metadataForPersistentStore(ofType: NSSQLiteStoreType, at: url)
        let versions = metadata?[NSStoreModelVersionIdentifiersKey] as? [String] ?? []
        return versions.contains { $0.compare(currentSchemaVersion, options: .numeric) == .orderedDescending }
    }

    /// Filenames only — never store contents — may appear in these logs.
    private static let logger = Logger(subsystem: "net.1x0.iWarden", category: "VaultStore")

    /// Excludes the store (and its SQLite sidecars) from backups and, on iOS,
    /// raises the file-protection class. The cache content is already
    /// EncString ciphertext; this is defense in depth against a backup- or
    /// filesystem-level attacker recovering the wrapped key and KDF params.
    ///
    /// `completeUntilFirstUserAuthentication` is a deliberate downgrade from
    /// the app entitlement's `NSFileProtectionComplete` default: the AutoFill
    /// extension (and prewarmed/background launches of the app) must be able
    /// to open the store whenever the *user* can be asked to unlock the
    /// vault, and with `.complete` the file becomes unreadable every time the
    /// device merely locks its screen. Everything inside is ciphertext under
    /// the user key, so the class only gates access to the wrapped key and
    /// KDF parameters between boot and first unlock.
    ///
    /// Failures are logged (not thrown): the store still works and its
    /// content is encrypted, but a persistent failure here is worth noticing.
    static func hardenStoreFile(at url: URL) {
        let fileManager = FileManager.default
        let directory = url.deletingLastPathComponent()
        let base = url.lastPathComponent
        let files = [base, base + "-wal", base + "-shm"].map { directory.appendingPathComponent($0) }
        for file in files where fileManager.fileExists(atPath: file.path) {
            var mutable = file
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            do {
                try mutable.setResourceValues(values)
            } catch {
                Self.logger.error(
                    "Failed to exclude \(file.lastPathComponent, privacy: .public) from backup: \(String(describing: error), privacy: .public)"
                )
            }
            #if os(iOS)
            do {
                try fileManager.setAttributes(
                    [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                    ofItemAtPath: file.path
                )
            } catch {
                Self.logger.error(
                    "Failed to set file protection on \(file.lastPathComponent, privacy: .public): \(String(describing: error), privacy: .public)"
                )
            }
            #endif
        }
    }

    /// The cached account, if any. With multiple accounts this returns the
    /// most recently synced row (deterministic ordering by lastSyncDate,
    /// falling back to profileId for ties); callers that know the account use
    /// ``account(profileId:)``. Previously returned `.first` with no sort —
    /// whatever SQLite happened to return first.
    public func account() throws -> StoredAccount? {
        var descriptor = FetchDescriptor<StoredAccount>(
            sortBy: [SortDescriptor(\.lastSyncDate, order: .reverse), SortDescriptor(\.profileId)]
        )
        descriptor.fetchLimit = 1
        return try context.fetch(descriptor).first
    }

    /// All cached accounts (multi-account switching).
    public func accounts() throws -> [StoredAccount] {
        try context.fetch(FetchDescriptor<StoredAccount>())
    }

    /// The cached account for a specific profile id, if present.
    public func account(profileId: String) throws -> StoredAccount? {
        try context.fetch(FetchDescriptor<StoredAccount>(
            predicate: #Predicate { $0.profileId == profileId }
        )).first
    }

    /// Removes one account and all of its cached vault data, leaving other
    /// accounts intact (per-account sign-out). The app retains exclusive
    /// security and delivery access through the cache and Keychain cleanup.
    ///
    /// Refuses while a key rotation is unconfirmed, because this device may hold
    /// the only complete copy of the vault. `discardingKeyRotation` removes that
    /// record too; pass it only after the user has confirmed losing it.
    public func deleteAccount(profileId: String, discardingKeyRotation: Bool = false) throws {
        if !discardingKeyRotation { try requireNoKeyRotation(profileId: profileId) }
        do {
            if discardingKeyRotation {
                for attempt in try context.fetch(FetchDescriptor<StoredKeyRotationAttempt>(
                    predicate: #Predicate { $0.accountProfileId == profileId }
                )) { context.delete(attempt) }
            }
            for account in try context.fetch(FetchDescriptor<StoredAccount>(
                predicate: #Predicate { $0.profileId == profileId }
            )) { context.delete(account) }
            try deleteVault(profileId: profileId)
            // Resync only replaces vault contents. These rows are removed
            // together with the account during sign-out.
            for write in try context.fetch(FetchDescriptor<StoredPendingWrite>(
                predicate: #Predicate { $0.accountProfileId == profileId }
            )) { context.delete(write) }
            for icon in try context.fetch(FetchDescriptor<StoredIcon>(
                predicate: #Predicate { $0.accountProfileId == profileId }
            )) { context.delete(icon) }
            if let attempt = try pendingWriteAttempt(profileId: profileId) { context.delete(attempt) }
            for receipt in try context.fetch(FetchDescriptor<StoredKeyRotationReceipt>(
                predicate: #Predicate { $0.accountProfileId == profileId })) { context.delete(receipt) }
            try checkAccountRemovalPersistence?()
            try context.save()
        } catch {
            context.rollback()
            throw error
        }
    }

    // MARK: - Custom icons

    /// The cached icon row for an item, or nil when none.
    public func icon(profileId: String, itemId: String) throws -> StoredIcon? {
        let key = "\(profileId)|\(itemId)"
        return try context.fetch(FetchDescriptor<StoredIcon>(
            predicate: #Predicate { $0.iconKey == key }
        )).first
    }

    /// Inserts or replaces an item's cached icon.
    public func upsertIcon(profileId: String, itemId: String, attachmentId: String, encryptedPNG: String) throws {
        if let existing = try icon(profileId: profileId, itemId: itemId) {
            existing.attachmentId = attachmentId
            existing.encryptedPNG = encryptedPNG
        } else {
            context.insert(StoredIcon(
                accountProfileId: profileId, itemId: itemId,
                attachmentId: attachmentId, encryptedPNG: encryptedPNG
            ))
        }
        try context.save()
    }

    /// Removes an item's cached icon (the server attachment is deleted through
    /// the normal attachment path by the caller).
    public func deleteIcon(profileId: String, itemId: String) throws {
        if let existing = try icon(profileId: profileId, itemId: itemId) {
            context.delete(existing)
            try context.save()
        }
    }

    /// Saves a freshly synced session, replacing only *this* account's row and
    /// cached vault and leaving any other accounts intact (multi-account).
    public func saveSession(
        profileId: String,
        email: String,
        environment: ServerEnvironment,
        kdf: PreloginResponse,
        protectedUserKey: String,
        encryptedPrivateKey: String?,
        sync: SyncResponse,
        syncDate: Date,
        serverRevisionMs: Int64? = nil,
        authenticationKdf: PreloginResponse? = nil
    ) throws {
        try requireNoKeyRotation(profileId: profileId)
        try stageSessionReplacement(profileId: profileId, email: email, environment: environment,
            kdf: kdf, protectedUserKey: protectedUserKey, encryptedPrivateKey: encryptedPrivateKey,
            sync: sync, syncDate: syncDate, serverRevisionMs: serverRevisionMs, authenticationKdf: authenticationKdf)
        try context.save()
    }

    private func stageSessionReplacement(profileId: String, email: String, environment: ServerEnvironment,
        kdf: PreloginResponse, protectedUserKey: String, encryptedPrivateKey: String?, sync: SyncResponse,
        syncDate: Date, serverRevisionMs: Int64?, authenticationKdf: PreloginResponse?) throws {
        for existing in try context.fetch(FetchDescriptor<StoredAccount>(
            predicate: #Predicate { $0.profileId == profileId }
        )) { context.delete(existing) }
        try deleteVault(profileId: profileId)
        context.insert(StoredAccount(
            profileId: profileId,
            email: email,
            apiBaseURL: environment.apiBaseURL.absoluteString,
            identityBaseURL: environment.identityBaseURL.absoluteString,
            kdfType: kdf.kdf,
            kdfIterations: Int(kdf.kdfIterations),
            kdfMemory: kdf.kdfMemory.map(Int.init),
            kdfParallelism: kdf.kdfParallelism.map(Int.init),
            protectedUserKey: protectedUserKey,
            encryptedPrivateKey: encryptedPrivateKey,
            lastSyncDate: syncDate,
            serverRevisionMs: serverRevisionMs,
            masterPasswordSalt: kdf.masterPasswordSalt,
            authenticationKdfJSON: try authenticationKdf.map { try JSONEncoder().encode($0) }
        ))
        insertVault(profileId: profileId, sync: sync)
        try overlayPendingWrites(profileId: profileId)
    }

    /// Refreshes the cached vault contents after a sync, leaving account
    /// credentials untouched.
    public func replaceVault(profileId: String, sync: SyncResponse, syncDate: Date, serverRevisionMs: Int64? = nil) throws {
        try requireNoKeyRotation(profileId: profileId)
        try stageVaultReplacement(profileId: profileId, sync: sync, syncDate: syncDate, serverRevisionMs: serverRevisionMs)
        try context.save()
    }

    private func stageVaultReplacement(profileId: String, sync: SyncResponse, syncDate: Date, serverRevisionMs: Int64?) throws {
        // Refresh only this account's vault; other accounts' caches are left
        // untouched.
        try deleteVault(profileId: profileId)
        insertVault(profileId: profileId, sync: sync)
        if let account = try account(profileId: profileId) {
            account.lastSyncDate = syncDate
            if let serverRevisionMs {
                account.serverRevisionMs = serverRevisionMs
            }
        }
        // Last: it clears the revision if any edits are unsent.
        try overlayPendingWrites(profileId: profileId)
    }

    /// Preserve optimistic offline edits when a pull succeeds after a failed
    /// drain. The server snapshot is not authoritative for unsent intents.
    ///
    /// The rows then differ from the server's, and stay that way if an edit is
    /// refused or dropped, so the account no longer matches any revision. Only
    /// a pull with nothing left to overlay sets one again.
    private func overlayPendingWrites(profileId: String) throws {
        let writes = try pendingWrites(profileId: profileId)
        guard !writes.isEmpty else { return }
        try account(profileId: profileId)?.serverRevisionMs = nil
        for write in writes {
            let cipherId = write.cipherId
            let existing = try context.fetch(FetchDescriptor<StoredCipher>(
                predicate: #Predicate { $0.accountProfileId == profileId && $0.cipherId == cipherId }
            ))
            if write.operation == PendingWriteOperation.softDelete.rawValue {
                for row in existing { row.deletedDate = ISO8601DateFormatter().string(from: write.queuedAt) }
                continue
            }
            guard let payload = write.payloadJSON,
                  var object = try? JSONSerialization.jsonObject(with: Data(payload.utf8)) as? [String: Any] else { continue }
            object["id"] = cipherId
            object["revisionDate"] = write.baseRevisionDate
            guard let data = try? JSONSerialization.data(withJSONObject: object),
                  let cipher = try? JSONDecoder().decode(Cipher.self, from: data) else { continue }
            let overlay = StoredCipher(accountProfileId: profileId, cipher: cipher)
            // These server-managed fields are not part of a write request.
            if let previous = existing.first {
                overlay.creationDate = previous.creationDate
                overlay.archivedDate = previous.archivedDate
                overlay.attachmentsJSON = previous.attachmentsJSON
                // An edit queued from a row without history says nothing about
                // it. Keep what the server sent, so the next edit has it.
                if previous.key == overlay.key, previous.organizationId == overlay.organizationId {
                    overlay.passwordHistoryJSON = PasswordHistoryEntry.merged(overlay.passwordHistory, previous.passwordHistory)
                        .flatMap { try? JSONEncoder().encode($0) }.map { String(decoding: $0, as: UTF8.self) }
                }
            }
            for row in existing { context.delete(row) }
            context.insert(overlay)
        }
    }

    /// Rebuild the encrypted optimistic view after a durable write was retained.
    public func reapplyPendingWrites(profileId: String) throws {
        do {
            try overlayPendingWrites(profileId: profileId)
            try context.save()
        } catch { context.rollback(); throw error }
    }

    /// Inserts or replaces a single cipher in the cache (by id), leaving the
    /// rest untouched. Lets a write made outside a full sync — e.g. a passkey
    /// registered in the AutoFill extension — appear immediately, before the
    /// next sync refreshes the whole vault.
    public func upsertCipher(profileId: String, cipher: Cipher) throws {
        try requireNoKeyRotation(profileId: profileId)
        let cipherId = cipher.id
        let existing = try context.fetch(FetchDescriptor<StoredCipher>(
            predicate: #Predicate { $0.accountProfileId == profileId && $0.cipherId == cipherId }
        ))
        for stale in existing { context.delete(stale) }
        context.insert(StoredCipher(accountProfileId: profileId, cipher: cipher))
        try context.save()
    }

    public func ciphers(profileId: String) throws -> [StoredCipher] {
        try requireNoKeyRotation(profileId: profileId)
        return try context.fetch(FetchDescriptor<StoredCipher>(
            predicate: #Predicate { $0.accountProfileId == profileId }
        ))
    }

    public func folders(profileId: String) throws -> [StoredFolder] {
        try context.fetch(FetchDescriptor<StoredFolder>(
            predicate: #Predicate { $0.accountProfileId == profileId }
        ))
    }

    public func organizations(profileId: String) throws -> [StoredOrganization] {
        try context.fetch(FetchDescriptor<StoredOrganization>(
            predicate: #Predicate { $0.accountProfileId == profileId }
        ))
    }

    public func collections(profileId: String) throws -> [StoredCollection] {
        try context.fetch(FetchDescriptor<StoredCollection>(
            predicate: #Predicate { $0.accountProfileId == profileId }
        ))
    }

    /// Wipes the cache (sign-out).
    public func clear() throws {
        guard try ModelContext(container).fetchCount(FetchDescriptor<StoredKeyRotationAttempt>()) == 0 else {
            throw KeyRotationRecoveryError.required
        }
        do {
            try deleteAll()
            try checkAccountRemovalPersistence?()
            try context.save()
        } catch {
            context.rollback()
            throw error
        }
    }

    private func insertVault(profileId: String, sync: SyncResponse) {
        for cipher in sync.ciphers {
            context.insert(StoredCipher(accountProfileId: profileId, cipher: cipher))
        }
        for folder in sync.folders {
            context.insert(StoredFolder(folderId: folder.id, accountProfileId: profileId, name: folder.name))
        }
        for organization in sync.profile.organizations ?? [] {
            context.insert(StoredOrganization(
                orgId: organization.id,
                accountProfileId: profileId,
                name: organization.name,
                wrappedKey: organization.key
            ))
        }
        for collection in sync.collections ?? [] {
            context.insert(StoredCollection(
                collectionId: collection.id,
                accountProfileId: profileId,
                organizationId: collection.organizationId,
                name: collection.name,
                readOnly: collection.readOnly ?? false
            ))
        }
    }

    /// Marks a cached cipher as trashed locally (the optimistic apply of a
    /// queued offline soft-delete). The server-side delete happens on drain.
    public func softDeleteCipherLocally(profileId: String, cipherId: String, deletedDate: String) throws {
        for cipher in try context.fetch(FetchDescriptor<StoredCipher>(
            predicate: #Predicate { $0.accountProfileId == profileId && $0.cipherId == cipherId }
        )) {
            cipher.deletedDate = deletedDate
        }
        try context.save()
    }

    // MARK: Offline-write queue

    public func pendingWriteAttempt(profileId: String) throws -> StoredPendingWriteAttempt? {
        try context.fetch(FetchDescriptor<StoredPendingWriteAttempt>(
            predicate: #Predicate { $0.accountProfileId == profileId }
        )).first
    }

    /// Must finish saving before any network mutation. A pre-existing attempt
    /// blocks new deliveries, including after process death/relaunch.
    public func beginPendingWriteAttempt(profileId: String, operation: PendingWriteOperation,
                                        cipherId: String, payloadJSON: String?, writeIds: [String]? = nil) throws -> String {
        try requireNoKeyRotation(profileId: profileId)
        guard try pendingWriteAttempt(profileId: profileId) == nil else {
            throw VaultStoreError.pendingWriteAttemptExists
        }
        let queued = try pendingWrites(profileId: profileId)
        let existing = Set(queued.map(\.writeId))
        let ids: [String]
        let newWrite: StoredPendingWrite?
        if let writeIds {
            guard !writeIds.isEmpty, Set(writeIds).count == writeIds.count,
                  Set(writeIds).isSubset(of: existing) else { throw VaultStoreError.invalidPendingWriteAttempt }
            ids = writeIds; newWrite = nil
        } else {
            // Extension creates need one atomic intent + boundary save. A
            // failed boundary must not leave an unsent automatic retry behind.
            guard queued.isEmpty else { throw VaultStoreError.pendingWriteAttemptExists }
            guard operation == .create else { throw VaultStoreError.invalidPendingWriteAttempt }
            let write = StoredPendingWrite(accountProfileId: profileId, sequence: 0,
                operation: operation.rawValue, cipherId: cipherId, payloadJSON: payloadJSON, baseRevisionDate: nil)
            ids = [write.writeId]; newWrite = write
        }
        let attempt = StoredPendingWriteAttempt(accountProfileId: profileId, operation: operation,
            cipherId: cipherId, payloadJSON: payloadJSON,
            writeIdsJSON: String(decoding: try JSONEncoder().encode(ids), as: UTF8.self))
        let id = attempt.attemptId
        do {
            if let newWrite { context.insert(newWrite) }
            context.insert(attempt)
            try checkPendingWritePersistence?(.begin)
            try context.save()
        } catch { context.rollback(); throw error }
        return id
    }

    /// Only for a definite rejection, or an explicit recovery decision. Never
    /// clear an attempt merely because its task/connection was cancelled.
    public func clearPendingWriteAttempt(profileId: String, attemptId: String) throws {
        guard let attempt = try pendingWriteAttempt(profileId: profileId), attempt.attemptId == attemptId else {
            throw VaultStoreError.pendingWriteAttemptChanged
        }
        context.delete(attempt)
        do {
            try checkPendingWritePersistence?(.clear)
            try context.save()
        } catch { context.rollback(); throw error }
    }

    /// Acknowledges the immutable batch in ONE save. A persistence failure leaves
    /// its durable boundary intact, so the next drain cannot duplicate a create.
    /// Later edits queued while a create was in flight follow its server ID.
    /// Later edits queued while an update was in flight, and based on the same
    /// revision, follow the revision that update produced: otherwise the server
    /// would reject them as conflicting with this device's own change.
    public func acknowledgePendingWriteAttempt(profileId: String, attemptId: String,
                                               createdCipher: Cipher? = nil, mirrorCreatedCipher: Bool = true,
                                               updatedRevision: String? = nil, replacing baseRevision: String? = nil) throws {
        // Sign-out may already have removed all this account's state. A late
        // success must not recreate it or disturb a newer attempt.
        guard let attempt = try pendingWriteAttempt(profileId: profileId) else { return }
        guard attempt.attemptId == attemptId else { throw VaultStoreError.pendingWriteAttemptChanged }
        let ids = Set(try attempt.writeIds())
        let queued = try pendingWrites(profileId: profileId)
        do {
            for write in queued where ids.contains(write.writeId) { context.delete(write) }
            if let updatedRevision {
                for later in queued where !ids.contains(later.writeId) && later.cipherId == attempt.cipherId
                    && later.baseRevisionDate == baseRevision {
                    later.baseRevisionDate = updatedRevision
                }
            }
            if let cipher = createdCipher {
                guard !cipher.id.isEmpty else { throw VaultStoreError.invalidPendingWriteAttempt }
                if attempt.cipherId.hasPrefix("local-") {
                    for later in queued where !ids.contains(later.writeId) && later.cipherId == attempt.cipherId {
                        later.cipherId = cipher.id
                        later.baseRevisionDate = cipher.revisionDate
                    }
                    if mirrorCreatedCipher {
                        let oldId = attempt.cipherId
                        for row in try context.fetch(FetchDescriptor<StoredCipher>(
                            predicate: #Predicate { $0.accountProfileId == profileId && $0.cipherId == oldId }
                        )) { context.delete(row) }
                    }
                }
                if mirrorCreatedCipher {
                    let serverId = cipher.id
                    for row in try context.fetch(FetchDescriptor<StoredCipher>(
                        predicate: #Predicate { $0.accountProfileId == profileId && $0.cipherId == serverId }
                    )) { context.delete(row) }
                    context.insert(StoredCipher(accountProfileId: profileId, cipher: cipher))
                    try overlayPendingWrites(profileId: profileId)
                }
            }
            context.delete(attempt)
            try checkPendingWritePersistence?(.acknowledge)
            try context.save()
        } catch { context.rollback(); throw error }
    }

    /// Explicit recovery, after the caller validates a fresh authenticated
    /// server snapshot and obtains the delivery lease. Retry may duplicate a
    /// remotely committed create; it must be confirmed as such by the user.
    public func resolvePendingWriteAttempt(profileId: String, attemptId: String,
                                           retry: Bool, serverSnapshot: SyncResponse) throws {
        guard serverSnapshot.profile.id == profileId,
              let attempt = try pendingWriteAttempt(profileId: profileId), attempt.attemptId == attemptId else {
            throw VaultStoreError.pendingWriteAttemptChanged
        }
        let queued = try pendingWrites(profileId: profileId)
        let ids = Set(try attempt.writeIds())
        guard !ids.isEmpty, ids.isSubset(of: Set(queued.map(\.writeId))) else {
            throw VaultStoreError.invalidPendingWriteAttempt
        }
        let replacement: StoredPendingWrite?
        if retry {
            guard let operation = PendingWriteOperation(rawValue: attempt.operation) else {
                throw VaultStoreError.invalidPendingWriteAttempt
            }
            if operation != .softDelete {
                guard let payload = attempt.payloadJSON,
                      (try? JSONDecoder().decode(CipherWriteRequest.self, from: Data(payload.utf8))) != nil else {
                    throw VaultStoreError.invalidPendingWriteAttempt
                }
            }
            let batch = queued.filter { ids.contains($0.writeId) }
            // batch is non-empty: the guard above ensures ids is non-empty and
            // every id exists in queued. Use compactMap+min to avoid force-unwrap.
            guard let minSequence = batch.map(\.sequence).min(),
                  let minQueuedAt = batch.map(\.queuedAt).min() else {
                throw VaultStoreError.invalidPendingWriteAttempt
            }
            // A conflict-copy retry must remain a create, rather than replaying
            // the original update against an unrelated current server version.
            let target = operation == .create && !attempt.cipherId.hasPrefix("local-")
                ? "local-recovery-\(UUID())" : attempt.cipherId
            replacement = StoredPendingWrite(accountProfileId: profileId,
                sequence: minSequence, operation: operation.rawValue,
                cipherId: target, payloadJSON: attempt.payloadJSON,
                baseRevisionDate: operation == .update ? batch.first?.baseRevisionDate : nil,
                queuedAt: minQueuedAt)
        } else { replacement = nil }
        do {
            for write in queued where ids.contains(write.writeId) { context.delete(write) }
            if let replacement { context.insert(replacement) }
            context.delete(attempt)
            try stageVaultReplacement(profileId: profileId, sync: serverSnapshot, syncDate: .now, serverRevisionMs: nil)
            try checkPendingWritePersistence?(.resolve)
            try context.save()
        } catch { context.rollback(); throw error }
    }

    /// Discard one unsent/unreadable intent only if its exact reviewed bytes
    /// still match. This cannot clear any in-flight/uncertain delivery batch.
    public func discardPendingWrite(profileId: String, writeId: String, cipherId: String,
                                    operation: Int, payloadJSON: String?, serverSnapshot: SyncResponse) throws {
        guard serverSnapshot.profile.id == profileId,
              try pendingWriteAttempt(profileId: profileId) == nil,
              let write = try pendingWrites(profileId: profileId).first(where: { $0.writeId == writeId }),
              write.cipherId == cipherId, write.operation == operation, write.payloadJSON == payloadJSON else {
            throw VaultStoreError.pendingWriteAttemptChanged
        }
        do {
            context.delete(write)
            try stageVaultReplacement(profileId: profileId, sync: serverSnapshot, syncDate: .now, serverRevisionMs: nil)
            try checkPendingWritePersistence?(.resolve)
            try context.save()
        } catch { context.rollback(); throw error }
    }

    // MARK: Durable key-rotation intent

    /// Online mutations retain this lease through their remote and local
    /// work. Validate the original account again after acquisition suspends.
    public func acquireSharedAccountSecurityAccess(timeout: Duration = .seconds(30)) async throws -> ProcessFileLock.Lease? {
        guard let url = accountSecurityLockURL else { return nil } // In-memory stores have no other process.
        do { return try await ProcessFileLock.acquire(at: url, mode: .shared, timeout: timeout) }
        catch ProcessFileLock.Failure.timeout { throw VaultStoreError.accountSecurityActionInProgress }
    }

    /// Synchronous credential delivery uses a single nonblocking attempt.
    /// Validate the original account while this lease covers the result.
    public func withSharedAccountSecurityAccess<T>(_ deliver: () throws -> T) throws -> T {
        guard let url = accountSecurityLockURL else { return try deliver() }
        return try ProcessFileLock.withLock(at: url, mode: .shared, timeout: .zero, deliver)
    }

    /// Fresh persisted reads are essential: a warmed app/extension context may
    /// predate another process's journal. Any row fences the account, including
    /// an unknown/malformed record; decoding failure must never mean absence.
    public func requireNoKeyRotation(profileId: String) throws {
        let fresh = ModelContext(container)
        fresh.autosaveEnabled = false
        let predicate = #Predicate<StoredKeyRotationAttempt> { $0.accountProfileId == profileId }
        if try context.fetchCount(FetchDescriptor(predicate: predicate)) > 0
            || fresh.fetchCount(FetchDescriptor(predicate: predicate)) > 0 {
            throw KeyRotationRecoveryError.required
        }
    }

    public func keyRotationAttempt(profileId: String) throws -> KeyRotationAttempt? {
        let fresh = ModelContext(container)
        fresh.autosaveEnabled = false
        let rows = try fresh.fetch(FetchDescriptor<StoredKeyRotationAttempt>(
            predicate: #Predicate { $0.accountProfileId == profileId }))
        guard let row = rows.first else { return nil }
        guard rows.count == 1, row.formatVersion == 1, UUID(uuidString: row.attemptId) != nil,
              let account = try? JSONDecoder().decode(KeyRotationAccount.self, from: row.accountJSON),
              account.profileId == profileId,
              Self.validRotationCiphertext(row.candidateProtectedUserKey),
              Self.validRotationCiphertext(row.encryptedRecoverySnapshot), row.payloadSHA256.count == 32 else {
            throw KeyRotationRecoveryError.invalidRecord
        }
        return KeyRotationAttempt(attemptId: row.attemptId, account: account,
            candidateProtectedUserKey: row.candidateProtectedUserKey,
            encryptedRecoverySnapshot: row.encryptedRecoverySnapshot,
            payloadSHA256: row.payloadSHA256, startedAt: row.startedAt)
    }

    /// Caller owns exclusive security THEN delivery access through remote work.
    /// Save BEFORE transmission. No plaintext rotation payload/authentication
    /// hash is accepted by this API, and nothing retries or clears it on its own.
    @discardableResult
    public func beginKeyRotation(account: KeyRotationAccount, candidateProtectedUserKey: String,
                                 encryptedRecoverySnapshot: String, payloadSHA256: Data) throws -> String {
        guard accountSecurityLockURL != nil, pendingDeliveryLockURL != nil else { throw KeyRotationRecoveryError.unavailable }
        try requireNoKeyRotation(profileId: account.profileId)
        guard !account.profileId.isEmpty, !account.email.isEmpty,
              Self.validRotationCiphertext(candidateProtectedUserKey),
              candidateProtectedUserKey != account.protectedUserKey,
              Self.validRotationCiphertext(encryptedRecoverySnapshot),
              encryptedRecoverySnapshot.utf8.count <= 32 * 1024 * 1024,
              payloadSHA256.count == 32 else { throw KeyRotationRecoveryError.invalidRecord }
        let fresh = ModelContext(container)
        fresh.autosaveEnabled = false
        let profileId = account.profileId
        guard let stored = try fresh.fetch(FetchDescriptor<StoredAccount>(predicate: #Predicate { $0.profileId == profileId })).first,
              try KeyRotationAccount(stored) == account else { throw KeyRotationRecoveryError.accountChanged }
        guard try !hasPendingPersonalChanges(profileId: profileId) else { throw KeyRotationRecoveryError.pendingChanges }
        let row = StoredKeyRotationAttempt(accountProfileId: profileId,
            accountJSON: try JSONEncoder().encode(account), candidateProtectedUserKey: candidateProtectedUserKey,
            encryptedRecoverySnapshot: encryptedRecoverySnapshot, payloadSHA256: payloadSHA256)
        do {
            context.insert(row)
            try checkKeyRotationPersistence?()
            try context.save()
            return row.attemptId
        } catch { context.rollback(); throw error }
    }

    /// Removes the record of a rotation the server refused. Caller still holds
    /// the access it began with, and has read a snapshot AFTER the refusal that
    /// has the original keys and every original item under them. A lost reply
    /// or an unconfirmed refusal must keep the record.
    public func clearRefusedKeyRotation(profileId: String, attemptId: String) throws {
        guard let row = try context.fetch(FetchDescriptor<StoredKeyRotationAttempt>(
            predicate: #Predicate { $0.accountProfileId == profileId })).first, row.attemptId == attemptId else {
            throw KeyRotationRecoveryError.accountChanged
        }
        do {
            context.delete(row)
            try checkKeyRotationPersistence?()
            try context.save()
        } catch { context.rollback(); throw error }
    }

    /// Caller holds exclusive security then delivery access, has freshly
    /// authenticated this candidate key and removed stale quick-unlock custody.
    /// Archive + canonical cache + fence removal are ONE durable transaction.
    public func reconcileKeyRotation(profileId: String, attemptId: String, environment: ServerEnvironment,
        kdf: PreloginResponse, authenticationKdf: PreloginResponse, protectedUserKey: String,
        encryptedPrivateKey: String?, sync: SyncResponse, serverRevisionMs: Int64?) throws {
        let fresh = ModelContext(container)
        fresh.autosaveEnabled = false
        guard let attempt = try keyRotationAttempt(profileId: profileId), attempt.attemptId == attemptId,
              sync.profile.id == profileId, sync.profile.email.lowercased() == attempt.account.email.lowercased(),
              environment.apiBaseURL == attempt.account.apiBaseURL,
              environment.identityBaseURL == attempt.account.identityBaseURL,
              protectedUserKey == attempt.candidateProtectedUserKey, sync.protectedUserKey == protectedUserKey,
              kdf == attempt.account.unlockParameters, authenticationKdf == attempt.account.authenticationParameters,
              let stored = try fresh.fetch(FetchDescriptor<StoredAccount>(predicate: #Predicate { $0.profileId == profileId })).first,
              try KeyRotationAccount(stored) == attempt.account else {
            throw KeyRotationRecoveryError.accountChanged
        }
        guard try !hasPendingPersonalChanges(profileId: profileId) else { throw KeyRotationRecoveryError.pendingChanges }
        guard let row = try context.fetch(FetchDescriptor<StoredKeyRotationAttempt>(
            predicate: #Predicate { $0.accountProfileId == profileId })).first, row.attemptId == attemptId,
            try context.fetchCount(FetchDescriptor<StoredKeyRotationReceipt>(predicate: #Predicate { $0.attemptId == attemptId })) == 0 else {
            throw KeyRotationRecoveryError.accountChanged
        }
        do {
            context.insert(StoredKeyRotationReceipt(attemptId: attemptId, accountProfileId: profileId,
                encryptedRecoveryJSON: try JSONEncoder().encode(attempt)))
            try stageSessionReplacement(profileId: profileId, email: sync.profile.email, environment: environment,
                kdf: kdf, protectedUserKey: protectedUserKey, encryptedPrivateKey: encryptedPrivateKey,
                sync: sync, syncDate: .now, serverRevisionMs: serverRevisionMs, authenticationKdf: authenticationKdf)
            context.delete(row)
            try checkKeyRotationPersistence?()
            try context.save()
        } catch { context.rollback(); throw error }
    }

    public func keyRotationRecoveryCopies(profileId: String) throws -> [Data] {
        let fresh = ModelContext(container)
        fresh.autosaveEnabled = false
        return try fresh.fetch(FetchDescriptor<StoredKeyRotationReceipt>(
            predicate: #Predicate { $0.accountProfileId == profileId }, sortBy: [SortDescriptor(\.reconciledAt)]))
            .map(\.encryptedRecoveryJSON)
    }

    private static func validRotationCiphertext(_ value: String) -> Bool {
        guard let enc = try? EncString(parsing: value), case .aesCbc256Hmac = enc else { return false }
        return true
    }

    /// Appends an offline write to the account's queue, after any existing
    /// entries (drain order is `sequence` ascending).
    public func appendPendingWrite(
        accountProfileId: String,
        operation: PendingWriteOperation,
        cipherId: String,
        payloadJSON: String?,
        baseRevisionDate: String?,
        validateAccount: () throws -> Void = {}
    ) throws -> StoredPendingWrite {
        if let url = accountSecurityLockURL {
            do {
                return try ProcessFileLock.withLock(at: url, mode: .shared, timeout: .zero) {
                    try validateAccount()
                    return try appendPersonalIntent(accountProfileId: accountProfileId, operation: operation,
                        cipherId: cipherId, payloadJSON: payloadJSON, baseRevisionDate: baseRevisionDate)
                }
            } catch ProcessFileLock.Failure.timeout { throw VaultStoreError.accountSecurityActionInProgress }
        }
        try validateAccount()
        return try appendPersonalIntent(accountProfileId: accountProfileId, operation: operation,
            cipherId: cipherId, payloadJSON: payloadJSON, baseRevisionDate: baseRevisionDate)
    }

    private func appendPersonalIntent(accountProfileId: String, operation: PendingWriteOperation,
                                     cipherId: String, payloadJSON: String?, baseRevisionDate: String?) throws -> StoredPendingWrite {
        try requireNoKeyRotation(profileId: accountProfileId)
        let next = (try pendingWrites(profileId: accountProfileId).last?.sequence ?? -1) + 1
        let write = StoredPendingWrite(
            accountProfileId: accountProfileId,
            sequence: next,
            operation: operation.rawValue,
            cipherId: cipherId,
            payloadJSON: payloadJSON,
            baseRevisionDate: baseRevisionDate
        )
        context.insert(write)
        try context.save()
        return write
    }

    /// Security actions use this while holding both exclusive leases. Include
    /// local unsaved state and a fresh persisted read so another process's
    /// intent cannot be hidden by an earlier UI/context snapshot.
    public func hasPendingPersonalChanges(profileId: String) throws -> Bool {
        if try !pendingWrites(profileId: profileId).isEmpty || pendingWriteAttempt(profileId: profileId) != nil { return true }
        let fresh = ModelContext(container)
        fresh.autosaveEnabled = false
        if try fresh.fetchCount(FetchDescriptor<StoredPendingWrite>(predicate: #Predicate { $0.accountProfileId == profileId })) > 0 { return true }
        return try fresh.fetchCount(FetchDescriptor<StoredPendingWriteAttempt>(predicate: #Predicate { $0.accountProfileId == profileId })) > 0
    }

    /// The account's queued offline writes, in drain order.
    public func pendingWrites(profileId: String) throws -> [StoredPendingWrite] {
        try context.fetch(FetchDescriptor<StoredPendingWrite>(
            predicate: #Predicate { $0.accountProfileId == profileId },
            sortBy: [SortDescriptor(\.sequence)]
        ))
    }

    /// Removes one queue entry (after a successful push).
    public func removePendingWrite(writeId: String) throws {
        for write in try context.fetch(FetchDescriptor<StoredPendingWrite>(
            predicate: #Predicate { $0.writeId == writeId }
        )) {
            context.delete(write)
        }
        try context.save()
    }

    private func deleteAll() throws {
        try delete(StoredAccount.self)
        try delete(StoredCipher.self)
        try delete(StoredFolder.self)
        try delete(StoredOrganization.self)
        try delete(StoredCollection.self)
        try delete(StoredPendingWrite.self)
        try delete(StoredPendingWriteAttempt.self)
        try delete(StoredKeyRotationReceipt.self)
        try delete(StoredIcon.self)
    }

    /// Deletes only one account's cached vault contents (ciphers, folders,
    /// organizations, collections), leaving other accounts' data untouched.
    ///
    /// Cross-account isolation relies on Bitwarden cipher/folder ids being
    /// globally-unique UUIDs. `StoredCipher`, `StoredOrganization` and
    /// `StoredCollection` enforce per-account composite uniqueness (schema
    /// V10+), and `StoredFolder` does too since V17, so a shared id across
    /// accounts never upsert-overwrites. Each account's rows are additionally
    /// tagged with `accountProfileId` and every query/delete here is scoped
    /// by it.
    private func deleteVault(profileId: String) throws {
        for cipher in try context.fetch(FetchDescriptor<StoredCipher>(
            predicate: #Predicate { $0.accountProfileId == profileId }
        )) { context.delete(cipher) }
        for folder in try context.fetch(FetchDescriptor<StoredFolder>(
            predicate: #Predicate { $0.accountProfileId == profileId }
        )) { context.delete(folder) }
        for organization in try context.fetch(FetchDescriptor<StoredOrganization>(
            predicate: #Predicate { $0.accountProfileId == profileId }
        )) { context.delete(organization) }
        for collection in try context.fetch(FetchDescriptor<StoredCollection>(
            predicate: #Predicate { $0.accountProfileId == profileId }
        )) { context.delete(collection) }
    }

    private func delete<Model: PersistentModel>(_ type: Model.Type) throws {
        for model in try context.fetch(FetchDescriptor<Model>()) {
            context.delete(model)
        }
    }
}
