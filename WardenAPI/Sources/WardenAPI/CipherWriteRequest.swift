import Foundation
import CryptoKit
import WardenCrypto

/// The request body for creating or updating a cipher. All content values
/// must already be EncString ciphertext under the user key — this layer
/// never sees plaintext.
///
/// Updates replace the whole cipher server-side, so callers must echo back
/// fields they do not edit (TOTP, extra URIs, custom fields, password
/// history) or they would be silently dropped.
public struct CipherWriteRequest: Codable, Sendable {
    /// Authenticated user routing id, separate from organization ownership.
    public var encryptedFor: String? = nil
    public var type: Int
    public var name: String
    public var notes: String?
    public var favorite: Bool
    public var folderId: String?
    public var organizationId: String?
    public var reprompt: Int
    public var login: LoginWrite?
    public var secureNote: SecureNoteWrite?
    public var card: Cipher.Card?
    public var identity: Cipher.Identity?
    /// SSH-key payload, echoed back verbatim on a metadata edit of an SSH item
    /// so the key material is never dropped. iWarden does not edit key material
    /// itself (SSH key creation/rotation is out of scope for the read stage).
    public var sshKey: Cipher.SshKey?
    public var passwordHistory: [PasswordHistoryEntry]?
    public var fields: [CustomField]?
    /// The item's own wrapped content key (Bitwarden per-cipher key
    /// encryption), echoed back on an in-place edit so an item that arrived
    /// cipher-key-encrypted stays that way — its every value (including fields
    /// echoed verbatim) keeps decrypting under this key rather than being
    /// orphaned. nil for items encrypted directly under the org/user key.
    public var key: String?
    /// Re-encrypted attachment names and keys by attachment id, sent when an
    /// item moves to an organization. The stored files keep their own keys, so
    /// only this metadata changes owner. Nil leaves attachments untouched.
    public var attachments2: [String: AttachmentWrite]?
    /// The revision the client last saw; lets the server reject writes that
    /// would clobber a newer edit from another device.
    public var lastKnownRevisionDate: String?

    public init(
        type: Int,
        name: String,
        notes: String? = nil,
        favorite: Bool = false,
        folderId: String? = nil,
        organizationId: String? = nil,
        reprompt: Int = 0,
        login: LoginWrite? = nil,
        secureNote: SecureNoteWrite? = nil,
        card: Cipher.Card? = nil,
        identity: Cipher.Identity? = nil,
        passwordHistory: [PasswordHistoryEntry]? = nil,
        fields: [CustomField]? = nil,
        key: String? = nil,
        lastKnownRevisionDate: String? = nil
    ) {
        self.type = type
        self.name = name
        self.notes = notes
        self.favorite = favorite
        self.folderId = folderId
        self.organizationId = organizationId
        self.reprompt = reprompt
        self.login = login
        self.secureNote = secureNote
        self.card = card
        self.identity = identity
        self.passwordHistory = passwordHistory
        self.fields = fields
        self.key = key
        self.lastKnownRevisionDate = lastKnownRevisionDate
    }

    public struct LoginWrite: Codable, Sendable {
        public var username: String?
        public var password: String?
        public var totp: String?
        public var uris: [UriWrite]?
        /// Passkeys, echoed back verbatim on edit (or written on registration).
        public var fido2Credentials: [Fido2Credential]?

        public init(
            username: String? = nil,
            password: String? = nil,
            totp: String? = nil,
            uris: [UriWrite]? = nil,
            fido2Credentials: [Fido2Credential]? = nil
        ) {
            self.username = username
            self.password = password
            self.totp = totp
            self.uris = uris
            self.fido2Credentials = fido2Credentials
        }
    }

    public struct UriWrite: Codable, Hashable, Sendable {
        public var uri: String?
        public var match: Int?
        public var uriChecksum: String?

        public init(uri: String?, match: Int? = nil, uriChecksum: String? = nil) {
            self.uri = uri
            self.match = match
            self.uriChecksum = uriChecksum
        }

        /// Official clients require the encrypted base64 SHA-256 checksum
        /// when the parent cipher has its own key. Generate both together.
        public static func encrypting(_ uri: String, match: Int? = nil, using key: SymmetricCryptoKey) throws -> Self {
            let bytes = Data(uri.utf8)
            let checksum = Data(SHA256.hash(data: bytes)).base64EncodedString()
            return try Self(uri: key.encrypt(bytes).serialized, match: match,
                uriChecksum: key.encrypt(Data(checksum.utf8)).serialized)
        }
    }

    public struct AttachmentWrite: Codable, Hashable, Sendable {
        public var fileName: String
        public var key: String

        public init(fileName: String, key: String) {
            self.fileName = fileName
            self.key = key
        }
    }

    public struct SecureNoteWrite: Codable, Sendable {
        /// 0 = generic secure note (the only type Bitwarden defines).
        public var type: Int

        public init(type: Int = 0) {
            self.type = type
        }
    }
}
