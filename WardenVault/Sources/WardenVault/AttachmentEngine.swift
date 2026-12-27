import Foundation
import WardenAPI
import WardenCrypto
import WardenSecurity

/// Attachment crypto orchestration, shared by upload and download so both
/// sides agree on the key layout:
///
/// - each attachment gets its own fresh 64-byte data key;
/// - the file content is encrypted with that key, in the binary
///   `EncArrayBuffer` form;
/// - the data key is wrapped by the cipher's content key (`Attachment.key`);
/// - the file name is an EncString under the cipher's content key.
///
/// The `userKey` parameter is the cipher's **content key** — the user key for
/// personal items, the org key for shared items, or the unwrapped per-cipher
/// key for cipher-key-encrypted items. Callers resolve it via
/// `OrgKeyring.contentKey(forOrganization:cipherKey:userKey:)` (app layer:
/// `VaultSession.contentKey(for:)`). Legacy attachments (no `key`) encrypted
/// their content with the content key directly; download falls back to that.
public enum AttachmentEngine {
    public enum AttachmentError: Error, Sendable {
        case fileTooLarge(bytes: Int)
        case undecryptableName
    }

    /// Bitwarden's attachment ceiling; enforced before encrypting so an
    /// oversized pick fails fast instead of after a long upload.
    public static let maxFileBytes = 500 * 1024 * 1024

    /// Encrypts and uploads one file to a cipher; returns the new
    /// attachment's id. The caller resyncs afterwards so the vault reflects
    /// the addition.
    public static func upload(
        fileName: String,
        data: Data,
        cipherId: String,
        userKey: SymmetricCryptoKey,
        client: WardenClient,
        accessToken: String,
        authorization: SessionAuthorization? = nil
    ) async throws -> String {
        try authorization?.check()
        guard data.count <= maxFileBytes else {
            throw AttachmentError.fileTooLarge(bytes: data.count)
        }
        let attachmentKey = try SymmetricCryptoKey.generate()
        let encryptedBlob = try attachmentKey.encrypt(data).bufferRepresentation
        let wrappedKey = try attachmentKey.withKeyMaterial { material in
            try userKey.encrypt(material).serialized
        }
        try authorization?.check()
        let ticket = try await client.createAttachment(
            cipherId: cipherId,
            encryptedKey: wrappedKey,
            encryptedFileName: try userKey.encrypt(Data(fileName.utf8)).serialized,
            // The server verifies the upload against the *encrypted* size.
            fileSize: encryptedBlob.count,
            accessToken: accessToken
        )
        try authorization?.check()
        try await client.uploadAttachment(
            cipherId: cipherId, ticket: ticket, data: encryptedBlob, accessToken: accessToken
        )
        try authorization?.check()
        return ticket.attachmentId
    }

    /// Downloads and decrypts one attachment, returning the plaintext file
    /// name and content.
    public static func download(
        _ attachment: Attachment,
        cipherId: String,
        userKey: SymmetricCryptoKey,
        client: WardenClient,
        accessToken: String,
        authorization: SessionAuthorization? = nil
    ) async throws -> (fileName: String, data: Data) {
        try authorization?.check()
        // Fresh URL: the sync-time one can carry an expired token.
        let info = try await client.attachmentDownloadInfo(
            cipherId: cipherId, attachmentId: attachment.id, accessToken: accessToken
        )
        try authorization?.check()
        let blob = try await client.downloadAttachment(from: info.url)
        try authorization?.check()

        // The content key: the attachment's own wrapped key, or (legacy,
        // key-less attachments) the user key itself.
        let contentKey: SymmetricCryptoKey
        if let wrapped = attachment.key {
            var material = try userKey.decrypt(EncString(parsing: wrapped))
            defer { material.zeroize() }
            contentKey = try SymmetricCryptoKey(keyMaterial: material)
        } else {
            contentKey = userKey
        }
        let data = try contentKey.decrypt(EncString(parsingBuffer: blob))
        return (fileName: try fileName(of: attachment, userKey: userKey), data: data)
    }

    /// Decrypts an attachment's display name (an EncString under the cipher's
    /// content key — see the `userKey` parameter note above). Throws
    /// ``AttachmentError/undecryptableName`` when the field is missing or
    /// under a key this client doesn't hold — callers show a placeholder.
    public static func fileName(of attachment: Attachment, userKey: SymmetricCryptoKey) throws -> String {
        guard let encrypted = attachment.fileName,
              let name = try? userKey.decryptUTF8(EncString(parsing: encrypted)) else {
            throw AttachmentError.undecryptableName
        }
        return name
    }

    /// Re-encrypts an attachment's name and data key from one content key to
    /// another, for an item changing owner. Nil when that is impossible: the
    /// name or key is unreadable, or a legacy attachment has no key of its own
    /// (its file is encrypted directly under the old owner's key).
    public static func rekeyed(_ attachment: Attachment, from: SymmetricCryptoKey,
                               to: SymmetricCryptoKey) -> CipherWriteRequest.AttachmentWrite? {
        guard let wrapped = attachment.key, let name = try? fileName(of: attachment, userKey: from),
              var material = try? from.decrypt(EncString(parsing: wrapped)) else { return nil }
        defer { material.zeroize() }
        guard (try? SymmetricCryptoKey(keyMaterial: material)) != nil,
              let newName = try? to.encrypt(Data(name.utf8)).serialized,
              let newKey = try? to.encrypt(material).serialized else { return nil }
        return .init(fileName: newName, key: newKey)
    }

    /// Removes an attachment from its cipher.
    public static func delete(
        _ attachment: Attachment,
        cipherId: String,
        client: WardenClient,
        accessToken: String
    ) async throws {
        try await client.deleteAttachment(
            cipherId: cipherId, attachmentId: attachment.id, accessToken: accessToken
        )
    }
}
