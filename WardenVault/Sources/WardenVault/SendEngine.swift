import Foundation
import WardenAPI
import WardenCrypto
import WardenPasskey
import WardenSecurity

/// Bitwarden Send orchestration (text and file Sends).
///
/// Key layout: 16 bytes of url-key material ride in the share link's
/// fragment (never sent to the server) and, wrapped by the user key, in the
/// Send's `key` field for the owner. Both sides derive the same 64-byte
/// encryption key from it (``SendKey``); `name`, `notes`, the text, and the
/// file name are EncStrings under that derived key, and a file's content is
/// encrypted under it in the binary `EncArrayBuffer` form (like
/// attachments). An optional password reaches the server only as a PBKDF2
/// hash salted with the material.
public enum SendEngine {
    public enum SendError: Error, Sendable {
        case invalidURLKey
        case notAText
        case notAFile
        case fileTooLarge(bytes: Int)
        case undecryptable
    }

    /// Bitwarden's Send file ceiling (matching attachments); enforced before
    /// encrypting so an oversized pick fails fast instead of after a long
    /// upload.
    public static let maxFileBytes = 500 * 1024 * 1024

    /// A freshly created Send plus the link fragment secret.
    public struct CreatedTextSend: Sendable {
        public let send: Send
        /// The url-key material, base64url — the `{key}` in
        /// `…/#/send/{accessId}/{key}`.
        public let urlKey: String

        /// The share link, rooted at the given web-vault base
        /// (e.g. `https://vault.example.com`).
        public func shareURL(webVaultBase: URL) -> URL? {
            guard let accessId = send.accessId else { return nil }
            return URL(string: "#/send/\(accessId)/\(urlKey)", relativeTo: webVaultBase)?.absoluteURL
        }
    }

    /// Encrypts and creates a text Send. `deletionDate` is required by the
    /// protocol (at most 31 days out); `password` protects access.
    public static func createTextSend(
        name: String,
        text: String,
        notes: String? = nil,
        hidden: Bool = false,
        deletionDate: Date,
        maxAccessCount: Int? = nil,
        password: String? = nil,
        userKey: SymmetricCryptoKey,
        client: WardenClient,
        accessToken: String,
        authorization: SessionAuthorization? = nil
    ) async throws -> CreatedTextSend {
        try authorization?.check()
        let material = try SendKey.generateMaterial()
        let sendKey = try SendKey.deriveKey(fromMaterial: material)
        func encrypt(_ value: String) throws -> String {
            try sendKey.encrypt(Data(value.utf8)).serialized
        }
        let request = SendCreateRequest(
            type: 0,
            name: try encrypt(name),
            notes: try notes.map(encrypt),
            key: try userKey.encrypt(material).serialized,
            maxAccessCount: maxAccessCount,
            deletionDate: iso8601(deletionDate),
            password: try password.map { try SendKey.passwordHash($0, material: material) },
            text: .init(text: try encrypt(text), hidden: hidden)
        )
        try authorization?.check()
        let created = try await client.createSend(request, accessToken: accessToken)
        try authorization?.check()
        return CreatedTextSend(send: created, urlKey: material.base64URLEncodedString)
    }

    /// A freshly created file Send plus the link fragment secret.
    public struct CreatedFileSend: Sendable {
        public let send: Send
        /// The url-key material, base64url — the `{key}` in
        /// `…/#/send/{accessId}/{key}`.
        public let urlKey: String

        /// The share link, rooted at the given web-vault base
        /// (e.g. `https://vault.example.com`).
        public func shareURL(webVaultBase: URL) -> URL? {
            guard let accessId = send.accessId else { return nil }
            return URL(string: "#/send/\(accessId)/\(urlKey)", relativeTo: webVaultBase)?.absoluteURL
        }
    }

    /// Encrypts and creates a file Send: registers it via the v2 create (the
    /// request carries the encrypted name and the encrypted blob's size),
    /// then uploads the blob against the returned ticket — the same
    /// two-step flow as attachments, but under the Send's derived key.
    public static func createFileSend(
        name: String,
        fileName: String,
        data: Data,
        notes: String? = nil,
        deletionDate: Date,
        maxAccessCount: Int? = nil,
        password: String? = nil,
        userKey: SymmetricCryptoKey,
        client: WardenClient,
        accessToken: String,
        authorization: SessionAuthorization? = nil
    ) async throws -> CreatedFileSend {
        try authorization?.check()
        guard data.count <= maxFileBytes else {
            throw SendError.fileTooLarge(bytes: data.count)
        }
        let material = try SendKey.generateMaterial()
        let sendKey = try SendKey.deriveKey(fromMaterial: material)
        func encrypt(_ value: String) throws -> String {
            try sendKey.encrypt(Data(value.utf8)).serialized
        }
        let encryptedBlob = try sendKey.encrypt(data).bufferRepresentation
        let request = SendCreateRequest(
            type: 1,
            name: try encrypt(name),
            notes: try notes.map(encrypt),
            key: try userKey.encrypt(material).serialized,
            maxAccessCount: maxAccessCount,
            deletionDate: iso8601(deletionDate),
            password: try password.map { try SendKey.passwordHash($0, material: material) },
            file: .init(fileName: try encrypt(fileName)),
            // The server verifies the upload against the *encrypted* size.
            fileLength: encryptedBlob.count
        )
        try authorization?.check()
        let ticket = try await client.createFileSend(request, accessToken: accessToken)
        try authorization?.check()
        try await client.uploadSendFile(ticket: ticket, data: encryptedBlob, accessToken: accessToken)
        try authorization?.check()
        return CreatedFileSend(send: ticket.sendResponse, urlKey: material.base64URLEncodedString)
    }

    /// Owner-side: decrypts a listed Send's name via its wrapped key.
    public static func name(of send: Send, userKey: SymmetricCryptoKey) throws -> String {
        let key = try contentKey(of: send, userKey: userKey)
        guard let name = send.name,
              let decrypted = try? key.decryptUTF8(EncString(parsing: name)) else {
            throw SendError.undecryptable
        }
        return decrypted
    }

    /// Owner-side: decrypts a listed file Send's file name via its wrapped
    /// key.
    public static func fileName(of send: Send, userKey: SymmetricCryptoKey) throws -> String {
        guard let file = send.file else { throw SendError.notAFile }
        let key = try contentKey(of: send, userKey: userKey)
        guard let fileName = file.fileName,
              let decrypted = try? key.decryptUTF8(EncString(parsing: fileName)) else {
            throw SendError.undecryptable
        }
        return decrypted
    }

    /// Owner-side: the Send's derived content key, from the wrapped material.
    public static func contentKey(of send: Send, userKey: SymmetricCryptoKey) throws -> SymmetricCryptoKey {
        guard let wrapped = send.key else { throw SendError.undecryptable }
        var material = try userKey.decrypt(EncString(parsing: wrapped))
        defer { material.zeroize() }
        return try SendKey.deriveKey(fromMaterial: material)
    }

    /// Owner-side: recovers the link secret for an existing Send (to re-copy
    /// its share URL) by unwrapping the url-key material.
    public static func urlKey(of send: Send, userKey: SymmetricCryptoKey) throws -> String {
        guard let wrapped = send.key else { throw SendError.undecryptable }
        var material = try userKey.decrypt(EncString(parsing: wrapped))
        defer { material.zeroize() }
        guard material.count == 16 else { throw SendError.invalidURLKey }
        return material.base64URLEncodedString
    }

    /// The share link for an existing Send.
    public static func shareURL(for send: Send, userKey: SymmetricCryptoKey, webVaultBase: URL) throws -> URL {
        guard let accessId = send.accessId else { throw SendError.undecryptable }
        let key = try urlKey(of: send, userKey: userKey)
        guard let url = URL(string: "#/send/\(accessId)/\(key)", relativeTo: webVaultBase)?.absoluteURL else {
            throw SendError.invalidURLKey
        }
        return url
    }

    /// The password hash a recipient presents for a protected Send, computed
    /// from the link's url-key. The plaintext password never leaves the device.
    public static func accessPasswordHash(_ password: String, urlKey: String) throws -> String {
        guard let material = try? Data(base64URLEncoded: urlKey) else { throw SendError.invalidURLKey }
        return try SendKey.passwordHash(password, material: material)
    }

    /// Recipient-side: decrypts an accessed text Send with the link's url-key.
    public static func decryptText(
        _ access: SendAccess,
        urlKey: String
    ) throws -> (name: String, text: String) {
        guard let material = try? Data(base64URLEncoded: urlKey) else { throw SendError.invalidURLKey }
        let key = try SendKey.deriveKey(fromMaterial: material)
        guard let encryptedText = access.text?.text else { throw SendError.notAText }
        guard let name = access.name,
              let decryptedName = try? key.decryptUTF8(EncString(parsing: name)),
              let decryptedText = try? key.decryptUTF8(EncString(parsing: encryptedText)) else {
            throw SendError.undecryptable
        }
        return (name: decryptedName, text: decryptedText)
    }

    /// Recipient-side: downloads and decrypts an accessed file Send with the
    /// link's url-key, returning the plaintext file name and content. The
    /// download URL comes from a per-request access-file call (each of which
    /// counts toward the Send's access limit); `passwordHash` is
    /// ``accessPasswordHash(_:urlKey:)`` for a protected Send.
    public static func downloadFile(
        _ access: SendAccess,
        urlKey: String,
        passwordHash: String? = nil,
        client: WardenClient
    ) async throws -> (fileName: String, data: Data) {
        guard let material = try? Data(base64URLEncoded: urlKey) else { throw SendError.invalidURLKey }
        let key = try SendKey.deriveKey(fromMaterial: material)
        guard let file = access.file else { throw SendError.notAFile }
        guard let encryptedName = file.fileName,
              let fileName = try? key.decryptUTF8(EncString(parsing: encryptedName)) else {
            throw SendError.undecryptable
        }
        let info = try await client.sendFileDownloadInfo(
            sendId: access.id, fileId: file.id, passwordHash: passwordHash
        )
        let blob = try await client.downloadSendFile(from: info.url)
        let data = try key.decrypt(EncString(parsingBuffer: blob))
        return (fileName: fileName, data: data)
    }

    private static func iso8601(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter.string(from: date)
    }
}
