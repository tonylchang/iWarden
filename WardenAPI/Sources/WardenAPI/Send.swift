import Foundation

/// A Bitwarden Send as the owner sees it (list/create responses).
///
/// `name`, `notes`, and the text content are EncStrings under the Send's own
/// derived key; `key` is the 16-byte url-key material wrapped by the user
/// key, so the owner can re-derive.
public struct Send: Decodable, Sendable {
    public let id: String
    /// Short identifier embedded in the share link.
    public let accessId: String?
    /// 0 = text, 1 = file.
    public let type: Int
    public let name: String?
    public let notes: String?
    public let key: String?
    public let text: SendText?
    public let file: SendFile?
    public let maxAccessCount: Int?
    public let accessCount: Int?
    /// Set (to the server-side hash) when the Send is password-protected.
    public let password: String?
    public let disabled: Bool?
    public let hideEmail: Bool?
    public let revisionDate: String?
    public let expirationDate: String?
    public let deletionDate: String?

    public struct SendText: Codable, Sendable {
        /// EncString under the Send key.
        public let text: String?
        /// Whether the web vault masks the text until revealed.
        public let hidden: Bool?

        public init(text: String?, hidden: Bool?) {
            self.text = text
            self.hidden = hidden
        }
    }

    /// The file half of a file Send. The content itself is fetched separately
    /// (binary `EncArrayBuffer` form, like attachments).
    public struct SendFile: Codable, Sendable {
        /// Server-assigned file id. On Vaultwarden this is 64 hex chars, not
        /// a GUID.
        public let id: String
        /// EncString: the file name, under the Send's derived key.
        public let fileName: String?
        /// Encrypted size in bytes. The server serializes this as a string.
        public let size: String?
        /// Human-readable size ("2.08 KB"), server-computed.
        public let sizeName: String?

        public init(id: String, fileName: String?, size: String?, sizeName: String?) {
            self.id = id
            self.fileName = fileName
            self.size = size
            self.sizeName = sizeName
        }

        private enum CodingKeys: String, CodingKey {
            case id, fileName, size, sizeName
        }

        public init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            id = try container.decode(String.self, forKey: .id)
            fileName = try container.decodeIfPresent(String.self, forKey: .fileName)
            // Like `Attachment`: the size arrives as a string; tolerate a
            // bare number too.
            if let string = try? container.decodeIfPresent(String.self, forKey: .size) {
                size = string
            } else if let number = try? container.decodeIfPresent(Int64.self, forKey: .size) {
                size = String(number)
            } else {
                size = nil
            }
            sizeName = try container.decodeIfPresent(String.self, forKey: .sizeName)
        }

        /// Encodes with `size` in its canonical string form.
        public func encode(to encoder: Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            try container.encode(id, forKey: .id)
            try container.encodeIfPresent(fileName, forKey: .fileName)
            try container.encodeIfPresent(size, forKey: .size)
            try container.encodeIfPresent(sizeName, forKey: .sizeName)
        }

        /// `size` as a number, when the server sent something parseable.
        public var sizeBytes: Int64? { size.flatMap(Int64.init) }
    }
}

/// What an anonymous recipient gets from the access endpoint. No `key` — the
/// recipient carries the url-key material in the link fragment.
public struct SendAccess: Decodable, Sendable {
    public let id: String
    public let type: Int
    public let name: String?
    public let text: Send.SendText?
    public let file: Send.SendFile?
    public let expirationDate: String?
    /// Set when the owner chose not to hide their email.
    public let creatorIdentifier: String?
}

/// Creates a Send. All content fields are EncStrings the caller prepared
/// (see `SendEngine`); `password` is the PBKDF2 hash, never the plaintext.
public struct SendCreateRequest: Encodable, Sendable {
    public var type: Int
    public var name: String
    public var notes: String?
    public var key: String
    public var maxAccessCount: Int?
    public var expirationDate: String?
    /// Required by the server; at most 31 days out.
    public var deletionDate: String
    public var disabled: Bool
    public var hideEmail: Bool
    public let password: String?
    /// How recipients prove access: 1 = password, 2 = nothing. Vaultwarden
    /// 1.38.0 refuses a Send without it; older servers ignore it.
    public let authType: Int
    public var text: Send.SendText?
    /// File Sends only: the encrypted file name. The content is uploaded
    /// separately against the returned ticket.
    public var file: FileMetadata?
    /// File Sends only: the size of the **encrypted** blob, which the server
    /// checks against the actual upload.
    public var fileLength: Int?

    /// The create-time file object carries only the name; id and sizes are
    /// server-assigned.
    public struct FileMetadata: Encodable, Sendable {
        /// EncString under the Send's derived key.
        public var fileName: String

        public init(fileName: String) {
            self.fileName = fileName
        }
    }

    public init(
        type: Int,
        name: String,
        notes: String? = nil,
        key: String,
        maxAccessCount: Int? = nil,
        expirationDate: String? = nil,
        deletionDate: String,
        disabled: Bool = false,
        hideEmail: Bool = false,
        password: String? = nil,
        text: Send.SendText? = nil,
        file: FileMetadata? = nil,
        fileLength: Int? = nil
    ) {
        self.type = type
        self.name = name
        self.notes = notes
        self.key = key
        self.maxAccessCount = maxAccessCount
        self.expirationDate = expirationDate
        self.deletionDate = deletionDate
        self.disabled = disabled
        self.hideEmail = hideEmail
        self.password = password
        self.authType = password == nil ? 2 : 1
        self.text = text
        self.file = file
        self.fileLength = fileLength
    }
}

/// The server's answer to a file-Send create (`POST /sends/file/v2`): the
/// created Send plus where and how to upload the encrypted blob — the same
/// two-step shape as attachments.
public struct SendFileUploadTicket: Decodable, Sendable {
    /// Upload destination. Absolute for cloud storage (Azure); the direct
    /// upload path is derived from the send/file ids instead (Vaultwarden
    /// returns a relative path here).
    public let url: String?
    /// 0 = direct multipart to the API server (Vaultwarden), 1 = Azure blob.
    public let fileUploadType: Int
    /// The Send as created; carries the server-assigned `file.id` the upload
    /// targets.
    public let sendResponse: Send
}

/// The server's answer to a recipient's file-access request: a fresh URL
/// embedding a short-lived download token.
public struct SendFileDownloadInfo: Decodable, Sendable {
    public let id: String?
    public let url: String
}
