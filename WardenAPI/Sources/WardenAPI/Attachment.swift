import Foundation

/// A file attached to a cipher, as delivered in a sync response.
///
/// `fileName` and `key` are EncStrings. `key` wraps the attachment's own
/// 64-byte data key under the user key; legacy attachments (no `key`) were
/// encrypted directly with the user key. The file content itself is fetched
/// separately and arrives in the binary `EncArrayBuffer` form.
public struct Attachment: Codable, Hashable, Sendable {
    public let id: String
    /// Download URL as of the sync. May embed a short-lived token — fetch a
    /// fresh one via the attachment endpoint at download time.
    public let url: String?
    /// EncString: the file name, encrypted with the user key.
    public let fileName: String?
    /// EncString: the attachment's data key, wrapped by the user key.
    /// `nil` on legacy attachments whose content used the user key directly.
    public let key: String?
    /// Encrypted size in bytes. The server serializes this as a string.
    public let size: String?
    /// Human-readable size ("142.5 KB"), server-computed.
    public let sizeName: String?

    public init(id: String, url: String?, fileName: String?, key: String?, size: String?, sizeName: String?) {
        self.id = id
        self.url = url
        self.fileName = fileName
        self.key = key
        self.size = size
        self.sizeName = sizeName
    }

    private enum CodingKeys: String, CodingKey {
        case id, url, fileName, key, size, sizeName
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        url = try container.decodeIfPresent(String.self, forKey: .url)
        fileName = try container.decodeIfPresent(String.self, forKey: .fileName)
        key = try container.decodeIfPresent(String.self, forKey: .key)
        // Bitwarden serializes size as a string; tolerate a bare number too.
        if let string = try? container.decodeIfPresent(String.self, forKey: .size) {
            size = string
        } else if let number = try? container.decodeIfPresent(Int64.self, forKey: .size) {
            size = String(number)
        } else {
            size = nil
        }
        sizeName = try container.decodeIfPresent(String.self, forKey: .sizeName)
    }

    /// Encodes with `size` in its canonical string form (used when caching
    /// attachment metadata locally).
    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encodeIfPresent(url, forKey: .url)
        try container.encodeIfPresent(fileName, forKey: .fileName)
        try container.encodeIfPresent(key, forKey: .key)
        try container.encodeIfPresent(size, forKey: .size)
        try container.encodeIfPresent(sizeName, forKey: .sizeName)
    }

    /// `size` as a number, when the server sent something parseable.
    public var sizeBytes: Int64? { size.flatMap(Int64.init) }
}

/// The server's answer to an attachment-create request (v2 flow): where and
/// how to upload the encrypted blob.
public struct AttachmentUploadTicket: Decodable, Sendable {
    public let attachmentId: String
    /// Upload destination. Absolute for cloud storage (Azure); the direct
    /// upload path is derived from the cipher/attachment ids instead.
    public let url: String?
    /// 0 = direct multipart to the API server (Vaultwarden), 1 = Azure blob.
    public let fileUploadType: Int
}

/// The server's answer to an attachment-download request: a fresh URL
/// (typically embedding a short-lived token).
public struct AttachmentDownloadInfo: Decodable, Sendable {
    public let id: String?
    public let url: String
}
