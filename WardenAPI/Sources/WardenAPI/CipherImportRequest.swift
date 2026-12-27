import Foundation

/// The body for `POST /ciphers/import` — bulk-creates folders and ciphers in a
/// single request, with `folderRelationships` mapping each cipher (by index)
/// to a folder (by index) in this payload. Content values are already
/// EncString ciphertext under the user key.
public struct CipherImportRequest: Encodable, Sendable {
    public var ciphers: [CipherWriteRequest]
    public var folders: [FolderName]
    public var folderRelationships: [FolderRelationship]

    public init(
        ciphers: [CipherWriteRequest],
        folders: [FolderName],
        folderRelationships: [FolderRelationship]
    ) {
        self.ciphers = ciphers
        self.folders = folders
        self.folderRelationships = folderRelationships
    }

    /// A folder to create as part of the import. `name` is an EncString.
    public struct FolderName: Encodable, Sendable {
        public var name: String
        public init(name: String) { self.name = name }
    }

    /// Assigns the cipher at `key` (index into `ciphers`) to the folder at
    /// `value` (index into `folders`).
    public struct FolderRelationship: Encodable, Sendable {
        public var key: Int
        public var value: Int
        public init(key: Int, value: Int) {
            self.key = key
            self.value = value
        }
    }
}
