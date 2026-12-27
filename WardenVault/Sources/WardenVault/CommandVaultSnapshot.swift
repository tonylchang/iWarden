import Foundation
import WardenCLIProtocol

/// A point-in-time, **non-secret** view of the unlocked vault that the CLI
/// answers `status`/`list`/`get` from. Built by the app from its session; holds
/// no secrets and no keys — names, usernames, URIs, folders, and which fields
/// exist, the same exposure class as the favorites widget and the menu bar.
/// Secrets are never in here; a password or code is fetched separately, gated.
public struct CommandVaultSnapshot: Sendable {
    public var unlocked: Bool
    public var account: String?
    public var items: [Item]

    public init(unlocked: Bool, account: String? = nil, items: [Item] = []) {
        self.unlocked = unlocked
        self.account = account
        self.items = items
    }

    /// The reply when the vault is locked or signed out.
    public static let locked = CommandVaultSnapshot(unlocked: false)

    public struct Item: Sendable {
        public var id: String
        public var name: String
        /// `login`/`card`/`identity`/`note`/`sshkey`.
        public var type: String
        public var username: String?
        public var uris: [String]
        public var folder: String?
        public var favorite: Bool
        public var hasPassword: Bool
        public var hasTotp: Bool
        public var hasNotes: Bool
        public var fieldNames: [String]

        public init(
            id: String, name: String, type: String, username: String? = nil,
            uris: [String] = [], folder: String? = nil, favorite: Bool = false,
            hasPassword: Bool = false, hasTotp: Bool = false, hasNotes: Bool = false,
            fieldNames: [String] = []
        ) {
            self.id = id
            self.name = name
            self.type = type
            self.username = username
            self.uris = uris
            self.folder = folder
            self.favorite = favorite
            self.hasPassword = hasPassword
            self.hasTotp = hasTotp
            self.hasNotes = hasNotes
            self.fieldNames = fieldNames
        }
    }
}
