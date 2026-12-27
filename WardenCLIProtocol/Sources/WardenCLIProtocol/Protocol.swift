import Foundation

/// Wire contract between the `iwarden` CLI (client) and the iWarden app (server).
///
/// Deliberately tiny and versioned: a length-prefixed JSON request/response over
/// a Unix-domain socket in the App Group container — the same transport shape as
/// the shipped ssh-agent, JSON instead of SSH wire types. Everything here is pure
/// Foundation and `Sendable`, so both sides link one definition of the messages.
///
/// See `docs/design/CLI.md`. The **secret/non-secret split** is load-bearing:
/// `status`/`list`/`get` carry only metadata the app already treats as
/// non-secret (names, usernames, URIs, which fields exist); a password or TOTP
/// code travels only through `reveal`/`totp`, which the app gates behind Touch ID.
public enum CLIProtocol {
    /// Bumped on any breaking change to the message shapes; both sides check it.
    public static let version = 1
    public static let appGroup = "group.net.1x0.iWarden"
    public static let socketName = "cli-agent.sock"
    /// Hard cap on a single frame body, rejected before allocation (DoS guard).
    public static let maxFrameBytes = 1 << 20  // 1 MiB
}

// MARK: - Request

public struct CLIRequest: Codable, Sendable, Equatable {
    public var version: Int
    public var command: Command

    public init(command: Command, version: Int = CLIProtocol.version) {
        self.version = version
        self.command = command
    }

    public enum Command: Codable, Sendable, Equatable {
        /// Running? unlocked? item count — answerable even while locked.
        case status
        /// Non-secret item summaries, optionally narrowed.
        case list(ListFilter)
        /// Non-secret detail for the single best match of `query`.
        case get(query: String)
        /// A single secret field's plaintext — Touch-ID-gated on the app side.
        case reveal(query: String, field: SecretField)
        /// The current one-time code for the matched item — Touch-ID-gated.
        case totp(query: String)
        /// Lock the app's vault.
        case lock
    }
}

public struct ListFilter: Codable, Sendable, Equatable {
    /// One of `login`/`card`/`identity`/`note`/`sshkey`, or nil for all.
    public var type: String?
    /// Folder name (case-insensitive), or nil for all.
    public var folder: String?
    /// Free-text query matched the same way the app's vault search matches.
    public var search: String?

    public init(type: String? = nil, folder: String? = nil, search: String? = nil) {
        self.type = type
        self.folder = folder
        self.search = search
    }
}

/// The secret fields a `reveal` may ask for. Kept minimal for the MVP; new cases
/// (card number/code, a named hidden custom field) extend it without touching
/// the transport.
public enum SecretField: String, Codable, Sendable {
    case password
    case totp
}

// MARK: - Response

public struct CLIResponse: Codable, Sendable, Equatable {
    public var version: Int
    public var result: Result

    public init(result: Result, version: Int = CLIProtocol.version) {
        self.version = version
        self.result = result
    }

    public enum Result: Codable, Sendable, Equatable {
        case status(StatusInfo)
        case items([ItemSummary])
        case detail(ItemDetail)
        /// A revealed password or a TOTP code.
        case secret(String)
        /// A successful action with no payload (e.g. `lock`).
        case ok
        case failure(CLIError)
    }
}

// MARK: - Payload models (all non-secret)

public struct StatusInfo: Codable, Sendable, Equatable {
    public var unlocked: Bool
    /// Number of items in the unlocked vault, or nil while locked.
    public var itemCount: Int?
    /// The signed-in account email (non-secret), or nil while locked/signed out.
    public var account: String?

    public init(unlocked: Bool, itemCount: Int? = nil, account: String? = nil) {
        self.unlocked = unlocked
        self.itemCount = itemCount
        self.account = account
    }
}

public struct ItemSummary: Codable, Sendable, Equatable {
    public var id: String
    public var name: String
    /// `login`/`card`/`identity`/`note`/`sshkey`.
    public var type: String
    public var username: String?
    public var folder: String?
    public var favorite: Bool
    public var hasPassword: Bool
    public var hasTotp: Bool

    public init(
        id: String, name: String, type: String, username: String? = nil,
        folder: String? = nil, favorite: Bool = false,
        hasPassword: Bool = false, hasTotp: Bool = false
    ) {
        self.id = id
        self.name = name
        self.type = type
        self.username = username
        self.folder = folder
        self.favorite = favorite
        self.hasPassword = hasPassword
        self.hasTotp = hasTotp
    }
}

public struct ItemDetail: Codable, Sendable, Equatable {
    public var id: String
    public var name: String
    public var type: String
    public var username: String?
    public var uris: [String]
    public var folder: String?
    public var favorite: Bool
    /// Names of custom fields (values omitted — a hidden value is a secret).
    public var fieldNames: [String]
    public var hasPassword: Bool
    public var hasTotp: Bool
    public var hasNotes: Bool

    public init(
        id: String, name: String, type: String, username: String? = nil,
        uris: [String] = [], folder: String? = nil, favorite: Bool = false,
        fieldNames: [String] = [], hasPassword: Bool = false,
        hasTotp: Bool = false, hasNotes: Bool = false
    ) {
        self.id = id
        self.name = name
        self.type = type
        self.username = username
        self.uris = uris
        self.folder = folder
        self.favorite = favorite
        self.fieldNames = fieldNames
        self.hasPassword = hasPassword
        self.hasTotp = hasTotp
        self.hasNotes = hasNotes
    }
}

// MARK: - Errors

/// A structured failure, carried in a response and thrown on the client side.
public struct CLIError: Codable, Sendable, Error, Equatable {
    public var code: Code
    public var message: String

    public enum Code: String, Codable, Sendable {
        /// The vault is locked (or signed out) — unlock the app first.
        case locked
        /// No item matched the query.
        case notFound
        /// More than one item matched; the query needs to be more specific.
        case ambiguous
        /// The user declined the Touch ID confirmation (or it failed).
        case denied
        /// The requested field/command isn't supported for this item/version.
        case unsupported
        /// The request was malformed or the protocol version disagreed.
        case badRequest
        /// The app hit an internal error serving the request.
        case internalError
        /// Couldn't reach the app's CLI socket at all.
        case unreachable
    }

    public init(_ code: Code, _ message: String) {
        self.code = code
        self.message = message
    }
}
