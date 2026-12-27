import Foundation
import WardenCLIProtocol

/// A `CommandVaultSource` that answers metadata queries by matching over a live
/// `CommandVaultSnapshot`, delegating secret reads and lock to app callbacks.
///
/// The query matching (filtering, best-match, ambiguity) lives here so it is
/// written and unit-tested once; the app supplies only three closures — the
/// current snapshot, a Touch-ID-gated reveal, and lock — and never re-implements
/// the matching. Secrets never flow through the snapshot; `reveal`/`totp` resolve
/// a query to an item id here and then call back into the app to decrypt it.
public struct SnapshotCommandSource: CommandVaultSource {
    public typealias SnapshotProvider = @Sendable () async -> CommandVaultSnapshot
    public typealias RevealProvider = @Sendable (_ itemId: String, _ field: SecretField) async throws -> String
    public typealias LockAction = @Sendable () async -> Void

    private let snapshot: SnapshotProvider
    private let revealSecret: RevealProvider
    private let lockVault: LockAction

    public init(
        snapshot: @escaping SnapshotProvider,
        reveal: @escaping RevealProvider,
        lock: @escaping LockAction
    ) {
        self.snapshot = snapshot
        self.revealSecret = reveal
        self.lockVault = lock
    }

    public func status() async -> StatusInfo {
        let snapshot = await snapshot()
        return StatusInfo(
            unlocked: snapshot.unlocked,
            itemCount: snapshot.unlocked ? snapshot.items.count : nil,
            account: snapshot.account
        )
    }

    public func list(_ filter: ListFilter) async throws -> [ItemSummary] {
        Self.match(try await unlockedItems(), filter).map(Self.summary)
    }

    public func get(_ query: String) async throws -> ItemDetail {
        Self.detail(try Self.bestMatch(try await unlockedItems(), query))
    }

    public func reveal(_ query: String, field: SecretField) async throws -> String {
        let item = try Self.bestMatch(try await unlockedItems(), query)
        try Self.ensureHasField(item, field)
        return try await revealSecret(item.id, field)
    }

    public func totp(_ query: String) async throws -> String {
        try await reveal(query, field: .totp)
    }

    public func lock() async throws {
        await lockVault()
    }

    private func unlockedItems() async throws -> [CommandVaultSnapshot.Item] {
        let snapshot = await snapshot()
        guard snapshot.unlocked else {
            throw CLIError(.locked, "the vault is locked; unlock iWarden first")
        }
        return snapshot.items
    }

    // MARK: - Pure matching (unit-tested)

    static func match(_ items: [CommandVaultSnapshot.Item], _ filter: ListFilter) -> [CommandVaultSnapshot.Item] {
        items.filter { item in
            if let type = filter.type, item.type.caseInsensitiveCompare(type) != .orderedSame { return false }
            if let folder = filter.folder, (item.folder ?? "").caseInsensitiveCompare(folder) != .orderedSame { return false }
            if let search = filter.search, !search.isEmpty, !matches(item, search) { return false }
            return true
        }
    }

    /// Resolve a query to a single item: an exact (case-insensitive) name match
    /// wins; otherwise a unique substring match across name/username/URI. Zero →
    /// `notFound`, more than one → `ambiguous`.
    static func bestMatch(_ items: [CommandVaultSnapshot.Item], _ query: String) throws -> CommandVaultSnapshot.Item {
        let lowered = query.lowercased()
        let exact = items.filter { $0.name.lowercased() == lowered }
        if exact.count == 1 { return exact[0] }
        if exact.count > 1 {
            throw CLIError(.ambiguous, "\(exact.count) items are named \"\(query)\"; can't disambiguate by name")
        }
        let partial = items.filter { matches($0, query) }
        switch partial.count {
        case 0: throw CLIError(.notFound, "no item matching \"\(query)\"")
        case 1: return partial[0]
        default: throw CLIError(.ambiguous, "\(partial.count) items match \"\(query)\"; be more specific")
        }
    }

    static func ensureHasField(_ item: CommandVaultSnapshot.Item, _ field: SecretField) throws {
        switch field {
        case .password where !item.hasPassword:
            throw CLIError(.unsupported, "\"\(item.name)\" has no password")
        case .totp where !item.hasTotp:
            throw CLIError(.unsupported, "\"\(item.name)\" has no verification code")
        default:
            break
        }
    }

    private static func matches(_ item: CommandVaultSnapshot.Item, _ query: String) -> Bool {
        let lowered = query.lowercased()
        if item.name.lowercased().contains(lowered) { return true }
        if let username = item.username, username.lowercased().contains(lowered) { return true }
        return item.uris.contains { $0.lowercased().contains(lowered) }
    }

    static func summary(_ item: CommandVaultSnapshot.Item) -> ItemSummary {
        ItemSummary(
            id: item.id, name: item.name, type: item.type, username: item.username,
            folder: item.folder, favorite: item.favorite,
            hasPassword: item.hasPassword, hasTotp: item.hasTotp
        )
    }

    static func detail(_ item: CommandVaultSnapshot.Item) -> ItemDetail {
        ItemDetail(
            id: item.id, name: item.name, type: item.type, username: item.username,
            uris: item.uris, folder: item.folder, favorite: item.favorite,
            fieldNames: item.fieldNames, hasPassword: item.hasPassword,
            hasTotp: item.hasTotp, hasNotes: item.hasNotes
        )
    }
}
