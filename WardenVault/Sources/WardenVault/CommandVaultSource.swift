import Foundation
import WardenCLIProtocol

/// What the CLI socket server asks of the vault. The app implements this over its
/// `VaultSession` (and Touch ID for the secret reads); tests use a fake.
///
/// Methods throw `CLIError` for the structured failures the CLI reports (locked,
/// not found, ambiguous, denied…); the dispatcher turns a thrown `CLIError` into
/// a `.failure` response. `status` never throws — it is answerable even while
/// locked, reporting `unlocked: false`.
public protocol CommandVaultSource: Sendable {
    func status() async -> StatusInfo
    func list(_ filter: ListFilter) async throws -> [ItemSummary]
    func get(_ query: String) async throws -> ItemDetail
    func reveal(_ query: String, field: SecretField) async throws -> String
    func totp(_ query: String) async throws -> String
    func lock() async throws
}
