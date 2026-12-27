import Foundation

/// System suggestions must identify both the vault and the item. Bare cipher
/// ids can occur in two cached accounts that share an organization.
public struct CredentialRecordIdentifier: Codable, Equatable, Sendable {
    public let profileId: String
    public let apiBaseURL: URL
    public let cipherId: String
    public let passkeyId: Data?
    public init(account: VaultAccountContext, cipherId: String, passkeyId: Data? = nil) {
        profileId = account.profileId
        apiBaseURL = account.apiBaseURL
        self.cipherId = cipherId
        self.passkeyId = passkeyId
    }
    public var serialized: String {
        // This model only contains strings, a URL and Data; encoding cannot
        // encounter an unsupported value such as a non-finite number. The
        // try? + fallback avoids a crash if that invariant is ever broken.
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let encoded = try? encoder.encode(self) else {
            // Encoding a struct of strings/URL/Data cannot fail; if it ever
            // does, return an empty identifier rather than crashing.
            return "iwarden:1:"
        }
        return "iwarden:1:" + encoded.base64EncodedString()
    }
    public static func parse(_ value: String) -> Self? {
        guard value.hasPrefix("iwarden:1:"), value.count <= 16_384,
              let data = Data(base64Encoded: String(value.dropFirst("iwarden:1:".count))),
              let result = try? JSONDecoder().decode(Self.self, from: data),
              !result.profileId.isEmpty, !result.cipherId.isEmpty else { return nil }
        return result
    }
    public func belongs(to account: VaultAccountContext) -> Bool {
        profileId == account.profileId && apiBaseURL == account.apiBaseURL
    }
}
