import SwiftUI
import WardenAPI
import WardenCrypto
import WardenVault
import XCTest
@testable import iWarden

/// Temporary profiling harness: times the full `VaultView.body`. Gated on
/// PERF_PROFILE so it is a no-op in ordinary runs.
@MainActor
final class VaultBodyProfileTests: XCTestCase {
    func testProfileBody() throws {
        guard ProcessInfo.processInfo.environment["PERF_PROFILE"] == "1" else { return }
        let items = (0..<500).map { index in
            VaultItem(
                id: "item-\(index)", type: index % 5 == 0 ? .card : .login,
                name: "Service \(index)", username: "user\(index)@example.test",
                uri: "https://service\(index % 50).example.test/login",
                notes: index % 7 == 0 ? "Some notes for item \(index) with keywords alpha beta" : nil,
                encryptedPassword: "2.encrypted", favorite: index % 11 == 0,
                folderId: "folder-\(index % 8)", revisionDate: nil,
                encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
                passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
                card: nil, identity: nil, fido2Credentials: nil, attachments: nil, collectionIds: nil,
                tags: index % 13 == 0 ? ["personal"] : [], searchableFields: ["field", "value"]
            )
        }
        let session = VaultSession(
            client: nil, accessToken: nil, profileId: "perf-profile", userKey: try SymmetricCryptoKey.generate(),
            email: "perf@example.test", items: items,
            folders: [VaultFolder(id: "folder-0", name: "Personal")], isDemo: true
        )
        let view = VaultView(model: AppModel(), session: session)
        _ = view.body
        let start = CACurrentMediaTime()
        for _ in 0..<50 { _ = view.body }
        print("PROFILE  body x50: \(String(format: "%.1f", (CACurrentMediaTime() - start) * 1000)) ms")
    }
}
