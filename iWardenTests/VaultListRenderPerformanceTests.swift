import SwiftUI
import WardenAPI
import WardenCrypto
import WardenVault
import XCTest
@testable import iWarden

/// Per-update cost of the real vault list surface, measured where SwiftUI
/// actually spends the time synchronously: evaluating `VaultView.body` (which
/// runs the whole filter pipeline) and `VaultItemRow.body` for each row.
/// Layout/painting is driven by SwiftUI's deferred render loop and isn't
/// captured here; see `VaultListPerformanceTests` for the pure pipeline.
@MainActor
final class VaultListRenderPerformanceTests: XCTestCase {
    private func makeItems(count: Int) -> [VaultItem] {
        (0..<count).map { index in
            VaultItem(
                id: "item-\(index)", type: index % 5 == 0 ? .card : .login,
                name: "Service \(index)",
                username: "user\(index)@example.test",
                uri: "https://service\(index % 50).example.test/login",
                notes: index % 7 == 0 ? "Some notes for item \(index) with keywords alpha beta" : nil,
                encryptedPassword: "2.encrypted", favorite: index % 11 == 0,
                folderId: "folder-\(index % 8)",
                revisionDate: "2026-11-\(String(format: "%02d", index % 28 + 1))T00:00:00Z",
                encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
                passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
                card: nil, identity: nil, fido2Credentials: nil, attachments: nil, collectionIds: nil,
                tags: index % 13 == 0 ? ["personal"] : [],
                searchableFields: ["field\(index % 30)", "value \(index)"]
            )
        }
    }

    private func makeSession(count: Int) throws -> VaultSession {
        VaultSession(
            client: nil, accessToken: nil, profileId: "perf-profile", userKey: try SymmetricCryptoKey.generate(),
            email: "perf@example.test", items: makeItems(count: count),
            folders: [VaultFolder(id: "folder-0", name: "Personal")], isDemo: true
        )
    }

    private func best(_ label: String, iterations: Int = 10, _ body: () -> some Any) {
        _ = body() // warm-up
        var best = Double.infinity
        for _ in 0..<iterations {
            let start = CACurrentMediaTime()
            _ = body()
            best = min(best, (CACurrentMediaTime() - start) * 1000)
        }
        print("PERF-RENDER  \(label): \(String(format: "%.3f", best)) ms")
    }

    func testVaultViewBodyCost() throws {
        for count in [100, 500, 2000] {
            let session = try makeSession(count: count)
            let model = AppModel()
            let view = VaultView(model: model, session: session)
            best("\(count) items, VaultView.body", iterations: count == 2000 ? 5 : 10) { view.body }
        }
    }

    func testRowBodyCost() throws {
        let items = makeItems(count: 500)
        let model = AppModel()
        for (label, subset) in [("20 rows", Array(items.prefix(20))), ("500 rows", items)] {
            best(label + ", VaultItemRow.body") {
                for item in subset {
                    _ = VaultItemRow(
                        item: item, hasPendingChange: false, hasCustomIcon: false,
                        loadIconData: { _ in nil }, iconsBaseURL: nil
                    ).body
                }
            }
        }
    }
}
