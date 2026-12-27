import WardenAPI
import WardenCrypto
import XCTest
@testable import iWarden

/// Benchmarks the pure vault-list pipeline (`VaultView.applyingFilters`) at
/// realistic vault sizes. `filteredItems` re-runs this whole pipeline on every
/// body evaluation (each keystroke, each search clear), so per-call cost here
/// is the baseline a caching/memoization change must beat.
///
/// Not an `XCTMetric` performance test: the numbers are also printed so a
/// before/after comparison can be recorded in the PR rather than only a
/// baseline threshold.
final class VaultListPerformanceTests: XCTestCase {
    private func item(_ index: Int, sortKey: String) -> VaultItem {
        VaultItem(
            id: "item-\(index)", type: index % 5 == 0 ? .card : .login,
            name: "\(sortKey) Item \(index)",
            username: "user\(index)@example.test",
            uri: "https://service\(index % 50).example.test/login",
            notes: index % 7 == 0 ? "Some notes for item \(index) with keywords alpha beta" : nil,
            encryptedPassword: "2.encrypted", favorite: index % 11 == 0,
            folderId: "folder-\(index % 8)", revisionDate: "2026-11-\(String(format: "%02d", index % 28 + 1))T00:00:00Z",
            encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
            card: nil, identity: nil, fido2Credentials: nil, attachments: nil, collectionIds: nil,
            tags: index % 13 == 0 ? ["personal"] : [],
            searchableFields: ["field\(index % 30)", "value \(index)"]
        )
    }

    private func vault(count: Int) -> [VaultItem] {
        (0..<count).map { item($0, sortKey: "Service") }
    }

    /// Best-of-N elapsed time in milliseconds for one pipeline call.
    private func measure(_ label: String, iterations: Int = 20, _ body: () -> [VaultItem]) -> Double {
        _ = body() // warm-up
        var best = Double.infinity
        for _ in 0..<iterations {
            let start = DispatchTime.now().uptimeNanoseconds
            let result = body()
            let elapsed = Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000
            precondition(!result.isEmpty || label.contains("empty"))
            best = min(best, elapsed)
        }
        print("PERF  \(label): \(String(format: "%.3f", best)) ms")
        return best
    }

    func testFilterPipelineCostByVaultSize() {
        for count in [100, 500, 2000] {
            let items = vault(count: count)
            _ = measure("\(count) items, no filter, name sort", iterations: count == 2000 ? 10 : 20) {
                VaultView.applyingFilters(to: items, collection: .all, typeFilter: [], searchText: "")
            }
            _ = measure("\(count) items, search 'service1', name sort", iterations: count == 2000 ? 10 : 20) {
                VaultView.applyingFilters(to: items, collection: .all, typeFilter: [], searchText: "service1")
            }
            _ = measure("\(count) items, search clear (empty), name sort", iterations: count == 2000 ? 10 : 20) {
                VaultView.applyingFilters(to: items, collection: .all, typeFilter: [], searchText: "")
            }
            _ = measure("\(count) items, no filter, lastUsed sort", iterations: count == 2000 ? 10 : 20) {
                let lastUsed = Dictionary(uniqueKeysWithValues: items.map { ($0.id, Date(timeIntervalSince1970: Double($0.name.count * 60))) })
                return VaultView.applyingFilters(
                    to: items, collection: .all, typeFilter: [], searchText: "", sort: .lastUsed, lastUsed: lastUsed
                )
            }
        }
    }

    /// Search scales with the number of query characters typed: each keystroke
    /// re-runs the full pipeline over the whole vault.
    func testTypingSearchCost() {
        let items = vault(count: 500)
        var query = ""
        for character in "service12" {
            query.append(character)
            _ = measure("500 items, typed '\(query)'", iterations: 10) {
                VaultView.applyingFilters(to: items, collection: .all, typeFilter: [], searchText: query)
            }
        }
    }
}
