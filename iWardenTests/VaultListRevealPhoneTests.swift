#if os(iOS)
import SwiftUI
import UIKit
import WardenAPI
import WardenCrypto
import WardenVault
import XCTest
@testable import iWarden

/// On iPhone an opened item covers the list, so what matters is where the
/// list is after going back.
@MainActor
final class VaultListRevealPhoneTests: XCTestCase {
    private let itemCount = 600

    override func setUp() async throws {
        try XCTSkipUnless(UIDevice.current.userInterfaceIdiom == .phone, "Covers the collapsed iPhone layout")
    }

    /// Repeated in fresh views: an unanchored scroll missed only sometimes.
    func testGoingBackShowsTheOpenedItem() async throws {
        for index in [300, 150, 450, 300, 580, 300, 80, 520] {
            let model = AppModel()
            let window = try makeVaultWindow(model: model)
            defer { window.isHidden = true }
            try await waitUntil("The list appears") { itemList(in: window) != nil }

            try await openAndGoBack(index, model: model, window: window)
            try await waitUntil("Item \(index) is visible after going back") { isUncovered(index, in: window) }
        }
    }

    func testOpeningAnItemTheSearchHidesLeavesSearch() async throws {
        let model = AppModel()
        let window = try makeVaultWindow(model: model)
        defer { window.isHidden = true }
        try await waitUntil("The list appears") { itemList(in: window) != nil }

        model.request(.search("Service 03"))
        try await waitUntil("Search is active") { isSearching(in: window) && itemList(in: window, rows: 100) != nil }
        // UIKit ignores a push while search is still animating in.
        try await Task.sleep(for: .milliseconds(1500))

        try await openAndGoBack(450, model: model, window: window)
        try await waitUntil("Search is closed") { !isSearching(in: window) }
        try await waitUntil("Item 450 is visible after going back") { isUncovered(450, in: window) }
    }

    // MARK: Helpers

    private func openAndGoBack(_ index: Int, model: AppModel, window: UIWindow) async throws {
        model.request(.openItem("item-\(index)"))
        try await waitUntil("The item opens") { pushed(in: window) != nil }
        // Let the push finish; going back mid-transition is ignored.
        try await Task.sleep(for: .milliseconds(900))
        pushed(in: window)?.popViewController(animated: true)
        try await Task.sleep(for: .milliseconds(900))
    }

    /// The navigation controller showing a detail screen above the list.
    private func pushed(in window: UIWindow) -> UINavigationController? {
        controllers(in: window).compactMap { $0 as? UINavigationController }.first { navigation in
            guard let top = navigation.topViewController, navigation.viewControllers.count > 1 else { return false }
            return top.viewIfLoaded.map { find(UICollectionView.self, in: $0) }?
                .contains { $0.numberOfSections == 1 && $0.numberOfItems(inSection: 0) >= 100 } == false
        }
    }

    private func isSearching(in window: UIWindow) -> Bool {
        controllers(in: window).contains { $0.navigationItem.searchController?.isActive == true }
    }

    private func isUncovered(_ index: Int, in window: UIWindow) -> Bool {
        guard let list = itemList(in: window), list.window != nil,
              let cell = list.cellForItem(at: IndexPath(item: index, section: 0)) else { return false }
        let uncovered = list.bounds.inset(by: list.adjustedContentInset)
        return cell.frame.minY >= uncovered.minY - 1 && cell.frame.maxY <= uncovered.maxY + 1
    }

    private func itemList(in window: UIWindow, rows: Int? = nil) -> UICollectionView? {
        find(UICollectionView.self, in: window).first {
            $0.numberOfSections == 1 && $0.numberOfItems(inSection: 0) == rows ?? itemCount
        }
    }

    private func find<V: UIView>(_ type: V.Type, in view: UIView) -> [V] {
        ((view as? V).map { [$0] } ?? []) + view.subviews.flatMap { find(type, in: $0) }
    }

    private func controllers(in window: UIWindow) -> [UIViewController] {
        func all(_ controller: UIViewController) -> [UIViewController] {
            [controller] + controller.children.flatMap(all)
        }
        return window.rootViewController.map(all) ?? []
    }

    private func waitUntil(
        _ what: String, timeout: Duration = .seconds(10), line: UInt = #line, _ condition: () -> Bool
    ) async throws {
        let deadline = ContinuousClock.now + timeout
        while !condition() {
            guard ContinuousClock.now < deadline else { return XCTFail("Timed out: \(what)", line: line) }
            try await Task.sleep(for: .milliseconds(50))
        }
    }

    private func makeVaultWindow(model: AppModel) throws -> UIWindow {
        let items = (0..<itemCount).map { index in
            VaultItem(
                id: "item-\(index)", type: .login, name: String(format: "Service %04d", index),
                username: index % 4 == 0 ? nil : "user\(index)@example.test",
                uri: nil, notes: nil, encryptedPassword: nil, favorite: index % 11 == 0,
                folderId: nil, revisionDate: "2026-11-01T00:00:00Z",
                encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
                passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
                card: nil, identity: nil, fido2Credentials: nil, attachments: nil, collectionIds: nil,
                tags: [], searchableFields: []
            )
        }
        let session = VaultSession(
            client: nil, accessToken: nil, profileId: "scroll-profile",
            userKey: try SymmetricCryptoKey.generate(), email: "scroll@example.test",
            items: items, folders: [], isDemo: true
        )
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.rootViewController = UIHostingController(rootView: VaultView(model: model, session: session))
        window.makeKeyAndVisible()
        return window
    }
}
#endif
