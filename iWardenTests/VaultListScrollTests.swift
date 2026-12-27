#if os(macOS)
import AppKit
import SwiftUI
import WardenAPI
import WardenCrypto
import WardenVault
import XCTest
@testable import iWarden

/// Selecting an item after scrolling must leave the item list where it is, and
/// opening one from outside the list must scroll to it.
///
/// The list estimates undrawn rows at its minimum row height and falls back to
/// that estimate when the selection moves while the old one is off screen. If
/// the minimum differs from the real height, the clicked row jumps away.
@MainActor
final class VaultListScrollTests: XCTestCase {
    private let itemCount = 600

    func testSelectingAfterScrollingKeepsTheRowInView() async throws {
        let window = try makeVaultWindow()
        defer { window.close() }
        let table = try await itemTable(in: window)
        let scrollView = try XCTUnwrap(table.enclosingScrollView)
        let clip = scrollView.contentView

        table.selectRowIndexes([0], byExtendingSelection: false)
        try await Task.sleep(for: .milliseconds(300))

        for target in [120, 300, 420] {
            // Scroll in steps, as a trackpad does, so passed rows get measured.
            while table.rows(in: table.visibleRect).location < target {
                let before = clip.bounds.minY
                clip.scroll(to: NSPoint(x: 0, y: before + 150))
                scrollView.reflectScrolledClipView(clip)
                try await Task.sleep(for: .milliseconds(10))
                guard clip.bounds.minY > before else { return XCTFail("The list stopped scrolling before row \(target)") }
            }
            try await Task.sleep(for: .milliseconds(300))

            let row = table.rows(in: table.visibleRect).location + 5
            XCTAssertEqual(
                table.rect(ofRow: row).height, Theme.macListRowHeight, accuracy: 0.5,
                "Theme.macListRowHeight must match the height rows really have"
            )
            let offset = clip.bounds.minY
            let contentHeight = table.frame.height

            table.selectRowIndexes([row], byExtendingSelection: false)
            try await Task.sleep(for: .milliseconds(700))

            XCTAssertEqual(table.selectedRow, row)
            XCTAssertTrue(
                NSLocationInRange(row, table.rows(in: table.visibleRect)),
                "Row \(row) scrolled out of view when it was selected"
            )
            XCTAssertEqual(clip.bounds.minY, offset, accuracy: 1)
            XCTAssertEqual(table.frame.height, contentHeight, accuracy: 1)
        }
    }

    func testOpeningAnItemFromElsewhereScrollsToIt() async throws {
        let model = AppModel()
        let window = try makeVaultWindow(model: model)
        defer { window.close() }
        _ = try await itemTable(in: window)

        // Far down, back up, and to the very end.
        for row in [300, 10, itemCount - 1] {
            open(row, with: model)
            try await assertRowIsSelectedAndVisible(row, in: window)
        }

        // A row that is already visible stays where it is. Nothing signals
        // that the list won't move, so this part waits a fixed time.
        open(300, with: model)
        try await assertRowIsSelectedAndVisible(300, in: window)
        try await Task.sleep(for: .milliseconds(600))
        let table = try await itemTable(in: window)
        let clip = try XCTUnwrap(table.enclosingScrollView).contentView
        let offset = clip.bounds.minY
        let visible = table.rows(in: table.visibleRect)
        open(visible.location + visible.length / 2, with: model)
        try await assertRowIsSelectedAndVisible(visible.location + visible.length / 2, in: window)
        try await Task.sleep(for: .milliseconds(600))
        XCTAssertEqual(clip.bounds.minY, offset, accuracy: 1)

        // Opening the selected item again reveals it again.
        open(300, with: model)
        try await assertRowIsSelectedAndVisible(300, in: window)
        try await Task.sleep(for: .milliseconds(600))
        clip.scroll(to: .zero)
        table.enclosingScrollView?.reflectScrolledClipView(clip)
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertFalse(NSLocationInRange(300, table.rows(in: table.visibleRect)))
        open(300, with: model)
        try await assertRowIsSelectedAndVisible(300, in: window)
    }

    /// A widget link opened while locked waits for the vault to appear.
    func testAnItemRequestedBeforeTheVaultAppearsIsRevealed() async throws {
        let model = AppModel()
        model.request(.openItem("item-300"))
        let window = try makeVaultWindow(model: model)
        defer { window.close() }
        try await assertRowIsSelectedAndVisible(300, in: window)
    }

    func testOpeningAnItemFromAnotherCollectionScrollsToIt() async throws {
        let model = AppModel()
        let window = try makeVaultWindow(model: model)
        defer { window.close() }
        _ = try await itemTable(in: window)

        // Pick Favorites in the sidebar. Its row index depends on whether
        // the section above it counts as a row.
        let favorites = (0..<itemCount).filter { $0 % 11 == 0 }.count
        let sidebar = try XCTUnwrap(tables(in: window).first { $0.numberOfRows < 20 && $0.numberOfRows > 1 })
        for row in 1...2 where !tables(in: window).contains(where: { $0.numberOfRows == favorites }) {
            sidebar.selectRowIndexes([row], byExtendingSelection: false)
            try await Task.sleep(for: .milliseconds(500))
        }
        _ = try await itemTable(in: window, rows: favorites)
        open(305, with: model)
        try await assertRowIsSelectedAndVisible(305, in: window)
    }

    func testOpeningAnItemClearsASearchOnlyWhenItHidesTheItem() async throws {
        let model = AppModel()
        let window = try makeVaultWindow(model: model)
        defer { window.close() }
        _ = try await itemTable(in: window)

        // "Service 03" matches items 300 to 399, so the search stays.
        model.request(.search("Service 03"))
        _ = try await itemTable(in: window, rows: 100)
        open(380, with: model)
        try await assertRowIsSelectedAndVisible(80, in: window, rows: 100)

        // It hides item 450, so the search goes.
        open(450, with: model)
        try await assertRowIsSelectedAndVisible(450, in: window)

        // A search without results replaces the list entirely.
        model.request(.search("no such item"))
        try await waitUntil("The list is replaced") { !tables(in: window).contains { $0.numberOfRows >= 100 } }
        open(200, with: model)
        try await assertRowIsSelectedAndVisible(200, in: window)
    }

    private func open(_ index: Int, with model: AppModel) {
        model.request(.openItem("item-\(index)"))
    }

    /// Polls, so a slow machine gets more time without slowing a fast one.
    private func waitUntil(
        _ what: String, timeout: Duration = .seconds(10), line: UInt = #line, _ condition: () -> Bool
    ) async throws {
        let deadline = ContinuousClock.now + timeout
        while !condition() {
            guard ContinuousClock.now < deadline else { return XCTFail("Timed out: \(what)", line: line) }
            try await Task.sleep(for: .milliseconds(50))
        }
    }

    private func assertRowIsSelectedAndVisible(
        _ row: Int, in window: NSWindow, rows: Int? = nil, line: UInt = #line
    ) async throws {
        try await waitUntil("Row \(row) is selected and visible", line: line) {
            guard let table = tables(in: window).first(where: { $0.numberOfRows == rows ?? itemCount }),
                  table.selectedRow == row, let scrollView = table.enclosingScrollView else { return false }
            // Fully inside the area the toolbar and banners leave uncovered.
            let insets = scrollView.contentInsets
            var uncovered = scrollView.contentView.bounds
            uncovered.origin.y += insets.top
            uncovered.size.height -= insets.top + insets.bottom
            let rect = table.rect(ofRow: row)
            return rect.minY >= uncovered.minY - 1 && rect.maxY <= uncovered.maxY + 1
        }
    }

    private func makeVaultWindow(model: AppModel = AppModel()) throws -> NSWindow {
        let items = (0..<itemCount).map { index in
            VaultItem(
                id: "item-\(index)", type: .login, name: String(format: "Service %04d", index),
                // Some rows have no second line; the icon still sets the height.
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
        let window = NSWindow(
            contentRect: NSRect(x: 80, y: 80, width: 1150, height: 750),
            styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false
        )
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: VaultView(model: model, session: session))
        window.orderFrontRegardless()
        return window
    }

    private func tables(in window: NSWindow) -> [NSTableView] {
        func find(_ view: NSView) -> [NSTableView] {
            (view as? NSTableView).map { [$0] } ?? view.subviews.flatMap(find)
        }
        return window.contentView.map(find) ?? []
    }

    /// The item list's table, once SwiftUI has filled it.
    private func itemTable(in window: NSWindow, rows: Int? = nil) async throws -> NSTableView {
        for _ in 0..<50 {
            if let table = tables(in: window).first(where: { $0.numberOfRows == rows ?? itemCount }) {
                try await Task.sleep(for: .milliseconds(500))
                return table
            }
            try await Task.sleep(for: .milliseconds(100))
        }
        return try XCTUnwrap(nil, "The item list never appeared")
    }
}
#endif
