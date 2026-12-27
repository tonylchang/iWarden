import XCTest
@testable import iWarden

/// Covers `PrivacyShieldSelection.targets` — which windows get an opaque shield
/// when the app resigns active.
///
/// Round 20b B.5: the rule shielded only main-capable windows, so an attached
/// sheet (its own window, ordered above its parent, `canBecomeMain == false`)
/// was left uncovered and a decrypted attachment preview stayed readable in
/// Mission Control. Missing a window here silently exposes plaintext, so the
/// selection is worth pinning down.
///
/// The rule is generic over the window type, so these run on every platform
/// rather than only where AppKit exists.
final class PrivacyScreenTests: XCTestCase {
    /// Stands in for an `NSWindow` and its attached sheets.
    private final class FakeWindow {
        let eligible: Bool
        var sheets: [FakeWindow] = []
        init(eligible: Bool = true) { self.eligible = eligible }
    }

    private func targets(_ roots: [FakeWindow]) -> [FakeWindow] {
        PrivacyShieldSelection.targets(
            roots: roots, isEligible: { $0.eligible }, sheets: { $0.sheets }
        )
    }

    private func contains(_ result: [FakeWindow], _ window: FakeWindow) -> Bool {
        result.contains { $0 === window }
    }

    /// The B.5 regression: a sheet on an eligible window must be shielded too.
    func testAttachedSheetIsShielded() {
        let main = FakeWindow(), sheet = FakeWindow(eligible: false)
        main.sheets = [sheet]
        let result = targets([main])
        XCTAssertTrue(contains(result, sheet), "an attached sheet must get its own shield")
        XCTAssertTrue(contains(result, main))
        XCTAssertEqual(result.count, 2)
    }

    /// A sheet presented from a sheet — e.g. the attachment preview opened from
    /// the item editor.
    func testNestedSheetsAreShielded() {
        let main = FakeWindow(), sheet = FakeWindow(eligible: false)
        let nested = FakeWindow(eligible: false)
        sheet.sheets = [nested]
        main.sheets = [sheet]
        let result = targets([main])
        XCTAssertTrue(contains(result, nested), "nested sheets must be shielded too")
        XCTAssertEqual(result.count, 3)
    }

    /// Ineligible roots (hidden, or panels that can't become main) contribute
    /// nothing — including their sheets, which aren't on screen either.
    func testIneligibleWindowsAndTheirSheetsAreSkipped() {
        let hidden = FakeWindow(eligible: false)
        hidden.sheets = [FakeWindow(eligible: false)]
        XCTAssertTrue(targets([hidden]).isEmpty)
    }

    /// A window reachable both as a root and as another's sheet must not be
    /// shielded twice — duplicate overlays leak windows, and `hide()` would
    /// only detach the ones it tracked.
    func testNoDuplicateTargets() {
        let main = FakeWindow(), sheet = FakeWindow()
        main.sheets = [sheet]
        let result = targets([main, sheet])
        XCTAssertEqual(result.count, 2)
    }

    func testNoWindowsYieldsNoTargets() {
        XCTAssertTrue(targets([]).isEmpty)
    }

    /// Every eligible top-level window is shielded, not just the first — the
    /// app can have more than one window on screen.
    func testMultipleEligibleRoots() {
        let first = FakeWindow(), second = FakeWindow()
        XCTAssertEqual(targets([first, second]).count, 2)
    }
}
