import XCTest

/// End-to-end login/unlock flow regression tests.
///
/// The full sign-in test drives the real UI against the local fixture
/// Vaultwarden (scripts/setup_vaultwarden_fixtures.py) on port 8889 — the
/// rig's loopback port; 8888 is the VM-facing relay, unreachable from the
/// host — and skips itself when the server isn't running, so it exercises
/// everything locally and stays green in Xcode Cloud, mirroring the
/// integration tests.
///
/// @MainActor because the XCUIAutomation API is main-actor-isolated; UI
/// tests execute on the main thread regardless, so this only spells out
/// what already happens (and silences 57 isolation warnings).
@MainActor
final class LoginFlowUITests: XCTestCase {
    private static let fixtureServer = "http://localhost:8889"
    private static let fixtureEmail = "pbkdf2-user@iwarden.test"
    private static let fixturePassword = "fixture master password 2026!"

    override func setUp() {
        continueAfterFailure = false
    }

    /// Launches the app in a pristine state (cache/keychain/defaults reset).
    private func launchApp(prefillCredentials: Bool) -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments = ["IWARDEN_UITEST_RESET"]
        if prefillCredentials {
            // Prefills the form and selects the self-hosted server — no
            // auto-submit; the test drives the buttons.
            app.launchEnvironment = [
                "IWARDEN_DEBUG_SERVER_URL": Self.fixtureServer,
                "IWARDEN_DEBUG_EMAIL": Self.fixtureEmail,
                "IWARDEN_DEBUG_PASSWORD": Self.fixturePassword,
            ]
        }
        app.launch()
        return app
    }

    private var fixtureServerIsReachable: Bool {
        guard let url = URL(string: "\(Self.fixtureServer)/alive") else { return false }
        // Boxed rather than a captured var so the completion handler's
        // mutation is legal under strict concurrency.
        final class Flag: @unchecked Sendable { var value = false }
        let reachable = Flag()
        let done = expectation(description: "alive check")
        var request = URLRequest(url: url)
        request.timeoutInterval = 2
        URLSession.shared.dataTask(with: request) { _, response, _ in
            reachable.value = (response as? HTTPURLResponse)?.statusCode == 200
            done.fulfill()
        }.resume()
        wait(for: [done], timeout: 5)
        return reachable.value
    }

    /// No server needed: the sign-in form gates submission on its inputs.
    func testLoginScreenValidatesInput() {
        let app = launchApp(prefillCredentials: false)

        let unlockButton = app.buttons["Unlock Vault"]
        XCTAssertTrue(unlockButton.waitForExistence(timeout: 10))
        XCTAssertFalse(unlockButton.isEnabled, "submit must be disabled with empty credentials")

        app.textFields["Email address"].tap()
        app.textFields["Email address"].typeText("user@example.com")
        app.secureTextFields["Master password"].tap()
        app.secureTextFields["Master password"].typeText("a password")
        XCTAssertTrue(unlockButton.isEnabled, "submit must enable once credentials are present")
    }

    /// Full round trip: sign in against the fixture server, see the vault,
    /// decline the quick-unlock offer, lock, and unlock again with the
    /// master password.
    func testSignInLockUnlockRoundTrip() throws {
        try XCTSkipUnless(
            fixtureServerIsReachable,
            "fixture Vaultwarden not running at \(Self.fixtureServer); start the iwarden-vaultwarden container"
        )
        let app = launchApp(prefillCredentials: true)

        // Sign in with the prefilled credentials.
        let unlockButton = app.buttons["Unlock Vault"]
        XCTAssertTrue(unlockButton.waitForExistence(timeout: 10))
        XCTAssertTrue(unlockButton.isEnabled)
        unlockButton.tap()

        // The vault appears behind the one-time quick-unlock offer sheet;
        // nothing may be enrolled without opting in, so dismiss it.
        let quickUnlockSheet = app.navigationBars["Quick Unlock"]
        XCTAssertTrue(quickUnlockSheet.waitForExistence(timeout: 30), "quick-unlock offer should appear on first unlocked session")
        app.buttons["Done"].tap()

        // The unlocked vault lands on the collections sidebar; open All Items
        // and confirm the synced fixture login is listed.
        openAllItems(app)
        XCTAssertTrue(app.staticTexts["iWarden Fixture Login"].waitForExistence(timeout: 10))

        // Lock the vault. Regular widths keep the sidebar-footer button; on
        // compact (the tab-bar layout) Lock lives in the item list's More
        // menu instead, so branch on which affordance is actually on screen.
        let lockButton = app.buttons["Lock Vault"]
        if lockButton.isHittable {
            lockButton.tap()
        } else {
            app.buttons["vault-more-menu"].tap()
            XCTAssertTrue(lockButton.waitForExistence(timeout: 5), "Lock Vault should appear in the More menu on compact widths")
            lockButton.tap()
        }
        let masterPasswordField = app.secureTextFields["Master password"]
        XCTAssertTrue(masterPasswordField.waitForExistence(timeout: 10))

        // Unlock offline with the master password.
        masterPasswordField.tap()
        masterPasswordField.typeText(Self.fixturePassword)
        app.buttons["Unlock"].firstMatch.tap()

        openAllItems(app)
        XCTAssertTrue(app.staticTexts["iWarden Fixture Login"].waitForExistence(timeout: 30))
    }

    /// Selects the All Items collection in the sidebar (no-op if the list is
    /// already showing, e.g. on a wide layout where columns are side by side).
    private func openAllItems(_ app: XCUIApplication) {
        let allItems = app.staticTexts["All Items"]
        if allItems.waitForExistence(timeout: 10) {
            allItems.tap()
        }
    }

    /// Returns to the sidebar column on a collapsed (iPhone) layout. Keyed
    /// off the sidebar's own Lock Vault button rather than the back
    /// button's label — the label is the sidebar's title and varies by OS.
    private func backToSidebar(_ app: XCUIApplication) {
        guard !app.buttons["Lock Vault"].exists else { return }
        let back = app.navigationBars.buttons.element(boundBy: 0)
        if back.exists {
            back.tap()
            _ = app.buttons["Lock Vault"].waitForExistence(timeout: 5)
        }
    }
}
