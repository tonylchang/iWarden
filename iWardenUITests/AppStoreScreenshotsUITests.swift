import XCTest

/// Captures the App Store listing screenshots against the local fixture
/// Vaultwarden (`scripts/rig_host.sh start`, port 8889) and writes full-
/// resolution PNGs to `IWARDEN_SCREENSHOT_OUTDIR`. Run it on the device
/// class whose set you are refreshing:
///
///   iPhone 17 Pro Max  -> APP_IPHONE_67  (1320 x 2868)
///   iPad Pro 13" (M5)  -> APP_IPAD_PRO_3GEN_129 (2064 x 2752)
///
/// The sign-in chain is completed by the DEBUG env hooks (autosubmit + 2FA
/// secret) and `IWARDEN_DEBUG_ENABLE_PIN` pre-enrolls quick unlock so the
/// first-unlock offer sheet never covers the vault. Set the simulator status
/// bar first: `simctl status_bar <udid> override --time 9:41 ...`.
///
/// Debug-only hooks; the test is a no-op against a Release build.
@MainActor
final class AppStoreScreenshotsUITests: XCTestCase {
    private static let server = "http://localhost:8889"
    private static let email = "round3-user@iwarden.test"
    private static let password = "fixture master password 2026!"
    private static let twoFactorSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
    private static var outDir: String {
        ProcessInfo.processInfo.environment["IWARDEN_SCREENSHOT_OUTDIR"] ?? "/tmp/iwarden-screenshots"
    }

    private var app: XCUIApplication!

    override func setUpWithError() throws {
        // The capture needs the local fixture server; Xcode Cloud has none, so
        // skip instead of failing the CI test action on every run.
        try XCTSkipUnless(Self.fixtureServerIsReachable(Self.server),
                          "Fixture Vaultwarden not reachable at \(Self.server); run scripts/rig_host.sh start")
    }

    private nonisolated static func fixtureServerIsReachable(_ server: String) -> Bool {
        guard let url = URL(string: server + "/alive") else { return false }
        var request = URLRequest(url: url)
        request.timeoutInterval = 3
        let done = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var reachable = false
        URLSession.shared.dataTask(with: request) { _, response, _ in
            reachable = (response as? HTTPURLResponse)?.statusCode == 200
            done.signal()
        }.resume()
        _ = done.wait(timeout: .now() + 5)
        return reachable
    }

    override func setUp() {
        continueAfterFailure = true
        try? FileManager.default.createDirectory(
            atPath: Self.outDir, withIntermediateDirectories: true)
    }

    func testCaptureListingScreenshots() {
        app = XCUIApplication()
        app.launchArguments = ["IWARDEN_UITEST_RESET"]
        app.launchEnvironment = [
            "IWARDEN_DEBUG_SERVER_URL": Self.server,
            "IWARDEN_DEBUG_EMAIL": Self.email,
            "IWARDEN_DEBUG_PASSWORD": Self.password,
            "IWARDEN_DEBUG_2FA_SECRET": Self.twoFactorSecret,
            "IWARDEN_DEBUG_AUTOSUBMIT": "1",
            "IWARDEN_DEBUG_ENABLE_PIN": "246810",
            "IWARDEN_DEBUG_DISABLE_PRIVACY_SHIELD": "1",
        ]
        app.launch()

        // 1. Vault: the landing list, fully loaded.
        let firstRow = app.staticTexts["iWarden Fixture Login"].firstMatch
        XCTAssertTrue(firstRow.waitForExistence(timeout: 60), "vault did not load")
        if app.navigationBars["Quick Unlock"].waitForExistence(timeout: 2) {
            app.buttons["Done"].firstMatch.tap()
        }
        settle(1.5)
        snap("01-vault")

        // 2. Detail: the TOTP login shows the live verification code.
        let totpRow = app.staticTexts["iWarden TOTP Login"].firstMatch
        if totpRow.waitForExistence(timeout: 10) {
            if !totpRow.isHittable { app.swipeUp(); settle(0.3) }
            totpRow.tap()
            settle(1.2)
            snap("02-detail")
            back()
            app.swipeDown()
            settle(0.3)
        } else {
            XCTFail("TOTP login row missing")
        }

        // 3. Generator, 4. Send, 5. Settings: tab bar on iPhone, sidebar
        // footer (sheets) on iPad/regular width.
        if !usesTabBar { backToSidebar() }
        if open(tab: "Generator", sidebar: "Password Generator") {
            _ = app.navigationBars["Generator"].waitForExistence(timeout: 8)
            settle(0.8)
            snap("03-generator")
            if !usesTabBar { tap(app.buttons["Done"], timeout: 4) }
        } else {
            XCTFail("generator entry missing")
        }

        if open(tab: "Send", sidebar: "Send") {
            _ = app.navigationBars["Send"].waitForExistence(timeout: 8)
            settle(1.2)
            snap("04-send")
            if !usesTabBar, !tap(app.buttons["Done"], timeout: 4) { app.swipeDown() }
        } else {
            XCTFail("send entry missing")
        }

        if open(tab: "Settings", sidebar: "Settings") {
            _ = app.navigationBars["Settings"].waitForExistence(timeout: 8)
            settle(0.8)
            snap("05-settings")
        } else {
            XCTFail("settings entry missing")
        }
    }

    private var usesTabBar: Bool { app.tabBars.firstMatch.exists }

    private func open(tab: String, sidebar: String) -> Bool {
        if usesTabBar {
            let tabButton = app.tabBars.buttons[tab].firstMatch
            if tabButton.waitForExistence(timeout: 5) { tabButton.tap(); settle(0.5); return true }
        }
        return tap(app.buttons[sidebar])
    }

    // MARK: - Helpers (same shapes as ScreenWalkerUITests)

    private func snap(_ slug: String) {
        settle(0.6)
        let png = XCUIScreen.main.screenshot().pngRepresentation
        try? png.write(to: URL(fileURLWithPath: Self.outDir).appendingPathComponent("\(slug).png"))
    }

    private func settle(_ seconds: Double = 0.8) {
        Thread.sleep(forTimeInterval: seconds)
    }

    @discardableResult
    private func tap(_ element: XCUIElement, timeout: TimeInterval = 8) -> Bool {
        guard element.waitForExistence(timeout: timeout) else { return false }
        var swipes = 0
        while !element.isHittable, swipes < 3 { app.swipeUp(); settle(0.3); swipes += 1 }
        while !element.isHittable, swipes < 5 { app.swipeDown(); settle(0.3); swipes += 1 }
        guard element.isHittable else { return false }
        element.tap()
        return true
    }

    private func back() {
        let backButton = app.navigationBars.buttons.element(boundBy: 0)
        if backButton.exists, backButton.isHittable { backButton.tap() }
        settle(0.4)
    }

    /// Collapsed (iPhone) layouts need the sidebar column brought back;
    /// regular (iPad) layouts already show it.
    private func backToSidebar() {
        for _ in 0..<3 {
            if app.buttons["Lock Vault"].exists, app.buttons["Lock Vault"].isHittable { return }
            let backButton = app.navigationBars.buttons.element(boundBy: 0)
            guard backButton.exists else { break }
            backButton.tap()
            settle(0.4)
        }
        _ = app.buttons["Lock Vault"].waitForExistence(timeout: 5)
    }
}
