import XCTest

/// TEMPORARY UI-review screen walker — not a regression test.
///
/// Drives the app through every reachable page against the local fixture
/// Vaultwarden and saves a numbered PNG of each to IWARDEN_WALKER_OUTDIR
/// (or /tmp/iwarden-walker). Steps are best-effort: a missing element is
/// recorded in <prefix>-missed.txt instead of aborting the walk. Delete this
/// file when the review round is done.
///
/// Layout notes baked in from the first run: on a collapsed (iPhone) width
/// the unlocked vault lands on the All Items list, the sidebar is one back
/// tap away, and the item-detail toolbar folds its tail actions (Move,
/// Archive, Delete) into a "More" overflow menu.
@MainActor
final class ScreenWalkerUITests: XCTestCase {
    private static let server = "http://localhost:8889"
    private static let password = "fixture master password 2026!"
    private static let twoFactorSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
    private static var outRoot: String {
        ProcessInfo.processInfo.environment["IWARDEN_WALKER_OUTDIR"] ?? "/tmp/iwarden-walker"
    }

    private var app: XCUIApplication!
    private var shot = 0
    private var prefix = ""
    private var missed: [String] = []

    override func setUp() {
        continueAfterFailure = true
        shot = 0
        missed = []
        try? FileManager.default.createDirectory(
            atPath: Self.outRoot, withIntermediateDirectories: true)
    }

    override func tearDown() {
        let url = URL(fileURLWithPath: Self.outRoot)
            .appendingPathComponent("\(prefix)-missed.txt")
        try? (missed.isEmpty ? "none" : missed.joined(separator: "\n"))
            .write(to: url, atomically: true, encoding: .utf8)
    }

    // MARK: - Helpers

    private func launch(email: String?, twoFactor: Bool = false) -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments = ["IWARDEN_UITEST_RESET"]
        if let email {
            var env = [
                "IWARDEN_DEBUG_SERVER_URL": Self.server,
                "IWARDEN_DEBUG_EMAIL": email,
                "IWARDEN_DEBUG_PASSWORD": Self.password,
            ]
            if twoFactor { env["IWARDEN_DEBUG_2FA_SECRET"] = Self.twoFactorSecret }
            app.launchEnvironment = env
        }
        app.launch()
        return app
    }

    private func snap(_ slug: String) {
        shot += 1
        settle(0.6)
        let png = XCUIScreen.main.screenshot().pngRepresentation
        let name = String(format: "%@-%02d-%@.png", prefix, shot, slug)
        try? png.write(to: URL(fileURLWithPath: Self.outRoot).appendingPathComponent(name))
    }

    private func settle(_ seconds: Double = 0.8) {
        Thread.sleep(forTimeInterval: seconds)
    }

    /// Waits for the element, scrolls it into view if needed, and taps it.
    @discardableResult
    private func tap(_ element: XCUIElement, _ what: String, timeout: TimeInterval = 8) -> Bool {
        guard element.waitForExistence(timeout: timeout) else {
            missed.append("tap: \(what)")
            return false
        }
        var swipes = 0
        while !element.isHittable, swipes < 3 {
            app.swipeUp()
            settle(0.3)
            swipes += 1
        }
        while !element.isHittable, swipes < 5 {
            app.swipeDown()
            settle(0.3)
            swipes += 1
        }
        guard element.isHittable else {
            missed.append("unhittable: \(what)")
            return false
        }
        element.tap()
        return true
    }

    private func exists(_ element: XCUIElement, _ what: String, timeout: TimeInterval = 10) -> Bool {
        guard element.waitForExistence(timeout: timeout) else {
            missed.append("wait: \(what)")
            return false
        }
        return true
    }

    /// Cancels a confirmation dialog / action sheet, with fallbacks.
    private func cancelDialog(_ what: String) {
        for candidate in [app.buttons["Cancel"].firstMatch, app.sheets.buttons["Cancel"].firstMatch] {
            if candidate.waitForExistence(timeout: 2), candidate.isHittable {
                candidate.tap()
                settle(0.4)
                return
            }
        }
        missed.append("cancelDialog: \(what)")
        app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.1)).tap()
        settle(0.4)
    }

    /// Dismiss an open context/toolbar menu by tapping outside it.
    private func dismissMenu() {
        app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.93)).tap()
        settle(0.4)
    }

    private func back() {
        let backButton = app.navigationBars.buttons.element(boundBy: 0)
        if backButton.exists, backButton.isHittable { backButton.tap() }
        settle(0.4)
    }

    /// Collapsed (iPhone) layouts need the sidebar column brought back.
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

    private func openAllItems() {
        let allItems = app.staticTexts["All Items"]
        if allItems.waitForExistence(timeout: 8), allItems.isHittable { allItems.tap() }
        settle(0.5)
    }

    /// Signs in (optionally through the 2FA step), dismisses the quick-unlock
    /// offer, and lands on the All Items list (collapsed width).
    private func signInAndLand(twoFactor: Bool, capture: Bool) {
        if capture { snap("login-prefilled") }
        tap(app.buttons["Unlock Vault"], "Unlock Vault")
        if twoFactor {
            if exists(app.staticTexts["Two-step Login"], "2FA section", timeout: 25) {
                settle(2.0) // debug hook fills the code after the challenge round-trip
                if capture { snap("login-2fa") }
                // The primary button's ZStack label doesn't always expose a
                // plain "Verify"; match loosely, else submit via the code
                // field's onSubmit (Return key).
                let verify = app.buttons.matching(
                    NSPredicate(format: "label CONTAINS[c] 'Verify'")).firstMatch
                if !tap(verify, "Verify 2FA", timeout: 6) {
                    let codeField = app.textFields["Verification code"].firstMatch
                    if tap(codeField, "2FA code field", timeout: 5) {
                        codeField.typeText("\n")
                    }
                }
            }
        }
        if exists(app.navigationBars["Quick Unlock"], "quick-unlock offer", timeout: 40) {
            if capture { snap("quick-unlock-offer") }
            tap(app.buttons["Done"], "quick-unlock Done")
        }
        settle(0.5)
    }

    /// Opens an item from the current list and captures its detail.
    private func captureDetail(item: String, slug: String, extra: ((XCUIApplication) -> Void)? = nil) {
        let row = app.staticTexts[item].firstMatch
        guard exists(row, "item row \(item)") else { return }
        if !row.isHittable { app.swipeUp(); settle(0.3) }
        guard row.isHittable else { missed.append("unhittable row: \(item)"); return }
        row.tap()
        settle(0.6)
        snap(slug)
        extra?(app)
        back()
        // A long detail page may have left the list scrolled; reset.
        app.swipeDown()
        settle(0.3)
    }

    // MARK: - Tour 1: auth screens (no credentials)

    func testWalk01Auth() {
        prefix = "auth"
        app = launch(email: nil)
        _ = app.buttons["Unlock Vault"].waitForExistence(timeout: 15)
        snap("login-initial")

        if tap(app.buttons["Create Account"], "Create Account") {
            settle(0.8)
            snap("create-account")
            app.swipeUp()
            snap("create-account-2")
            if !tap(app.buttons["Cancel"], "create-account Cancel", timeout: 4) {
                app.swipeDown()
            }
        }
    }

    // MARK: - Tour 2: the full vault (round3 account, authenticator 2FA)

    func testWalk02MainTour() {
        prefix = "main"
        app = launch(email: "round3-user@iwarden.test", twoFactor: true)
        _ = app.buttons["Unlock Vault"].waitForExistence(timeout: 15)
        signInAndLand(twoFactor: true, capture: true)

        // --- Item list (the landing screen on iPhone) ---
        _ = app.staticTexts["iWarden Fixture Login"].waitForExistence(timeout: 15)
        snap("vault-all-items")
        app.swipeUp()
        snap("vault-all-items-2")
        app.swipeDown()
        settle(0.3)

        // Toolbar menus.
        if tap(app.buttons["vault-sort-menu"], "sort menu", timeout: 5) {
            settle(0.4); snap("menu-sort"); dismissMenu()
        }
        if tap(app.buttons["vault-type-filter-menu"], "type filter menu", timeout: 5) {
            settle(0.4); snap("menu-type-filter"); dismissMenu()
        }
        if tap(app.buttons["vault-tag-filter-menu"], "tag filter menu", timeout: 5) {
            settle(0.4); snap("menu-tag-filter"); dismissMenu()
        }
        // iPad: one menu instead of the three above.
        if tap(app.buttons["vault-list-options-menu"], "sort and filter menu", timeout: 5) {
            settle(0.4); snap("menu-list-options"); dismissMenu()
        }

        // --- Item details, one per type/feature ---
        captureDetail(item: "iWarden Fixture Login", slug: "detail-login") { app in
            if self.tap(app.buttons["More"], "detail More menu", timeout: 4) {
                self.settle(0.4)
                self.snap("detail-more-menu")
                self.dismissMenu()
            }
        }
        captureDetail(item: "iWarden TOTP Login", slug: "detail-totp")
        captureDetail(item: "iWarden Fixture Card", slug: "detail-card")
        captureDetail(item: "iWarden Fixture Identity", slug: "detail-identity")
        captureDetail(item: "iWarden Fixture Fields", slug: "detail-fields")
        captureDetail(item: "iWarden Fixture Note", slug: "detail-note")
        captureDetail(item: "iWarden Markdown Note", slug: "detail-note-markdown") { app in
            if self.tap(app.buttons["Show Raw"], "Show Raw notes", timeout: 4) {
                self.snap("detail-note-raw")
            }
        }
        captureDetail(item: "iWarden Fixture Passkey", slug: "detail-passkey")
        captureDetail(item: "iWarden Tagged Login", slug: "detail-tagged")
        captureDetail(item: "Fixture SSH Key", slug: "detail-sshkey")
        captureDetail(item: "Attachment Preview Demo", slug: "detail-attachments") { app in
            if self.tap(app.buttons["Preview"].firstMatch, "attachment Preview", timeout: 5) {
                self.settle(1.5)
                self.snap("attachment-preview")
                if !self.tap(app.buttons["Done"], "preview Done", timeout: 4) { app.swipeDown() }
                self.settle(0.5)
            }
        }

        // Search (after the detail pass so a stuck filter can't hide rows).
        let searchField = app.searchFields.firstMatch
        if exists(searchField, "search field", timeout: 5) {
            searchField.tap()
            searchField.typeText("fixture")
            settle(0.8)
            snap("vault-search")
            if !tap(app.buttons["Cancel"].firstMatch, "search Cancel", timeout: 3) {
                let clear = searchField.buttons.firstMatch
                if clear.exists { clear.tap() }
                app.swipeDown()
            }
            settle(0.4)
            _ = app.staticTexts["Attachment Preview Demo"].firstMatch
                .waitForExistence(timeout: 5)
        }

        // --- Editor: edit existing + new item ---
        let loginRow = app.staticTexts["iWarden Fixture Login"].firstMatch
        if exists(loginRow, "login row for editor"), loginRow.isHittable {
            loginRow.tap()
            settle(0.5)
            if tap(app.buttons["item-edit"], "Edit button", timeout: 6) {
                settle(0.8)
                snap("editor-edit-login")
                app.swipeUp()
                snap("editor-edit-login-2")
                tap(app.buttons["Cancel"], "editor Cancel", timeout: 4)
            }
            back()
        }
        if tap(app.buttons["vault-add-item"], "Add Item", timeout: 6) {
            settle(0.8)
            snap("editor-new-item")
            tap(app.buttons["Cancel"], "new item Cancel", timeout: 4)
        }

        // --- Sidebar ---
        backToSidebar()
        snap("vault-sidebar")
        app.swipeUp()
        snap("vault-sidebar-2")
        app.swipeDown()
        settle(0.3)

        // --- Sidebar footer sheets ---
        if tap(app.buttons["Password Generator"], "generator") {
            _ = app.navigationBars["Generator"].waitForExistence(timeout: 8)
            snap("generator-password")
            if tap(app.buttons["Passphrase"], "Passphrase segment", timeout: 4) { snap("generator-passphrase") }
            if tap(app.buttons["Pronounceable"], "Pronounceable segment", timeout: 4) { snap("generator-pronounceable") }
            tap(app.buttons["Done"], "generator Done", timeout: 4)
        }

        if tap(app.buttons["Send"], "sends") {
            _ = app.navigationBars["Send"].waitForExistence(timeout: 8)
            settle(1.0)
            snap("sends-list")
            if tap(app.buttons["New Send"], "New Send menu", timeout: 5) {
                settle(0.4)
                snap("sends-new-menu")
                if tap(app.buttons["Text Send"], "Text Send", timeout: 4) {
                    _ = app.navigationBars["New Text Send"].waitForExistence(timeout: 6)
                    snap("sends-new-text")
                    tap(app.buttons["Cancel"], "text send Cancel", timeout: 4)
                }
            }
            if tap(app.buttons["New Send"], "New Send menu 2", timeout: 5) {
                if tap(app.buttons["File Send"], "File Send", timeout: 4) {
                    _ = app.navigationBars["New File Send"].waitForExistence(timeout: 6)
                    snap("sends-new-file")
                    tap(app.buttons["Cancel"], "file send Cancel", timeout: 4)
                }
            }
            if !tap(app.buttons["Done"], "sends Done", timeout: 4) { app.swipeDown() }
        }

        if tap(app.buttons["Security Report"], "security report") {
            _ = app.navigationBars["Security Report"].waitForExistence(timeout: 8)
            settle(1.5)
            snap("security-report")
            app.swipeUp()
            snap("security-report-2")
            if !tap(app.buttons["Done"], "security report Done", timeout: 4) { app.swipeDown() }
        }

        // --- Settings and its sub-pages ---
        if tap(app.buttons["Settings"], "settings") {
            _ = app.navigationBars["Settings"].waitForExistence(timeout: 8)
            snap("settings-top")

            if tap(app.staticTexts["Folders"], "Folders link", timeout: 5) {
                settle(0.8)
                snap("settings-folders")
                if tap(app.buttons["Add Folder"], "Add Folder", timeout: 4) {
                    settle(0.5)
                    snap("settings-folders-add")
                    tap(app.buttons["Cancel"], "add folder Cancel", timeout: 4)
                }
                back()
            }
            if tap(app.staticTexts["Import"], "Import link", timeout: 5) {
                settle(0.6)
                snap("settings-import")
                back()
            }
            if tap(app.staticTexts["Export Vault"], "Export link", timeout: 5) {
                settle(0.6)
                snap("settings-export")
                back()
            }
            if tap(app.staticTexts["Emergency Access"], "Emergency Access link", timeout: 5) {
                settle(1.2)
                snap("settings-emergency-access")
                if tap(app.buttons["Invite"], "Invite contact", timeout: 5) {
                    settle(0.6)
                    snap("settings-emergency-invite")
                    tap(app.buttons["Cancel"], "invite Cancel", timeout: 4)
                }
                back()
            }
            if tap(app.staticTexts["Devices"], "Devices link", timeout: 5) {
                settle(1.5)
                snap("settings-devices")
                back()
            }

            // PIN setup sheet via the toggle.
            if tap(app.switches["Unlock with PIN"].firstMatch, "PIN toggle", timeout: 5) {
                if exists(app.navigationBars["Set PIN"], "Set PIN sheet", timeout: 6) {
                    snap("settings-set-pin")
                    tap(app.buttons["Cancel"], "set-pin Cancel", timeout: 4)
                }
            }
            if tap(app.buttons["settings-rotate-encryption-key"], "Rotate key", timeout: 5) {
                settle(0.8)
                snap("settings-rotate-key")
                tap(app.buttons["Cancel"], "rotate Cancel", timeout: 4)
            }
            if tap(app.buttons["settings-log-out-all-sessions"], "Log out sessions", timeout: 5) {
                settle(0.8)
                snap("settings-logout-sessions")
                tap(app.buttons["Cancel"], "logout-sessions Cancel", timeout: 4)
            }
            app.swipeUp()
            snap("settings-bottom")
            if tap(app.buttons["settings-sign-out"], "Sign out button", timeout: 5) {
                settle(0.6)
                snap("settings-signout-dialog")
                tap(app.buttons["Cancel"], "sign-out Cancel", timeout: 4)
            }
            tap(app.buttons["Done"], "settings Done", timeout: 5)
        }

        // --- Lock and the unlock screen ---
        backToSidebar()
        if tap(app.buttons["Lock Vault"], "Lock Vault") {
            _ = app.secureTextFields["Master password"].waitForExistence(timeout: 10)
            snap("unlock")
            if tap(app.buttons["Sign Out…"], "unlock sign-out", timeout: 4) {
                settle(0.5)
                snap("unlock-signout-dialog")
                tap(app.buttons["Cancel"], "unlock sign-out Cancel", timeout: 4)
            }
        }
    }

    // MARK: - Tour 4: leftovers missed by the main tour

    func testWalk04Leftovers() {
        prefix = "left"
        app = launch(email: "round3-user@iwarden.test", twoFactor: true)
        _ = app.buttons["Unlock Vault"].waitForExistence(timeout: 15)
        signInAndLand(twoFactor: true, capture: false)
        _ = app.staticTexts["iWarden Fixture Login"].firstMatch.waitForExistence(timeout: 15)

        // Bottom rows are lazy — scroll to materialize them first.
        app.swipeUp(); settle(0.4); app.swipeUp(); settle(0.4)
        captureDetail(item: "iWarden TOTP Login", slug: "detail-totp")
        app.swipeUp(); settle(0.4)
        captureDetail(item: "iWarden Tagged Login", slug: "detail-tagged")
        app.swipeDown(); settle(0.4)

        // Markdown raw toggle, matched loosely this time.
        app.swipeUp(); settle(0.4)
        captureDetail(item: "iWarden Markdown Note", slug: "note-rendered") { app in
            let raw = app.buttons.matching(
                NSPredicate(format: "label CONTAINS[c] 'Raw'")).firstMatch
            if self.tap(raw, "Show Raw notes", timeout: 4) {
                self.snap("note-raw")
            }
        }
        app.swipeDown(); settle(0.4)

        // Editor: edit existing.
        let loginRow = app.staticTexts["iWarden Fixture Login"].firstMatch
        if exists(loginRow, "login row for editor"), loginRow.isHittable {
            loginRow.tap()
            settle(0.5)
            if tap(app.buttons["item-edit"], "Edit button", timeout: 6) {
                settle(0.8)
                snap("editor-edit-login")
                app.swipeUp()
                snap("editor-edit-login-2")
                tap(app.buttons["Cancel"], "editor Cancel", timeout: 4)
            }
            back()
        }
        // Editor: new item.
        if tap(app.buttons["vault-add-item"], "Add Item", timeout: 6) {
            settle(0.8)
            snap("editor-new-item")
            tap(app.buttons["Cancel"], "new item Cancel", timeout: 4)
        }

        // --- Sidebar + footer sheets (no search has been opened this run) ---
        backToSidebar()
        snap("sidebar")
        app.swipeUp()
        snap("sidebar-2")
        app.swipeDown()
        settle(0.3)

        if tap(app.buttons["Password Generator"], "generator") {
            _ = app.navigationBars["Generator"].waitForExistence(timeout: 8)
            snap("generator-password")
            if tap(app.buttons["Passphrase"], "Passphrase segment", timeout: 4) { snap("generator-passphrase") }
            if tap(app.buttons["Pronounceable"], "Pronounceable segment", timeout: 4) { snap("generator-pronounceable") }
            tap(app.buttons["Done"], "generator Done", timeout: 4)
        }

        if tap(app.buttons["Send"], "sends") {
            _ = app.navigationBars["Send"].waitForExistence(timeout: 8)
            settle(1.0)
            snap("sends-list")
            if tap(app.buttons["New Send"], "New Send menu", timeout: 5) {
                settle(0.4)
                snap("sends-new-menu")
                if tap(app.buttons["Text Send"], "Text Send", timeout: 4) {
                    _ = app.navigationBars["New Text Send"].waitForExistence(timeout: 6)
                    snap("sends-new-text")
                    tap(app.buttons["Cancel"], "text send Cancel", timeout: 4)
                }
            }
            if tap(app.buttons["New Send"], "New Send menu 2", timeout: 5) {
                if tap(app.buttons["File Send"], "File Send", timeout: 4) {
                    _ = app.navigationBars["New File Send"].waitForExistence(timeout: 6)
                    snap("sends-new-file")
                    tap(app.buttons["Cancel"], "file send Cancel", timeout: 4)
                }
            }
            if !tap(app.buttons["Done"], "sends Done", timeout: 4) { app.swipeDown() }
        }

        if tap(app.buttons["Security Report"], "security report") {
            _ = app.navigationBars["Security Report"].waitForExistence(timeout: 8)
            settle(1.5)
            snap("security-report")
            app.swipeUp()
            snap("security-report-2")
            if !tap(app.buttons["Done"], "security report Done", timeout: 4) { app.swipeDown() }
        }

        if tap(app.buttons["Settings"], "settings") {
            _ = app.navigationBars["Settings"].waitForExistence(timeout: 8)
            snap("settings-top")

            if tap(app.staticTexts["Folders"], "Folders link", timeout: 5) {
                settle(0.8)
                snap("settings-folders")
                if tap(app.buttons["Add Folder"], "Add Folder", timeout: 4) {
                    settle(0.5)
                    snap("settings-folders-add")
                    cancelDialog("add folder")
                }
                back()
            }
            if tap(app.staticTexts["Import"], "Import link", timeout: 5) {
                settle(0.6)
                snap("settings-import")
                back()
            }
            if tap(app.staticTexts["Export Vault"], "Export link", timeout: 5) {
                settle(0.6)
                snap("settings-export")
                back()
            }
            if tap(app.staticTexts["Emergency Access"], "Emergency Access link", timeout: 5) {
                settle(1.2)
                snap("settings-emergency-access")
                if tap(app.buttons["Invite"], "Invite contact", timeout: 5) {
                    settle(0.6)
                    snap("settings-emergency-invite")
                    tap(app.buttons["Cancel"], "invite Cancel", timeout: 4)
                }
                back()
            }
            if tap(app.staticTexts["Devices"], "Devices link", timeout: 5) {
                settle(1.5)
                snap("settings-devices")
                back()
            }
            if tap(app.switches["Unlock with PIN"].firstMatch, "PIN toggle", timeout: 5) {
                if exists(app.navigationBars["Set PIN"], "Set PIN sheet", timeout: 6) {
                    snap("settings-set-pin")
                    tap(app.buttons["Cancel"], "set-pin Cancel", timeout: 4)
                }
            }
            if tap(app.buttons["settings-rotate-encryption-key"], "Rotate key", timeout: 5) {
                settle(0.8)
                snap("settings-rotate-key")
                tap(app.buttons["Cancel"], "rotate Cancel", timeout: 4)
            }
            if tap(app.buttons["settings-log-out-all-sessions"], "Log out sessions", timeout: 5) {
                settle(0.8)
                snap("settings-logout-sessions")
                tap(app.buttons["Cancel"], "logout-sessions Cancel", timeout: 4)
            }
            app.swipeUp()
            snap("settings-bottom")
            if tap(app.buttons["settings-sign-out"], "Sign out button", timeout: 5) {
                settle(0.6)
                snap("settings-signout-dialog")
                cancelDialog("sign out")
            }
            tap(app.buttons["Done"], "settings Done", timeout: 5)
        }

        // --- Lock and the unlock screen ---
        backToSidebar()
        if tap(app.buttons["Lock Vault"], "Lock Vault") {
            _ = app.secureTextFields["Master password"].waitForExistence(timeout: 10)
            snap("unlock")
            if tap(app.buttons["Sign Out…"], "unlock sign-out", timeout: 4) {
                settle(0.5)
                snap("unlock-signout-dialog")
                cancelDialog("unlock sign out")
            }
        }
    }

    // MARK: - Tour 5: org leftover (move-to-organization sheet)

    func testWalk05OrgLeftover() {
        prefix = "orgx"
        app = launch(email: "pbkdf2-user@iwarden.test")
        _ = app.buttons["Unlock Vault"].waitForExistence(timeout: 15)
        signInAndLand(twoFactor: false, capture: false)

        captureDetail(item: "iWarden Fixture Login", slug: "personal-detail") { app in
            if self.tap(app.buttons["More"], "More menu", timeout: 4) {
                self.settle(0.4)
                if self.tap(app.buttons["Move to Organization…"], "move to org", timeout: 4) {
                    self.settle(0.8)
                    self.snap("move-to-org-sheet")
                    self.tap(app.buttons["Cancel"], "move-to-org Cancel", timeout: 4)
                } else {
                    self.dismissMenu()
                }
            }
        }
    }

    // MARK: - Tour 3: org account (collections, share/unshare)

    func testWalk03OrgTour() {
        prefix = "org"
        app = launch(email: "pbkdf2-user@iwarden.test")
        _ = app.buttons["Unlock Vault"].waitForExistence(timeout: 15)
        signInAndLand(twoFactor: false, capture: false)

        _ = app.staticTexts["iWarden Fixture Login"].waitForExistence(timeout: 15)
        captureDetail(item: "iWarden Org Login", slug: "org-item-detail") { app in
            if self.tap(app.buttons["More"], "org detail More menu", timeout: 4) {
                self.settle(0.4)
                self.snap("org-detail-more-menu")
                if self.tap(app.buttons["Move to My Vault…"], "unshare", timeout: 4) {
                    self.settle(0.5)
                    self.snap("org-unshare-dialog")
                    self.cancelDialog("unshare")
                } else {
                    self.dismissMenu()
                }
            }
        }
        captureDetail(item: "iWarden Fixture Login", slug: "org-personal-detail") { app in
            if self.tap(app.buttons["More"], "personal detail More menu", timeout: 4) {
                self.settle(0.4)
                if self.tap(app.buttons["Move to Organization…"], "move to org", timeout: 4) {
                    self.settle(0.8)
                    self.snap("org-move-sheet")
                    self.tap(app.buttons["Cancel"], "move-to-org Cancel", timeout: 4)
                } else {
                    self.dismissMenu()
                }
            }
        }

        backToSidebar()
        snap("sidebar-collections")
        if tap(app.staticTexts["iWarden Org Collection"], "org collection", timeout: 8) {
            settle(0.8)
            snap("org-collection-list")
        }
    }
}

// MARK: - Repro: custom field add → type → save → visible in detail

extension ScreenWalkerUITests {
    func testWalk06CustomFieldRepro() {
        prefix = "cfrepro"
        app = launch(email: "round3-user@iwarden.test", twoFactor: true)
        _ = app.buttons["Unlock Vault"].waitForExistence(timeout: 15)
        signInAndLand(twoFactor: true, capture: false)

        let row = app.staticTexts["iWarden Fixture Login"].firstMatch
        guard exists(row, "fixture login row", timeout: 15) else { return }
        row.tap()
        settle(0.5)
        guard tap(app.buttons["item-edit"], "Edit", timeout: 6) else { return }
        settle(0.8)

        // Add a text custom field.
        app.swipeUp(); settle(0.3); app.swipeUp(); settle(0.3)
        guard tap(app.buttons["Add Field"].firstMatch, "Add Field menu", timeout: 6) else { return }
        settle(0.4)
        snap("add-field-menu")
        guard tap(app.buttons["Text Field"].firstMatch, "Text Field choice", timeout: 4) else { return }
        settle(0.5)
        snap("row-added")

        // The new row's name/value fields must be present AND hittable.
        let nameField = app.textFields["Field name"].firstMatch
        if !exists(nameField, "field name textfield", timeout: 5) { return }
        if !nameField.isHittable {
            missed.append("BUG?: field name textfield not hittable")
            app.swipeUp(); settle(0.3)
        }
        if nameField.isHittable {
            nameField.tap()
            nameField.typeText("Repro Field")
        } else {
            missed.append("BUG: field name textfield never hittable")
        }
        let valueField = app.textFields["Value"].firstMatch
        if exists(valueField, "value textfield", timeout: 4), valueField.isHittable {
            valueField.tap()
            valueField.typeText("repro value 123")
        } else {
            missed.append("BUG?: value textfield missing or unhittable")
        }
        snap("row-filled")

        guard tap(app.buttons["Save"].firstMatch, "Save", timeout: 5) else { return }
        settle(2.0)
        snap("detail-after-save")

        // The saved field must appear in the detail.
        if !app.staticTexts["Repro Field"].firstMatch.waitForExistence(timeout: 10) {
            missed.append("BUG: 'Repro Field' not visible in detail after save")
        }
        if !app.staticTexts["repro value 123"].firstMatch.waitForExistence(timeout: 4) {
            missed.append("BUG: field value not visible in detail after save")
        }
        app.swipeUp(); settle(0.3)
        snap("detail-after-save-2")

        // Cleanup: remove the repro field again.
        if tap(app.buttons["item-edit"], "Edit for cleanup", timeout: 6) {
            settle(0.8)
            app.swipeUp(); settle(0.3); app.swipeUp(); settle(0.3)
            if tap(app.buttons["Remove Field"].firstMatch, "Remove Field", timeout: 5) {
                settle(0.4)
                tap(app.buttons["Save"].firstMatch, "Save after cleanup", timeout: 5)
                settle(1.5)
            } else {
                tap(app.buttons["Cancel"].firstMatch, "Cancel cleanup", timeout: 4)
            }
        }
    }
}
