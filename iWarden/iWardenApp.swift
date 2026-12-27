import SwiftUI
import AuthenticationServices

/// Starts the paired-Watch TOTP link on iOS; a no-op elsewhere.
private struct WatchLinkStarter: ViewModifier {
    let model: AppModel
    func body(content: Content) -> some View {
        #if os(iOS)
        content.onAppear {
            if !model.usesIsolatedStorage { WatchSessionManager.shared.start(model: model) }
        }
        #else
        content
        #endif
    }
}

/// Calls `retry` whenever a store that couldn't be opened might now open.
private struct StoreRetry: ViewModifier {
    let retry: () -> Void
    @Environment(\.scenePhase) private var scenePhase

    func body(content: Content) -> some View {
        content
            .onChange(of: scenePhase, initial: true) { if scenePhase == .active { retry() } }
            #if os(macOS)
            // scenePhase doesn't reliably reach .active here (see MacAutoLock).
            .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in retry() }
            #else
            .onReceive(NotificationCenter.default.publisher(for: UIApplication.protectedDataDidBecomeAvailableNotification)) { _ in retry() }
            #endif
    }
}

@main
struct iWardenApp: App {
    @State private var model = AppModel()
    #if os(macOS)
    @NSApplicationDelegateAdaptor(MacCredentialActivityDelegate.self) private var credentialActivityDelegate
    #endif

    var body: some Scene {
        mainWindow
        #if os(macOS)
        // Always inserted. A user-facing hide toggle is deferred: SwiftUI's
        // `MenuBarExtra(isInserted:)` doesn't insert on cold launch here, and a
        // conditional `if` in the scene body crashes the type-checker in this
        // toolchain — a manual NSStatusItem is the follow-up if hiding matters.
        menuBarScene
        #endif
    }

    /// The primary vault window.
    private var mainWindow: some Scene {
        // Identified so the macOS menu bar can reopen it after the window is
        // closed (the MenuBarExtra keeps the app alive with no windows).
        WindowGroup(id: "main") {
            ContentView(model: model)
                .onOpenURL { model.open($0) }
                #if os(macOS)
                .modifier(MacCredentialActivityReceiver(delegate: credentialActivityDelegate,
                    importer: model.credentialImport))
                #else
                .onContinueUserActivity(ASCredentialExchangeActivity) { model.credentialImport.handle($0) }
                .onContinueUserActivity("ASCredentialExchangeActivityType") { model.credentialImport.handle($0) }
                #endif
                .modifier(WatchLinkStarter(model: model))
                .task {
                    // iOS: an accent picked before icons tracked it needs a
                    // one-time catch-up (no-op elsewhere — the Mac's icon
                    // deliberately stays graphite). Idempotent, so a
                    // reopened window applying again is harmless.
                    AppIconSelection.applyStored()
                    #if DEBUG
                    // Capture-rig convenience: open the demo vault at launch.
                    if ProcessInfo.processInfo.environment["IWARDEN_DEBUG_ENTER_DEMO"] == "1",
                       !model.isUnlocked {
                        model.enterDemoVault()
                    }
                    #endif
                }
                // A replacement model needs everything above set up again.
                .id(ObjectIdentifier(model))
                .modifier(StoreRetry { if let reopened = model.reopeningStore() { model = reopened } })
        }
        // Comfortable first-launch size for the three-column layout; the
        // columns themselves are constrained in VaultView. MacWindowSizing
        // re-applies it on the unlock transition (defaultSize alone only
        // covers the very first launch).
        .defaultSize(width: Theme.vaultWindowSize.width, height: Theme.vaultWindowSize.height)
        // Window size follows the content's constraints: the fixed-size
        // auth screens (authWindowFrame) shrink-wrap the window with no
        // dead space, and the vault's column minimums bound it when
        // unlocked.
        .windowResizability(.contentSize)
        .commands {
            // The standard Settings… item (⌘,) in the app menu. iWarden's
            // settings live on the vault session, so it opens the sheet in
            // the unlocked window rather than a separate Settings scene,
            // and is disabled while locked.
            CommandGroup(replacing: .appSettings) {
                Button("Settings…") { model.request(.settings) }
                    .keyboardShortcut(",")
                    .disabled(!model.isUnlocked)
            }
            // Replacing .newItem also drops the default New Window item —
            // deliberate: one window per vault.
            CommandGroup(replacing: .newItem) {
                Button("New Item") { model.request(.newItem) }
                    .keyboardShortcut("n")
                    // Matches the in-vault Add Item button: enabled while
                    // unlocked, offline included — writes queue.
                    .disabled(!model.isUnlocked || model.isWorking)
                Button("Password Generator") { model.request(.generator) }
                    .keyboardShortcut("g", modifiers: [.shift, .command])
                    .disabled(!model.isUnlocked)
            }
            #if os(macOS)
            // Available while locked, independently of the Mac's Tab navigation
            // setting. Selection uses the same session-revoking switch path.
            CommandMenu("Account") {
                ForEach(Array(model.knownAccounts.enumerated()), id: \.element.profileId) { index, account in
                    let button = Button(account.menuTitle) { model.switchTo(profileId: account.profileId) }
                        .disabled(account.profileId == model.currentProfileId)
                    if index < 9 {
                        button.keyboardShortcut(KeyEquivalent(Character(String(index + 1))), modifiers: [.command, .option])
                    } else { button }
                }
                Divider()
                Button("Add Account…") { model.addAccount() }
                    .keyboardShortcut("a", modifiers: [.command, .option])
            }
            // Keyboard copy for the selected item's fields. Disabled while
            // locked, with nothing selected, and for items carrying the
            // master-password re-prompt flag — a menu shortcut must not
            // bypass the re-prompt gate the detail view enforces.
            CommandMenu("Item") {
                Button("Copy Username") { model.request(.copyUsername) }
                    .keyboardShortcut("u", modifiers: [.shift, .command])
                    .disabled(!model.canCopySelectedUsername)
                Button("Copy Password") { model.request(.copyPassword) }
                    .keyboardShortcut("c", modifiers: [.shift, .command])
                    .disabled(!model.canCopySelectedPassword)
                Button("Copy Verification Code") { model.request(.copyTotp) }
                    .keyboardShortcut("t", modifiers: [.shift, .command])
                    .disabled(!model.canCopySelectedTotp)
            }
            #endif
            CommandGroup(after: .newItem) {
                Divider()
                // Enabled while unlocked (not just when online): offline, ⌘R
                // retries the connection and drains queued edits on success.
                Button("Sync Vault") { Task { await model.refresh() } }
                    .keyboardShortcut("r")
                    .disabled(!model.isUnlocked)
                Button("Lock Vault") { model.lock() }
                    .keyboardShortcut("l")
                    .disabled(!model.isUnlocked)
            }
            CommandGroup(after: .textEditing) {
                Button("Find Item") { model.request(.focusSearch) }
                    .keyboardShortcut("f")
                    .disabled(!model.isUnlocked)
            }
        }

    }

    #if os(macOS)
    /// Quick access from the status bar: search, copy a login's fields to the
    /// expiring clipboard, or jump into the app — all behind the same unlock
    /// gate (MenuBarView).
    private var menuBarScene: some Scene {
        MenuBarExtra("iWarden", systemImage: "lock.shield.fill") {
            MenuBarView(model: model)
        }
        .menuBarExtraStyle(.window)
    }
    #endif
}
