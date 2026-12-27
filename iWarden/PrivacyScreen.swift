import SwiftUI
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

/// Which windows the macOS shield must cover, as a pure rule over an abstract
/// window tree.
///
/// Kept platform-independent (and out of the `#if` below) for two reasons: the
/// rule is the part worth testing, and `iWardenTests` runs on the iOS
/// simulator — a macOS-only test would silently never execute.
enum PrivacyShieldSelection {
    /// Every eligible root **and its attached sheets**, recursively, deduped.
    ///
    /// Sheets must be included. A sheet is its own window, attached to the
    /// parent and ordered above it, so a shield parented to the main window
    /// alone renders *below* the sheet and leaves its contents readable —
    /// which is how a decrypted attachment preview stayed visible in Mission
    /// Control while the app was backgrounded (Round 20b, B.5). `canBecomeMain`
    /// is false for sheets, so the previous filter skipped them entirely. It is
    /// the same hazard the UIKit half of this file calls out; macOS just
    /// reaches it by a different route.
    static func targets<Window: AnyObject>(
        roots: [Window],
        isEligible: (Window) -> Bool,
        sheets: (Window) -> [Window]
    ) -> [Window] {
        var seen = Set<ObjectIdentifier>()
        var targets: [Window] = []
        func append(_ window: Window) {
            guard seen.insert(ObjectIdentifier(window)).inserted else { return }
            targets.append(window)
            sheets(window).forEach(append)
        }
        for window in roots where isEligible(window) { append(window) }
        return targets
    }
}

#if canImport(UIKit)

/// Covers the entire app — including presented sheets, alerts, and the item
/// editor — with an opaque shield whenever the app becomes inactive, so
/// plaintext secrets never appear in the app-switcher snapshot.
///
/// A dedicated `UIWindow` at a high window level is used deliberately: a
/// SwiftUI `.overlay` on the root view renders *below* UIKit-presented sheets,
/// leaving a revealed password visible in the snapshot. A separate window
/// covers everything.
/// The shield is per-scene. iPadOS runs this app with
/// `UIApplicationSupportsMultipleScenes`, so Split View, Stage Manager, and
/// App Exposé can each hold a window onto the same unlocked vault
/// (`AppModel` is app-level state). Shielding only the first foreground scene
/// would leave every other window's snapshot showing plaintext. Scene-level
/// notifications are used for the same reason: a scene can deactivate on its
/// own without the whole app resigning active.
@MainActor
final class PrivacyScreen: NSObject {
    static let shared = PrivacyScreen()
    private var windows: [ObjectIdentifier: UIWindow] = [:]
    private var started = false

    /// Whether there is sensitive content to protect (an unlocked vault).
    /// Disarming immediately removes any shield.
    var isArmed = false {
        didSet { if !isArmed { hideAll() } }
    }

    /// Set while the app presents its *own* LocalAuthentication prompt (an item
    /// re-prompt), which can drop the scene to inactive. Suppresses the
    /// app-switcher overlay for its duration so the user sees the item's own
    /// protected gate behind the system dialog, not the full-screen shield.
    var isPresentingSystemAuth = false

    func start() {
        guard !started else { return }
        started = true
        let center = NotificationCenter.default
        // `willDeactivate`/`willResignActive` fire before the system captures
        // the snapshot; the app-level pair still covers the whole-app case.
        center.addObserver(self, selector: #selector(sceneWillDeactivate(_:)), name: UIScene.willDeactivateNotification, object: nil)
        center.addObserver(self, selector: #selector(sceneDidActivate(_:)), name: UIScene.didActivateNotification, object: nil)
        center.addObserver(self, selector: #selector(showAll), name: UIApplication.willResignActiveNotification, object: nil)
        center.addObserver(self, selector: #selector(hideAll), name: UIApplication.didBecomeActiveNotification, object: nil)
    }

    @objc private func sceneWillDeactivate(_ note: Notification) {
        guard let scene = note.object as? UIWindowScene else { return }
        show(in: scene)
    }

    @objc private func sceneDidActivate(_ note: Notification) {
        guard let scene = note.object as? UIWindowScene else { return }
        hide(in: scene)
    }

    @objc private func showAll() {
        for scene in foregroundScenes { show(in: scene) }
    }

    @objc private func hideAll() {
        for window in windows.values { window.isHidden = true }
        windows.removeAll()
    }

    private var foregroundScenes: [UIWindowScene] {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .filter { $0.activationState == .foregroundActive || $0.activationState == .foregroundInactive }
    }

    private func show(in scene: UIWindowScene) {
        guard isArmed, !isPresentingSystemAuth else { return }
        let key = ObjectIdentifier(scene)
        guard windows[key] == nil else { return }
        let hosting = UIHostingController(rootView: PrivacyShield())
        hosting.view.backgroundColor = UIColor.systemBackground
        let window = UIWindow(windowScene: scene)
        window.windowLevel = .alert + 1
        window.isUserInteractionEnabled = false
        window.rootViewController = hosting
        window.makeKeyAndVisible()
        windows[key] = window
    }

    private func hide(in scene: UIWindowScene) {
        let key = ObjectIdentifier(scene)
        windows[key]?.isHidden = true
        windows[key] = nil
    }
}

#elseif canImport(AppKit)

/// Protects an unlocked vault from window-server capture on macOS. Two layers,
/// because they cover different exposures:
///
/// 1. **`sharingType = .none` on every window (and sheet) for the whole time
///    the vault is unlocked.** This is what keeps the vault out of Mission
///    Control, screenshots, screen recording, and screen sharing — all of which
///    read a window's *own* backing store, so an on-top overlay can't hide them.
///    It must be applied while the app is still frontmost: invoking Mission
///    Control straight from the active app never fires `willResignActive`, so a
///    reactive (resign-active-only) exclusion left the unlocked window exposed.
/// 2. **An opaque overlay shield while the app is not frontmost**, so a human
///    glancing at the screen behind another app sees a lock, not a frozen vault.
///
/// Known limitation: invoking Mission Control *directly from the active
/// iWarden window* still shows the live vault — macOS always renders the
/// currently-active window live in Mission Control, ignoring `sharingType`, and
/// exposes no public API/notification to intercept it. Every other capture path
/// (screenshots, screen recording, screen sharing, and Mission Control while
/// backgrounded — the original Round 20b B.5 exposure) is covered. The residual
/// case shows the vault only to the user looking at their own screen mid-use.
@MainActor
final class PrivacyScreen: NSObject {
    static let shared = PrivacyScreen()

    #if DEBUG
    /// DEBUG-only screenshot/testing escape hatch: with
    /// `IWARDEN_DEBUG_DISABLE_PRIVACY_SHIELD=1` the macOS capture exclusion
    /// (`sharingType = .none`) and the backgrounded overlay are both skipped, so
    /// the unlocked vault can be screenshotted for App Store assets and visual
    /// review. The whole flag is compiled out of Release, so the shield can
    /// never be disabled in a shipped build.
    static let disableForCapture =
        ProcessInfo.processInfo.environment["IWARDEN_DEBUG_DISABLE_PRIVACY_SHIELD"] == "1"
    #else
    static let disableForCapture = false
    #endif

    private var overlays: [NSWindow] = []
    /// Windows whose `sharingType` we flipped to `.none`, restored on lock.
    private var excludedWindows: [ObjectIdentifier: NSWindow] = [:]
    private var started = false

    var isArmed = false {
        didSet {
            guard isArmed != oldValue else { return }
            if isArmed {
                excludeVisibleWindowsFromCapture()
            } else {
                hide()
                restoreCapture()
            }
        }
    }

    /// Set while the app presents its *own* LocalAuthentication prompt (an item
    /// re-prompt, quick unlock). The system Touch ID dialog resigns the app
    /// active, which would otherwise slam the app-switcher overlay over the
    /// whole window — so the user saw a blank shield with a lock glyph instead
    /// of the item's own "Protected Item" gate behind the prompt. Suppressing
    /// the visible overlay for the prompt's duration fixes that; capture
    /// exclusion (`sharingType = .none`) is unaffected and stays on.
    var isPresentingSystemAuth = false

    func start() {
        guard !started else { return }
        started = true
        let center = NotificationCenter.default
        center.addObserver(self, selector: #selector(show), name: NSApplication.willResignActiveNotification, object: nil)
        center.addObserver(self, selector: #selector(hide), name: NSApplication.didBecomeActiveNotification, object: nil)
        // Catch windows/sheets created after arming — most importantly the
        // attachment-preview sheet, the case that surfaced this: it's a separate
        // window that appears only when the user opens a preview.
        center.addObserver(self, selector: #selector(windowBecameKey(_:)), name: NSWindow.didBecomeKeyNotification, object: nil)
    }

    /// Exclude a window from capture (idempotent; overlays are never excluded so
    /// the shield stays visible in Mission Control when backgrounded).
    private func exclude(_ window: NSWindow) {
        guard !Self.disableForCapture else { return }
        let id = ObjectIdentifier(window)
        guard excludedWindows[id] == nil, !overlays.contains(window) else { return }
        window.sharingType = .none
        excludedWindows[id] = window
    }

    private func excludeVisibleWindowsFromCapture() {
        for window in NSApp.windows where window.isVisible { exclude(window) }
    }

    @objc private func windowBecameKey(_ note: Notification) {
        guard isArmed, let window = note.object as? NSWindow else { return }
        exclude(window)
    }

    private func restoreCapture() {
        for window in excludedWindows.values { window.sharingType = .readOnly }
        excludedWindows.removeAll()
    }

    @objc private func show() {
        guard !Self.disableForCapture else { return }
        // Our own Touch ID dialog resigned us active — don't cover the window;
        // the item's protected gate should show behind the prompt instead.
        guard !isPresentingSystemAuth else { return }
        guard isArmed, overlays.isEmpty else { return }
        // A window/sheet may have appeared since arming; make sure it's excluded.
        excludeVisibleWindowsFromCapture()
        // Sheets get their own shield — see `PrivacyShieldSelection.targets`.
        let shielded = PrivacyShieldSelection.targets(
            roots: NSApp.windows,
            isEligible: { $0.isVisible && $0.canBecomeMain },
            sheets: { $0.sheets }
        )
        for parent in shielded {
            let overlay = NSWindow(
                contentRect: parent.frame,
                styleMask: [.borderless],
                backing: .buffered,
                defer: false
            )
            overlay.isOpaque = true
            overlay.backgroundColor = .windowBackgroundColor
            overlay.ignoresMouseEvents = true
            overlay.contentView = NSHostingView(rootView: PrivacyShield())
            overlay.setFrame(parent.frame, display: true)
            // A child window at the parent's level covers only iWarden's own
            // window and orders *with* it — so when the app is sent behind
            // another app, the shield goes behind too instead of floating over
            // everything at screen-saver level.
            parent.addChildWindow(overlay, ordered: .above)
            overlays.append(overlay)
        }
    }

    @objc private func hide() {
        for overlay in overlays {
            overlay.parent?.removeChildWindow(overlay)
            overlay.orderOut(nil)
        }
        overlays.removeAll()
        // `sharingType` stays `.none` for the whole unlocked session; it is
        // restored only when the vault locks (isArmed → false).
    }
}

#endif

/// Opaque cover rendered whenever an unlocked vault is not frontmost.
struct PrivacyShield: View {
    // Scales the decorative shield with Dynamic Type at large accessibility sizes.
    @ScaledMetric(relativeTo: .largeTitle) private var shieldSize: CGFloat = 56
    var body: some View {
        ZStack {
            Rectangle()
                .fill(.background)
                .ignoresSafeArea()
            Image(systemName: "lock.shield")
                .font(.system(size: shieldSize))
                .foregroundStyle(.tint)
        }
        .accessibilityHidden(true)
    }
}
