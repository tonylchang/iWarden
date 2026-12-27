#if os(macOS)
import AppKit
import AuthenticationServices
import OSLog
import SwiftUI

/// Receives transfers at the application boundary rather than relying on a
/// particular SwiftUI window being ready to continue an activity. Only the
/// recognized activity type and UUID are retained while the model connects.
@MainActor
final class MacCredentialActivityDelegate: NSObject, NSApplicationDelegate {
    private static let logger = Logger(subsystem: "net.1x0.iWarden", category: "CredentialActivity")
    private weak var importer: CredentialImportModel?
    private var pendingActivity: NSUserActivity?
    private var presentImport: (() -> Void)?
    private var recentTokens: [UUID] = []

    func connect(to importer: CredentialImportModel, present: @escaping () -> Void = {}) {
        self.importer = importer
        presentImport = present
        if let pending = pendingActivity {
            pendingActivity = nil
            importer.handle(pending)
            present()
        }
    }

    func application(_ application: NSApplication, continue activity: NSUserActivity,
                     restorationHandler: @escaping ([any NSUserActivityRestoring]) -> Void) -> Bool {
        guard CredentialImportModel.supportsActivityType(activity.activityType) else { return false }
        Self.logger.notice("Application received credential import activity")
        let token = activity.userInfo?[ASCredentialImportToken] as? UUID
        if let token {
            // A repeated AppKit delivery must not revoke an in-progress import
            // or re-present a token the user already cancelled. Keep this small
            // and never persist or log these authorization values.
            guard !recentTokens.contains(token) else { return true }
            recentTokens.append(token)
            if recentTokens.count > 16 { recentTokens.removeFirst() }
        }
        let sanitized = NSUserActivity(activityType: ASCredentialExchangeActivity)
        sanitized.userInfo = token.map { [ASCredentialImportToken: $0] }
        if let importer {
            importer.handle(sanitized)
            presentImport?()
        } else {
            // One active transfer: a newer delivery supersedes a pending one.
            // No credential payload is requested until account choice/unlock.
            pendingActivity = sanitized
        }
        return true
    }

    func application(_ application: NSApplication, didFailToContinueUserActivityWithType type: String,
                     error: any Error) {
        guard CredentialImportModel.supportsActivityType(type) else { return }
        let failure = error as NSError
        Self.logger.error("Credential activity delivery failed: \(failure.domain, privacy: .public):\(failure.code)")
    }
}

/// Connect once a SwiftUI environment exists, and use its native window action
/// when a transfer arrives while the menu-bar app has no main window open.
struct MacCredentialActivityReceiver: ViewModifier {
    let delegate: MacCredentialActivityDelegate
    let importer: CredentialImportModel
    @Environment(\.openWindow) private var openWindow

    func body(content: Content) -> some View {
        content.onAppear {
            let openWindow = openWindow
            delegate.connect(to: importer) {
                if let window = NSApp.windows.first(where: { $0.canBecomeMain && $0.contentView != nil }) {
                    window.makeKeyAndOrderFront(nil)
                } else {
                    openWindow(id: "main")
                }
                NSApp.activate(ignoringOtherApps: true)
            }
        }
    }
}
#endif
