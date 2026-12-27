import AppKit
import AuthenticationServices
import OSLog

/// Independent fixture-side application entry point. Retains only a system
/// authorization UUID while the UI/model connects, never a credential payload.
@MainActor
final class PeerActivityDelegate: NSObject, NSApplicationDelegate {
    private static let logger = Logger(subsystem: "net.1x0.iWarden.CredentialExchangePeer", category: "Activity")
    private var receive: ((NSUserActivity) -> Void)?
    private var pending: NSUserActivity?
    private var recentTokens: [UUID] = []

    func connect(_ receive: @escaping (NSUserActivity) -> Void) {
        self.receive = receive
        if let activity = pending {
            pending = nil
            receive(activity)
        }
    }

    func application(_ application: NSApplication, continue activity: NSUserActivity,
                     restorationHandler: @escaping ([any NSUserActivityRestoring]) -> Void) -> Bool {
        guard activity.activityType == ASCredentialExchangeActivity ||
                activity.activityType == "ASCredentialExchangeActivityType" else { return false }
        let token = activity.userInfo?[ASCredentialImportToken] as? UUID
        if let token {
            guard !recentTokens.contains(token) else { return true }
            recentTokens.append(token)
            if recentTokens.count > 16 { recentTokens.removeFirst() }
        }
        Self.logger.notice("Peer received credential import activity")
        let sanitized = NSUserActivity(activityType: ASCredentialExchangeActivity)
        sanitized.userInfo = token.map { [ASCredentialImportToken: $0] }
        if let receive { receive(sanitized) } else { pending = sanitized }
        return true
    }
}
