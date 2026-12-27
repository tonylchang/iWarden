import AppKit
import AuthenticationServices
import Foundation

@main @MainActor
struct ActivityCheck {
    static func main() {
        let route = PeerActivityDelegate(), first = UUID(), latest = UUID()
        func activity(_ token: UUID?, type: String = ASCredentialExchangeActivity) -> NSUserActivity {
            let activity = NSUserActivity(activityType: type)
            activity.userInfo = token.map { [ASCredentialImportToken: $0, "ignored": "not retained"] }
            return activity
        }
        func deliver(_ activity: NSUserActivity) -> Bool {
            route.application(NSApplication.shared, continue: activity) { _ in
                fatalError("Fixture transfer cannot use document restoration")
            }
        }
        precondition(deliver(activity(first)))
        precondition(deliver(activity(latest)))
        precondition(deliver(activity(first)))
        precondition(!deliver(activity(UUID(), type: "unrelated")))
        var received: [NSUserActivity] = []
        route.connect { received.append($0) }
        precondition(received.count == 1 && received[0].userInfo?[ASCredentialImportToken] as? UUID == latest)
        precondition(received[0].userInfo?.count == 1, "Foreign activity fields must not be retained")
        route.connect { received.append($0) }
        precondition(received.count == 1, "Reconnecting must not replay a pending import")
        precondition(deliver(activity(latest)))
        precondition(received.count == 1, "Duplicate delivery must not restart import")
        let warm = UUID()
        precondition(deliver(activity(warm, type: "ASCredentialExchangeActivityType")))
        precondition(received.count == 2 && received[1].userInfo?[ASCredentialImportToken] as? UUID == warm)
        precondition(deliver(activity(nil)))
        precondition(received.count == 3, "Malformed activity must reach the model's rejection path")
        precondition(received[2].userInfo?[ASCredentialImportToken] as? UUID == nil,
                     "Malformed activity cannot acquire an authorization token")
        print("Fixture activity checks passed: cold queue, latest ownership, replay, unrelated type, warm delivery, field filtering, malformed token")
    }
}
