import Foundation

/// The WatchConnectivity message contract between the iPhone and a (future)
/// watchOS app, and the phone-side responder. Per
/// `docs/design/APPLE_WATCH_TOTP_SECURITY.md`, the Watch is a **remote viewer**:
/// it holds no seed or key, asks the phone on demand, and the phone answers
/// **only while its vault is unlocked**, returning the computed **code** — never
/// the seed. (The watchOS target + WCSession wiring is a follow-on; this is the
/// testable core.)

/// A login carrying a TOTP, for the Watch's list. Non-secret name only.
struct WatchTOTPItem: Codable, Equatable, Sendable {
    let id: String
    let name: String
}

/// A current TOTP code for one item, computed on the phone. Carries the code and
/// its remaining validity — **not** the seed.
struct WatchTOTPCode: Codable, Equatable, Sendable {
    let itemId: String
    let name: String
    let code: String
    let secondsRemaining: Int
    /// The exact instant the code rotates, so the Watch can count down
    /// against its own clock with the same convention as the phone UI.
    let rotatesAt: Date
}

/// The pure phone-side compute for the Watch, over an unlocked session — split
/// out so it's unit-testable without a live `AppModel`. The response types carry
/// no seed field, so a seed cannot leak by construction.
enum WatchTOTPResponder {
    /// Logins carrying a TOTP (id + name), archived excluded. Names only.
    static func items(in session: VaultSession) -> [WatchTOTPItem] {
        session.items.compactMap { item in
            guard canDisclose(item), session.totpGenerator(for: item) != nil else { return nil }
            return WatchTOTPItem(id: item.id, name: item.name)
        }
    }

    /// The current code + seconds for one item, or nil when the item is gone or
    /// has no TOTP. Returns the code, never the seed.
    static func code(forItemId id: String, in session: VaultSession, at date: Date = Date()) -> WatchTOTPCode? {
        guard let item = session.items.first(where: { $0.id == id }), canDisclose(item),
              let generator = session.totpGenerator(for: item) else { return nil }
        let elapsed = date.timeIntervalSince1970.truncatingRemainder(dividingBy: generator.period)
        return WatchTOTPCode(
            itemId: id,
            name: item.name,
            code: generator.code(at: date),
            secondsRemaining: generator.secondsUntilRotation(at: date),
            rotatesAt: date.addingTimeInterval(generator.period - elapsed)
        )
    }

    private static func canDisclose(_ item: VaultItem) -> Bool {
        !item.isArchived && item.reprompt != 1
    }
}

extension AppModel {
    /// Keep shared account access through the WatchConnectivity reply.
    func respondToWatchTOTP(request: String?, itemId: String?, send: ([String: Any]) -> Void) {
        guard request == "list" || request == "code" else {
            send(["error": "unknown"])
            return
        }
        let locked: [String: Any] = request == "list" ? ["locked": true] : ["error": "locked"]
        guard case .unlocked(let session) = state else {
            send(locked)
            return
        }
        do {
            try withVaultDisclosure(authorization: session.authorization) { current in
                if request == "list" {
                    send(["items": WatchTOTPResponder.items(in: current).map { ["id": $0.id, "name": $0.name] }])
                } else if let itemId, let code = WatchTOTPResponder.code(forItemId: itemId, in: current) {
                    send(["name": code.name, "code": code.code, "seconds": code.secondsRemaining,
                          "expires": code.rotatesAt.timeIntervalSince1970])
                } else {
                    send(locked)
                }
            }
        } catch {
            send(locked)
        }
    }
}

#if os(iOS)
import WatchConnectivity

/// Carries a non-Sendable value across an isolation boundary. Used only for the
/// WCSession reply handler, which the framework invokes thread-safely.
private struct UncheckedSendableBox<T>: @unchecked Sendable {
    let value: T
    init(_ value: T) { self.value = value }
}

/// The iPhone side of the Watch TOTP link. Answers the watch's list/code
/// requests from the unlocked session — the wire is plain dictionaries (no seed
/// ever crosses). WatchConnectivity is iOS/watchOS only, so this is iOS-gated.
@MainActor
final class WatchSessionManager: NSObject, WCSessionDelegate {
    static let shared = WatchSessionManager()
    private weak var model: AppModel?
    private var started = false

    /// Activate the session once, holding a weak reference to the model to
    /// answer requests. Safe to call repeatedly (no-op after the first).
    func start(model: AppModel) {
        self.model = model
        guard !started, WCSession.isSupported() else { return }
        started = true
        WCSession.default.delegate = self
        WCSession.default.activate()
    }

    nonisolated func session(
        _ session: WCSession, didReceiveMessage message: [String: Any],
        replyHandler: @escaping ([String: Any]) -> Void
    ) {
        // Pull out Sendable primitives off the delegate thread, and box the
        // reply handler (WCSession calls it thread-safely) so nothing
        // non-Sendable crosses onto the main actor.
        let request = message["request"] as? String
        let itemId = message["itemId"] as? String
        let handler = UncheckedSendableBox(replyHandler)
        Task { @MainActor in
            guard let model = self.model else {
                handler.value(["error": "unavailable"])
                return
            }
            model.respondToWatchTOTP(request: request, itemId: itemId, send: handler.value)
        }
    }

    nonisolated func session(_ session: WCSession, activationDidCompleteWith activationState: WCSessionActivationState, error: Error?) {}
    nonisolated func sessionDidBecomeInactive(_ session: WCSession) {}
    nonisolated func sessionDidDeactivate(_ session: WCSession) { WCSession.default.activate() }
}
#endif
