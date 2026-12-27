import Combine
import SwiftUI
import WatchConnectivity

/// Talks to the paired iPhone over WatchConnectivity. Holds no seed or key — it
/// asks the phone, which answers only while its vault is unlocked and returns
/// the code, never the seed. See `docs/design/APPLE_WATCH_TOTP_SECURITY.md`.
@MainActor
final class WatchClient: NSObject, ObservableObject, WCSessionDelegate {
    struct Item: Identifiable, Hashable {
        let id: String
        let name: String
    }

    /// Why a fetch failed: a locked vault is definitive and shown at once; a
    /// link problem is usually WCSession re-establishing its Bluetooth channel
    /// after the watch app dimmed/suspended (1–3s), so it's only surfaced
    /// when it persists.
    ///
    /// The `link` message ("Open iWarden on your iPhone.") is effectively
    /// unreachable in practice: `sendMessage` to a reachable phone relaunches
    /// the companion app in the background, so even a terminated iWarden
    /// answers without the user opening it (verified live, UX-51). The branch
    /// is deliberately kept for genuine radio loss — phone out of range or
    /// radios off — where no relaunch can happen and this guidance is the
    /// honest fallback.
    enum FetchError {
        case locked
        case link

        var message: String {
            switch self {
            case .locked: "Unlock iWarden on your iPhone."
            case .link: "Open iWarden on your iPhone."
            }
        }
    }

    @Published var items: [Item] = []
    @Published var status: String?

    override init() {
        super.init()
        if WCSession.isSupported() {
            WCSession.default.delegate = self
            WCSession.default.activate()
        }
    }

    func refresh() {
        send(["request": "list"]) { reply in
            if let raw = reply["items"] as? [[String: String]] {
                self.items = raw.compactMap { d in
                    guard let id = d["id"], let name = d["name"] else { return nil }
                    return Item(id: id, name: name)
                }
                self.status = self.items.isEmpty ? "No verification codes in your vault." : nil
            } else if reply["locked"] != nil {
                // Definitive: the vault is locked, so codes are gone.
                self.items = []
                self.status = FetchError.locked.message
            } else if self.items.isEmpty {
                // Link problem with nothing on screen — say so. (Names are
                // non-sensitive, so an already-loaded list stays put through
                // a blip and corrects on the next successful refresh.)
                self.status = reply["error"] as? String == "activating"
                    ? "Connecting to your iPhone…" : FetchError.link.message
            }
        }
    }

    /// Fetches the current code for an item. `completion(code, expiresAt, error)`.
    func code(for id: String, completion: @escaping (String?, Date?, FetchError?) -> Void) {
        send(["request": "code", "itemId": id]) { reply in
            if let code = reply["code"] as? String {
                // Prefer the phone's absolute expiry; fall back to the
                // seconds snapshot for a same-build mismatch.
                let expires: Date
                if let epoch = reply["expires"] as? Double {
                    expires = Date(timeIntervalSince1970: epoch)
                } else {
                    expires = Date().addingTimeInterval(Double(reply["seconds"] as? Int ?? 0))
                }
                completion(code, expires, nil)
            } else if reply["error"] as? String == "locked" {
                completion(nil, nil, .locked)
            } else {
                completion(nil, nil, .link)
            }
        }
    }

    /// Always calls `reply` — link problems come back as `error` dictionaries
    /// (`activating` / `unreachable` / `send`), so no caller can hang waiting.
    private func send(_ message: [String: Any], reply: @escaping ([String: Any]) -> Void) {
        guard WCSession.default.activationState == .activated else {
            reply(["error": "activating"]) // delegate re-refreshes on activation
            return
        }
        guard WCSession.default.isReachable else {
            reply(["error": "unreachable"]) // delegate re-refreshes on reachability
            return
        }
        WCSession.default.sendMessage(message, replyHandler: { response in
            Task { @MainActor in reply(response) }
        }, errorHandler: { _ in
            Task { @MainActor in reply(["error": "send"]) }
        })
    }

    nonisolated func session(_ session: WCSession, activationDidCompleteWith activationState: WCSessionActivationState, error: Error?) {
        Task { @MainActor in self.refresh() }
    }

    /// The phone came in or out of live-message range (or its session started
    /// up after ours) — refetch so a stale status can't stick.
    nonisolated func sessionReachabilityDidChange(_ session: WCSession) {
        Task { @MainActor in self.refresh() }
    }
}

struct ContentView: View {
    @StateObject private var client = WatchClient()
    @Environment(\.scenePhase) private var scenePhase

    /// Self-heal for the list: while it shows anything but items, keep
    /// re-asking — reachability blips don't always fire the delegate.
    private let tick = Timer.publish(every: 2, on: .main, in: .common).autoconnect()

    var body: some View {
        NavigationStack {
            Group {
                if !client.items.isEmpty {
                    List(client.items) { item in
                        NavigationLink(item.name) { CodeView(client: client, item: item) }
                    }
                } else if let status = client.status {
                    VStack(spacing: 10) {
                        Text(status)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                        Button("Retry") { client.refresh() }
                            .font(.footnote)
                    }
                } else {
                    ProgressView()
                }
            }
            .navigationTitle("Codes")
        }
        .onAppear { client.refresh() }
        .onReceive(tick) { _ in
            if client.items.isEmpty { client.refresh() }
        }
        // Wrist raise / returning from the dock refetches, so the list
        // tracks the phone's current lock state.
        .onChange(of: scenePhase) { _, phase in
            if phase == .active { client.refresh() }
        }
    }
}

/// One item's current code with a countdown. Fetched on demand, refreshed when
/// it rotates, and **cleared when the app leaves the foreground** (wrist-off) —
/// never persisted on the Watch.
struct CodeView: View {
    let client: WatchClient
    let item: WatchClient.Item

    @State private var code: String?
    @State private var expiresAt: Date?
    @State private var seconds = 0
    @State private var error: String?
    /// Consecutive failed fetches; the error text only shows after a few, so
    /// a rotation-boundary blip reads as a brief spinner, not a scary flap.
    @State private var failures = 0
    @Environment(\.scenePhase) private var scenePhase

    private let tick = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        VStack(spacing: 6) {
            Text(item.name).font(.headline).lineLimit(1)
            if let code {
                Text(grouped(code))
                    .font(.system(.title2, design: .rounded)).monospacedDigit().bold()
                Text("\(seconds)s").font(.caption2).foregroundStyle(.secondary)
            } else if let error {
                Text(error).font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
            } else {
                ProgressView()
            }
        }
        .padding()
        .onAppear(perform: fetch)
        .onReceive(tick) { _ in
            if let expiresAt, code != nil {
                // Count down against the shared rotation instant with the
                // same convention as the phone UI (max(1, ceil)), so the two
                // displays agree.
                let remaining = expiresAt.timeIntervalSinceNow
                if remaining > 0 {
                    seconds = max(1, Int(remaining.rounded(.up)))
                } else {
                    fetch()
                }
            } else {
                // No code on screen (spinner or a link/lock message): keep
                // asking, so a reachability blip or a just-unlocked phone
                // heals itself instead of requiring a re-open.
                fetch()
            }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active {
                fetch() // wrist re-raise refetches (onAppear doesn't re-fire)
            } else {
                code = nil; expiresAt = nil; error = nil; failures = 0 // wrist-off wipes it
            }
        }
    }

    private func fetch() {
        client.code(for: item.id) { newCode, newExpires, newError in
            if let newCode {
                code = newCode
                expiresAt = newExpires
                seconds = max(1, Int((newExpires?.timeIntervalSinceNow ?? 1).rounded(.up)))
                error = nil
                failures = 0
            } else if let expiresAt, expiresAt.timeIntervalSinceNow > 0, code != nil {
                // One failed fetch must not displace a still-valid code — a
                // reachability blip heals on the next tick.
            } else if newError == .locked {
                // Definitive — show it at once.
                code = nil
                expiresAt = nil
                failures = 0
                error = newError?.message
            } else {
                code = nil
                expiresAt = nil
                failures += 1
                // WCSession re-establishes its channel for a few seconds
                // after the watch app dims/suspends; that's a spinner, not an
                // error. Only a persistent failure gets the message. (The
                // tick keeps retrying either way.)
                error = failures >= 8 ? newError?.message : nil
            }
        }
    }

    private func grouped(_ value: String) -> String {
        value.count == 6 ? "\(value.prefix(3)) \(value.suffix(3))" : value
    }
}
