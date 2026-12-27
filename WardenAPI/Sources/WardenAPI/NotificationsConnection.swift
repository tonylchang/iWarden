import Foundation

protocol NotificationSocket: Sendable {
    func resume()
    func send(_ message: URLSessionWebSocketTask.Message) async throws
    func receive() async throws -> URLSessionWebSocketTask.Message
    func close()
    /// The HTTP status of the WebSocket upgrade response, once known.
    var upgradeStatusCode: Int? { get async }
}

extension URLSessionWebSocketTask: NotificationSocket {
    func close() { cancel(with: .goingAway, reason: nil) }
    var upgradeStatusCode: Int? { (response as? HTTPURLResponse)?.statusCode }
}

/// A live connection to the server's push-notifications hub (SignalR over
/// WebSocket). Stateful and reconnecting — deliberately separate from the
/// stateless ``WardenClient`` — it streams ``PushNotification``s while the
/// vault is unlocked and online, and tears down on `stop()` or when the
/// consuming stream's task is cancelled.
///
/// The socket is an optimization, not the source of truth: the app still
/// pulls and decrypts through the normal sync path; a push just says "pull
/// now". Protocol shape verified against Vaultwarden (docs/design/PUSH_SYNC.md).
public actor NotificationsConnection {
    /// Supplies a currently-valid access token for each (re)connect, so a
    /// refreshed token is picked up automatically. Returns nil to abort.
    public typealias TokenProvider = @Sendable () async -> String?

    private let hubURL: URL
    private let tokenProvider: TokenProvider
    private let makeSocket: @Sendable (URLRequest) -> any NotificationSocket
    private var socket: (any NotificationSocket)?
    private var running = false
    private var stopped = false
    /// What this server has proven about how it authenticates the hub. A
    /// token in the URL can end up in proxy and access logs, so the query
    /// form is used only while the evidence for it holds.
    private enum HubAuthentication {
        /// Nothing proven yet: try the header, fall back to the query on 401.
        case unproven
        /// The header works (or the server is Bitwarden's cloud, where it is
        /// known to). A later 401 means a bad token, so never fall back.
        case header
        /// The header was refused and the last connection completed a SignalR
        /// handshake with the query form (Vaultwarden before 1.29.2).
        case query
    }
    private var authentication: HubAuthentication

    /// How often to send a keep-alive ping.
    private let pingInterval: Duration = .seconds(15)
    /// Reconnect backoff bounds.
    private let minBackoff: Duration
    private let maxBackoff: Duration = .seconds(30)

    public init(environment: ServerEnvironment, tokenProvider: @escaping TokenProvider, session: URLSession? = nil) {
        self.hubURL = environment.notificationsBaseURL.appendingPathComponent("hub")
        self.tokenProvider = tokenProvider
        self.authentication = environment.isBitwardenCloud ? .header : .unproven
        // A dedicated, long-lived session — the shared ephemeral client session
        // has 30/90s timeouts that would kill a persistent socket.
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 60
        configuration.timeoutIntervalForResource = .greatestFiniteMagnitude
        configuration.waitsForConnectivity = true
        let session = session ?? URLSession(configuration: configuration)
        self.minBackoff = .seconds(1)
        self.makeSocket = { request in
            let socket = session.webSocketTask(with: request)
            socket.maximumMessageSize = 64 * 1024
            return socket
        }
    }

    init(environment: ServerEnvironment, tokenProvider: @escaping TokenProvider,
         reconnectDelay: Duration, makeSocket: @escaping @Sendable (URLRequest) -> any NotificationSocket) {
        hubURL = environment.notificationsBaseURL.appendingPathComponent("hub")
        self.tokenProvider = tokenProvider; self.makeSocket = makeSocket
        minBackoff = reconnectDelay
        authentication = environment.isBitwardenCloud ? .header : .unproven
    }

    enum ConnectionError: Error { case noToken, badURL, unauthorizedUpgrade, handshakeRefused }

    /// Streams pushes, auto-reconnecting with exponential backoff, until the
    /// returned stream's task is cancelled or ``stop()`` is called.
    public nonisolated func events() -> AsyncStream<PushNotification> {
        AsyncStream { continuation in
            let loop = Task { await self.runLoop(continuation) }
            continuation.onTermination = { _ in
                loop.cancel()
                Task { await self.stop() }
            }
        }
    }

    /// Stops the connection and any reconnect loop.
    public func stop() {
        stopped = true
        running = false
        socket?.close()
        socket = nil
    }

    private func runLoop(_ continuation: AsyncStream<PushNotification>.Continuation) async {
        guard !stopped, !running else { continuation.finish(); return }
        running = true
        var backoff = minBackoff
        while running, !Task.isCancelled {
            do {
                try await connectAndListen(continuation)
                backoff = minBackoff // a clean disconnect resets backoff
            } catch ConnectionError.noToken {
                break // Revoked authorization must not retry indefinitely.
            } catch {
                // fall through to backoff + reconnect
            }
            guard running, !Task.isCancelled else { break }
            try? await Task.sleep(for: backoff)
            backoff = min(backoff * 2, maxBackoff)
        }
        running = false
        socket?.close()
        socket = nil
        continuation.finish()
    }

    private func connectAndListen(_ continuation: AsyncStream<PushNotification>.Continuation) async throws {
        guard let token = await tokenProvider() else { throw ConnectionError.noToken }
        try Task.checkCancellation()
        guard running else { throw CancellationError() }
        if authentication == .query {
            // Every connection has to prove the query form again. If this one
            // ends without a completed handshake (a 401, a refused handshake,
            // a dropped connection), the next one starts with the header.
            authentication = .unproven
            try await listen(token: token, inQuery: true, continuation)
            return
        }
        do {
            try await listen(token: token, inQuery: false, continuation)
        } catch ConnectionError.unauthorizedUpgrade where authentication == .unproven {
            // The server refused the header-authenticated upgrade. Vaultwarden
            // before 1.29.2 reads the hub token only from the query string, so
            // retry once with the *same* token there. If that completes a
            // handshake, `listen` remembers the query form; if it is refused
            // too, the token itself was the problem and the next reconnect
            // goes back to the header.
            try Task.checkCancellation()
            guard running else { throw CancellationError() }
            try await listen(token: token, inQuery: true, continuation)
        }
    }

    /// Opens one socket and streams frames until it closes. Throws
    /// ``ConnectionError/unauthorizedUpgrade`` when the upgrade is refused
    /// with HTTP 401 before any frame arrives, and
    /// ``ConnectionError/handshakeRefused`` when the server answers the
    /// SignalR handshake with an error.
    private func listen(token: String, inQuery: Bool,
                        _ continuation: AsyncStream<PushNotification>.Continuation) async throws {
        guard var components = URLComponents(url: hubURL, resolvingAgainstBaseURL: false) else {
            throw ConnectionError.badURL
        }
        components.scheme = hubURL.scheme == "https" ? "wss" : "ws"
        // Prefer the Authorization header: query-string tokens leak into proxy
        // logs, server access logs, and URL-recording middleware. Bitwarden
        // and Vaultwarden 1.29.2+ accept the Bearer header on the upgrade
        // request; older Vaultwarden needs the query form (see the fallback in
        // `connectAndListen`).
        components.queryItems = inQuery ? [URLQueryItem(name: "access_token", value: token)] : nil
        guard let url = components.url else { throw ConnectionError.badURL }
        var request = URLRequest(url: url)
        if !inQuery { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }

        let socket = makeSocket(request)
        // A hub push is a few hundred bytes. The 1 MiB default gives a hostile
        // server orders of magnitude more than any legitimate frame needs, and
        // frame size is what bounds the work `NotificationHub.parse` can be
        // made to do — so cap it at the transport rather than relying only on
        // the decoder's own limits.
        self.socket = socket
        socket.resume()
        var receivedFrame = false
        var handshakeCompleted = false
        do {
            try await socket.send(.string(NotificationHub.handshakeFrame))
            try Task.checkCancellation()
            guard running else { throw CancellationError() }
            continuation.yield(.connected)

            // Keep-alive pinger: routes through the actor so it never captures the
            // socket across an isolation boundary.
            let pinger = Task { [weak self, pingInterval] in
                while !Task.isCancelled {
                    do { try await Task.sleep(for: pingInterval) } catch { break }
                    guard !Task.isCancelled else { break }
                    await self?.sendPing()
                }
            }
            defer { pinger.cancel() }

            while running, !Task.isCancelled {
                let message = try await socket.receive()
                receivedFrame = true
                var data: Data
                switch message {
                case .data(let payload): data = payload
                case .string(let text): data = Data(text.utf8)
                @unknown default: continue
                }
                if !handshakeCompleted, let reply = NotificationHub.handshakeReply(frame: data) {
                    guard reply.accepted else { throw ConnectionError.handshakeRefused }
                    handshakeCompleted = true
                    data = reply.remainder
                    authentication = inQuery ? .query : .header
                }
                for note in NotificationHub.parse(frame: data) {
                    continuation.yield(note)
                }
            }
        } catch {
            // Closes a socket the server left open after refusing the handshake.
            defer { socket.close() }
            if !receivedFrame, await socket.upgradeStatusCode == 401 {
                self.socket = nil
                throw ConnectionError.unauthorizedUpgrade
            }
            throw error
        }
    }

    private func sendPing() async {
        guard running else { return }
        try? await socket?.send(.data(NotificationHub.pingFrame))
    }
}
