import Foundation
import XCTest
@testable import WardenAPI

private actor ControlledNotificationSocket: NotificationSocket {
    private var receiver: CheckedContinuation<URLSessionWebSocketTask.Message, any Error>?
    private var handshake: CheckedContinuation<Void, Never>?
    private let holdHandshake: Bool
    /// When set, the upgrade is refused with this HTTP status: the handshake
    /// send fails and `upgradeStatusCode` reports it.
    private let rejectStatus: Int?
    private var ended = false
    var isReceiving: Bool { receiver != nil }
    var isHandshaking: Bool { handshake != nil }
    var upgradeStatusCode: Int? { rejectStatus ?? 101 }

    init(holdHandshake: Bool = false, rejectStatus: Int? = nil) {
        self.holdHandshake = holdHandshake; self.rejectStatus = rejectStatus
    }
    nonisolated func resume() {}
    nonisolated func close() { Task { await self.disconnect() } }
    func send(_ message: URLSessionWebSocketTask.Message) async throws {
        if rejectStatus != nil { throw URLError(.badServerResponse) }
        if case .string = message, holdHandshake {
            // Deliberately ignore cancellation to exercise a late completion.
            await withCheckedContinuation { handshake = $0 }
        }
    }
    func receive() async throws -> URLSessionWebSocketTask.Message {
        guard !ended else { throw URLError(.networkConnectionLost) }
        return try await withCheckedThrowingContinuation { receiver = $0 }
    }
    func disconnect() {
        ended = true
        receiver?.resume(throwing: URLError(.networkConnectionLost)); receiver = nil
    }
    func releaseHandshake() { handshake?.resume(); handshake = nil }
    /// Delivers one server frame (e.g. the SignalR handshake reply).
    func deliver(_ text: String) { receiver?.resume(returning: .string(text)); receiver = nil }
    func deliver(_ data: Data) { receiver?.resume(returning: .data(data)); receiver = nil }
}

private final class NotificationSocketFactory: @unchecked Sendable {
    private let lock = NSLock()
    private var sockets: [ControlledNotificationSocket]
    private var opened: [URLRequest] = []
    init(_ sockets: [ControlledNotificationSocket]) { self.sockets = sockets }
    var urls: [URL] { lock.withLock { opened.compactMap { $0.url } } }
    var requests: [URLRequest] { lock.withLock { opened } }
    func make(_ request: URLRequest) -> any NotificationSocket {
        lock.withLock {
            opened.append(request)
            return sockets.isEmpty ? ControlledNotificationSocket() : sockets.removeFirst()
        }
    }
}

private actor NotificationObservations {
    var events: [PushNotification] = []
    var finished = false
    var waitingForToken = false
    private var token: CheckedContinuation<String?, Never>?
    private var tokenCount = 0
    func append(_ event: PushNotification) { events.append(event) }
    func finish() { finished = true }
    func waitForToken() async -> String? {
        waitingForToken = true
        return await withCheckedContinuation { token = $0 }
    }
    func releaseToken() { token?.resume(returning: "generated-token"); token = nil }
    func nextToken() -> String { tokenCount += 1; return "generated-token-\(tokenCount)" }
}

@MainActor
final class NotificationsConnectionTests: XCTestCase {
    private let environment = ServerEnvironment.selfHosted(URL(string: "http://127.0.0.1:9")!)
    private func eventually(_ condition: @Sendable () async -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(3)
        while !(await condition()) {
            guard ContinuousClock.now < deadline else { throw URLError(.timedOut) }
            try await Task.sleep(for: .milliseconds(5))
        }
    }
    private func collect(_ connection: NotificationsConnection, into state: NotificationObservations) -> Task<Void, Never> {
        let stream = connection.events()
        return Task {
            for await event in stream { await state.append(event) }
            await state.finish()
        }
    }

    func testStoppingDuringTokenLookupNeverOpensSocket() async throws {
        let state = NotificationObservations()
        let factory = NotificationSocketFactory([])
        let connection = NotificationsConnection(environment: environment, tokenProvider: { await state.waitForToken() },
            reconnectDelay: .milliseconds(1), makeSocket: factory.make)
        let listener = collect(connection, into: state)
        defer { listener.cancel() }
        try await eventually { await state.waitingForToken }
        await connection.stop(); await state.releaseToken()
        try await eventually { await state.finished }
        XCTAssertTrue(factory.urls.isEmpty)
        let events = await state.events
        XCTAssertTrue(events.isEmpty)
    }

    func testEveryReconnectSignalsCatchUpAndUsesTheLatestToken() async throws {
        let first = ControlledNotificationSocket(), second = ControlledNotificationSocket()
        let state = NotificationObservations()
        let factory = NotificationSocketFactory([first, second])
        let connection = NotificationsConnection(environment: environment, tokenProvider: { await state.nextToken() },
            reconnectDelay: .milliseconds(1), makeSocket: factory.make)
        let listener = collect(connection, into: state)
        defer { listener.cancel() }
        try await eventually { await first.isReceiving }
        await first.disconnect()
        try await eventually { await state.events.count == 2 }
        let events = await state.events
        XCTAssertEqual(events, [.connected, .connected], "Connection signals are distinct from server mutation pushes")
        XCTAssertEqual(factory.urls.count, 2)
        // The token travels in the Authorization header, not the query string,
        // so it cannot leak into URL logs.
        let authHeader = factory.requests[1].value(forHTTPHeaderField: "Authorization")
        XCTAssertEqual(authHeader, "Bearer generated-token-2")
        XCTAssertNil(URLComponents(url: factory.urls[1], resolvingAgainstBaseURL: false)?.queryItems)
        await connection.stop()
        try await eventually { await state.finished }
    }

    func testHeaderRefusedWith401FallsBackToQueryTokenAndRemembersIt() async throws {
        // Vaultwarden before 1.29.2 reads the hub token only from the query
        // string and refuses a header-only upgrade with 401.
        let refused = ControlledNotificationSocket(rejectStatus: 401)
        let legacy = ControlledNotificationSocket(), reconnect = ControlledNotificationSocket()
        let state = NotificationObservations()
        let factory = NotificationSocketFactory([refused, legacy, reconnect])
        let connection = NotificationsConnection(environment: environment, tokenProvider: { await state.nextToken() },
            reconnectDelay: .milliseconds(1), makeSocket: factory.make)
        let listener = collect(connection, into: state)
        defer { listener.cancel() }

        try await eventually { await legacy.isReceiving }
        XCTAssertEqual(factory.requests[0].value(forHTTPHeaderField: "Authorization"), "Bearer generated-token-1")
        XCTAssertNil(URLComponents(url: factory.urls[0], resolvingAgainstBaseURL: false)?.queryItems)
        // The fallback retries the same token in the query, without the header.
        XCTAssertNil(factory.requests[1].value(forHTTPHeaderField: "Authorization"))
        XCTAssertEqual(URLComponents(url: factory.urls[1], resolvingAgainstBaseURL: false)?
            .queryItems?.first { $0.name == "access_token" }?.value, "generated-token-1")

        // The handshake reply proves the query form works; later reconnects use it directly.
        await legacy.deliver("{}\u{1e}")
        await legacy.disconnect()
        try await eventually { await reconnect.isReceiving }
        XCTAssertEqual(factory.urls.count, 3)
        XCTAssertNil(factory.requests[2].value(forHTTPHeaderField: "Authorization"))
        XCTAssertEqual(URLComponents(url: factory.urls[2], resolvingAgainstBaseURL: false)?
            .queryItems?.first { $0.name == "access_token" }?.value, "generated-token-2")
        await connection.stop()
        try await eventually { await state.finished }
    }

    func testRejectedTokenInBothFormsReturnsToTheHeader() async throws {
        // A 401 for the header *and* the query form means the token was bad,
        // not the transport: the next reconnect must go back to the header.
        let first = ControlledNotificationSocket(rejectStatus: 401)
        let second = ControlledNotificationSocket(rejectStatus: 401)
        let third = ControlledNotificationSocket()
        let state = NotificationObservations()
        let factory = NotificationSocketFactory([first, second, third])
        let connection = NotificationsConnection(environment: environment, tokenProvider: { await state.nextToken() },
            reconnectDelay: .milliseconds(1), makeSocket: factory.make)
        let listener = collect(connection, into: state)
        defer { listener.cancel() }

        try await eventually { await third.isReceiving }
        XCTAssertEqual(factory.requests[2].value(forHTTPHeaderField: "Authorization"), "Bearer generated-token-2")
        XCTAssertNil(URLComponents(url: factory.urls[2], resolvingAgainstBaseURL: false)?.queryItems)
        await connection.stop()
        try await eventually { await state.finished }
    }

    /// Runs one connection over scripted sockets and hands back its requests.
    private func withConnection(_ sockets: [ControlledNotificationSocket], environment: ServerEnvironment? = nil,
                                _ body: (NotificationSocketFactory) async throws -> Void) async throws {
        let state = NotificationObservations()
        let factory = NotificationSocketFactory(sockets)
        let connection = NotificationsConnection(environment: environment ?? self.environment,
            tokenProvider: { await state.nextToken() }, reconnectDelay: .milliseconds(1), makeSocket: factory.make)
        let listener = collect(connection, into: state)
        defer { listener.cancel() }
        try await body(factory)
        await connection.stop()
        try await eventually { await state.finished }
    }

    private func assertUsesHeader(_ request: URLRequest, token: String, line: UInt = #line) {
        XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer \(token)", line: line)
        XCTAssertNil(request.url?.query, "the token must not reach the URL", line: line)
    }

    func testFailedHandshakeDoesNotRememberTheQueryForm() async throws {
        let refused = ControlledNotificationSocket(rejectStatus: 401)
        let failing = ControlledNotificationSocket(), next = ControlledNotificationSocket()
        try await withConnection([refused, failing, next]) { factory in
            try await eventually { await failing.isReceiving }
            await failing.deliver("{\"error\":\"Handshake refused\"}\u{1e}")
            try await eventually { await next.isReceiving }
            assertUsesHeader(factory.requests[2], token: "generated-token-2")
        }
    }

    func testUnauthorizedReconnectClearsTheRememberedQueryForm() async throws {
        let refused = ControlledNotificationSocket(rejectStatus: 401)
        let legacy = ControlledNotificationSocket()
        let expired = ControlledNotificationSocket(rejectStatus: 401), next = ControlledNotificationSocket()
        try await withConnection([refused, legacy, expired, next]) { factory in
            try await eventually { await legacy.isReceiving }
            await legacy.deliver("{}\u{1e}")
            await legacy.disconnect()
            try await eventually { await next.isReceiving }
            XCTAssertNotNil(factory.urls[2].query, "the proven query form is used until it is refused")
            assertUsesHeader(factory.requests[3], token: "generated-token-3")
        }
    }

    func testRefusedHandshakeClearsTheRememberedQueryForm() async throws {
        let refused = ControlledNotificationSocket(rejectStatus: 401)
        let legacy = ControlledNotificationSocket()
        let failing = ControlledNotificationSocket(), next = ControlledNotificationSocket()
        try await withConnection([refused, legacy, failing, next]) { factory in
            try await eventually { await legacy.isReceiving }
            await legacy.deliver("{}\u{1e}")
            await legacy.disconnect()
            try await eventually { await failing.isReceiving }
            await failing.deliver("{\"error\":\"Handshake refused\"}\u{1e}")
            try await eventually { await next.isReceiving }
            assertUsesHeader(factory.requests[3], token: "generated-token-3")
        }
    }

    func testNotificationPackedWithTheHandshakeReplyIsDelivered() async throws {
        let socket = ControlledNotificationSocket()
        let state = NotificationObservations()
        let factory = NotificationSocketFactory([socket])
        let connection = NotificationsConnection(environment: environment, tokenProvider: { await state.nextToken() },
            reconnectDelay: .milliseconds(1), makeSocket: factory.make)
        let listener = collect(connection, into: state)
        defer { listener.cancel() }
        try await eventually { await socket.isReceiving }

        // [1, {}, nil, "ReceiveMessage", [{"Type": 5}]], length-prefixed.
        var message = Data([0x95, 0x01, 0x80, 0xC0, 0xAE]) + Data("ReceiveMessage".utf8)
        message += Data([0x91, 0x81, 0xA4]) + Data("Type".utf8) + Data([0x05])
        let push = Data([UInt8(message.count)]) + message
        let expected = NotificationHub.parse(frame: push)
        XCTAssertEqual(expected.count, 1)

        await socket.deliver(Data("{}\u{1e}".utf8) + push)
        try await eventually { await socket.isReceiving }
        await socket.deliver(push)
        try await eventually { await socket.isReceiving }
        let events = await state.events
        XCTAssertEqual(events, [.connected] + expected + expected)
        await connection.stop()
        try await eventually { await state.finished }
    }

    func testServerThatAcceptedTheHeaderNeverGetsTheTokenInTheURL() async throws {
        let working = ControlledNotificationSocket()
        let expired = ControlledNotificationSocket(rejectStatus: 401), next = ControlledNotificationSocket()
        try await withConnection([working, expired, next]) { factory in
            try await eventually { await working.isReceiving }
            await working.deliver("{}\u{1e}")
            await working.disconnect()
            try await eventually { await next.isReceiving }
            XCTAssertEqual(factory.requests.count, 3)
            for (index, request) in factory.requests.enumerated() {
                assertUsesHeader(request, token: "generated-token-\(index + 1)")
            }
        }
    }

    func testBitwardenCloudNeverGetsTheTokenInTheURL() async throws {
        let refused = ControlledNotificationSocket(rejectStatus: 401), next = ControlledNotificationSocket()
        try await withConnection([refused, next], environment: .bitwardenUS) { factory in
            try await eventually { await next.isReceiving }
            assertUsesHeader(factory.requests[1], token: "generated-token-2")
        }
    }

    func testLateHandshakeAfterStopCannotPublishConnectedEvent() async throws {
        let socket = ControlledNotificationSocket(holdHandshake: true)
        let factory = NotificationSocketFactory([socket]), state = NotificationObservations()
        let connection = NotificationsConnection(environment: environment, tokenProvider: { "generated-token" },
            reconnectDelay: .milliseconds(1), makeSocket: factory.make)
        let listener = collect(connection, into: state)
        defer { listener.cancel() }
        try await eventually { await socket.isHandshaking }
        await connection.stop(); await socket.releaseHandshake()
        try await eventually { await state.finished }
        let events = await state.events
        XCTAssertTrue(events.isEmpty)
    }

    func testMissingAuthorizationEndsStreamWithoutRetrying() async throws {
        let factory = NotificationSocketFactory([]), state = NotificationObservations()
        let connection = NotificationsConnection(environment: environment, tokenProvider: { nil },
            reconnectDelay: .milliseconds(1), makeSocket: factory.make)
        let listener = collect(connection, into: state)
        defer { listener.cancel() }
        try await eventually { await state.finished }
        XCTAssertTrue(factory.urls.isEmpty)
    }

    func testStopBeforeStreamStartsCannotRestartConnection() async throws {
        let factory = NotificationSocketFactory([]), state = NotificationObservations()
        let connection = NotificationsConnection(environment: environment, tokenProvider: { "generated-token" },
            reconnectDelay: .milliseconds(1), makeSocket: factory.make)
        await connection.stop()
        let listener = collect(connection, into: state)
        defer { listener.cancel() }
        try await eventually { await state.finished }
        XCTAssertTrue(factory.urls.isEmpty)
    }
}
