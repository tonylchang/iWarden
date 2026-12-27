import Foundation

/// A vault change signalled by the server's notifications hub. Deliberately
/// coarse: iWarden re-pulls and re-decrypts through the normal path, so the
/// caller only needs "something changed" vs "you were logged out".
public enum PushNotification: Equatable, Sendable {
    /// Local transport event, distinct from a server mutation. Pull once after
    /// connecting/reconnecting to recover changes missed while disconnected.
    case connected
    /// A vault mutation (cipher/folder/send/settings/org-key change). The
    /// associated value is Bitwarden's raw `NotificationType` for logging.
    case sync(type: Int)
    /// The account was signed out / deauthorized server-side (`LogOut`, 11).
    ///
    /// Carries the payload's `UserId` when the server sent one. This is a
    /// destructive, entirely server-driven action, so the client must be able
    /// to scope it: a hostile server should not be able to reach past the
    /// account whose socket delivered the push. A nil id means the server did
    /// not say, and the caller should apply it no more widely than that socket.
    case logOut(userId: String?)

    /// Bitwarden's `NotificationType` for `LogOut`.
    static let logOutType = 11
}

/// The SignalR-over-WebSocket notifications-hub protocol, as spoken by
/// Bitwarden/Vaultwarden. Pure framing/parsing — the live connection lives
/// elsewhere. Protocol shape verified empirically against Vaultwarden 1.36
/// (see docs/design/PUSH_SYNC.md): MessagePack messages, each prefixed with a
/// LEB128 varint length; a push is a SignalR Invocation of `ReceiveMessage`.
public enum NotificationHub {
    /// The handshake frame to send right after the socket opens. Selects the
    /// MessagePack hub protocol; the handshake itself is always JSON followed
    /// by the record separator (`0x1e`).
    public static let handshakeFrame = "{\"protocol\":\"messagepack\",\"version\":1}\u{1e}"

    /// Reads the server's reply to ``handshakeFrame``: a JSON object ended by
    /// the record separator, empty on success or carrying `error`. The server
    /// may pack hub messages into the same frame; those are the `remainder`.
    /// Returns nil when the frame isn't a handshake reply.
    static func handshakeReply(frame: Data) -> (accepted: Bool, remainder: Data)? {
        guard let end = frame.firstIndex(of: 0x1e),
              let reply = try? JSONSerialization.jsonObject(with: Data(frame[..<end])) as? [String: Any] else {
            return nil
        }
        return (reply["error"] == nil, Data(frame[frame.index(after: end)...]))
    }

    /// The SignalR "ping" keep-alive as a framed MessagePack message
    /// (`[6]` = a Ping). Sent periodically to keep the connection alive.
    public static var pingFrame: Data {
        frame(payload: [0x91, 0x06]) // fixarray(1) + positive-fixint 6
    }

    /// Parses one binary WebSocket frame — which may pack several
    /// length-prefixed MessagePack messages — into the push notifications it
    /// carries. Ping/close/completion and any non-`ReceiveMessage` message
    /// yield nothing; a malformed tail stops parsing without discarding
    /// earlier good messages.
    public static func parse(frame: Data) -> [PushNotification] {
        let bytes = [UInt8](frame)
        var index = 0
        var result: [PushNotification] = []
        while index < bytes.count {
            guard let (length, headerSize) = readVarint(bytes, at: index) else { break }
            let start = index + headerSize
            let end = start + length
            guard length > 0, end <= bytes.count else { break }
            var cursor = start
            if let message = try? MessagePack.read(bytes, &cursor),
               let note = notification(from: message) {
                result.append(note)
            }
            index = end
        }
        return result
    }

    /// Interprets a decoded hub message. A push is a SignalR Invocation
    /// (msgType 1) of target `ReceiveMessage` whose single argument carries
    /// `{ Type: Int, … }`.
    static func notification(from message: MessagePackValue) -> PushNotification? {
        guard case .array(let parts) = message, parts.count >= 5,
              parts[0].intValue == 1,                       // Invocation
              case .string("ReceiveMessage") = parts[3],    // target
              case .array(let args) = parts[4], let arg = args.first,
              let type = arg.value(forKey: "Type")?.intValue else {
            return nil
        }
        guard type == PushNotification.logOutType else { return .sync(type: type) }
        var userId: String?
        if case .string(let id)? = arg.value(forKey: "Payload")?.value(forKey: "UserId") {
            userId = id
        }
        return .logOut(userId: userId)
    }

    /// Prefixes a MessagePack payload with its SignalR LEB128 varint length.
    static func frame(payload: [UInt8]) -> Data {
        var out = varint(payload.count)
        out.append(contentsOf: payload)
        return Data(out)
    }

    /// LEB128 (7-bit little-endian, high bit = continuation) — SignalR's
    /// MessagePack message-length prefix.
    static func varint(_ value: Int) -> [UInt8] {
        var v = UInt(value)
        var out: [UInt8] = []
        repeat {
            var byte = UInt8(v & 0x7f)
            v >>= 7
            if v != 0 { byte |= 0x80 }
            out.append(byte)
        } while v != 0
        return out
    }

    /// Reads a LEB128 varint at `offset`; returns (value, bytesConsumed) or nil
    /// if truncated / over 5 bytes (SignalR caps message length at 2GiB).
    static func readVarint(_ bytes: [UInt8], at offset: Int) -> (value: Int, size: Int)? {
        var value = 0
        var shift = 0
        var i = offset
        while i < bytes.count {
            let byte = bytes[i]
            value |= Int(byte & 0x7f) << shift
            i += 1
            if byte & 0x80 == 0 { return (value, i - offset) }
            shift += 7
            if shift > 28 { return nil }
        }
        return nil
    }
}
