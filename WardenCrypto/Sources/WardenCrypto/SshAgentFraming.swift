import Foundation

/// The SSH agent transport framing: each message on the wire is a big-endian
/// `uint32` length followed by that many bytes of message body (the `type` byte
/// + contents that `SshAgentProtocol` consumes). This is the layer between the
/// raw socket and the protocol.
///
/// Split out and pure so the byte handling — including partial reads and an
/// oversized-length guard — is unit-tested without a socket.
public enum SshAgentFraming {
    /// Upper bound on a single frame's body. A real agent message (a sign
    /// request carrying a transcript to hash, or a short identity list) is a few
    /// KiB; 1 MiB is a generous ceiling that still refuses a hostile length
    /// prefix before it can drive a large allocation.
    public static let maxFrameLength = 1 << 20

    /// Wraps a response body in its length prefix.
    public static func frame(_ body: Data) -> Data {
        SshWire.uint32(UInt32(body.count)) + body
    }

    /// Accumulates socket bytes and yields complete message bodies. A stream can
    /// deliver a frame in any number of chunks (or several frames in one), so
    /// callers append whatever `read()` returned and drain `next()` until nil.
    public struct Decoder {
        private var buffer = Data()
        public init() {}

        public mutating func append(_ bytes: Data) { buffer.append(bytes) }

        /// The next complete body, or nil if the buffer doesn't yet hold a whole
        /// frame. Throws `CryptoError.invalidSshKey` if a frame declares a length
        /// over ``maxFrameLength`` — the connection should then be dropped.
        public mutating func next() throws -> Data? {
            guard buffer.count >= 4 else { return nil }
            let base = buffer.startIndex
            var length = 0
            for i in 0..<4 { length = (length << 8) | Int(buffer[base + i]) }
            guard length <= Self.maxLength else {
                throw CryptoError.invalidSshKey(reason: "agent frame length \(length) exceeds cap")
            }
            guard buffer.count >= 4 + length else { return nil }
            let body = buffer.subdata(in: (base + 4)..<(base + 4 + length))
            buffer.removeSubrange(base..<(base + 4 + length))
            return body
        }

        private static let maxLength = SshAgentFraming.maxFrameLength
    }
}
