import Foundation

/// Length-prefixed framing for the CLI socket: a 4-byte big-endian body length
/// followed by the JSON body. Mirrors `SshAgentFraming`, and like it the decoder
/// is incremental — sockets hand over arbitrary chunk boundaries.
public enum CLIFraming {
    /// Prefix `body` with its big-endian 32-bit length.
    public static func frame(_ body: Data) -> Data {
        var length = UInt32(body.count).bigEndian
        var out = Data(bytes: &length, count: 4)
        out.append(body)
        return out
    }

    /// Accumulates bytes and yields one complete body per `next()`.
    public struct Decoder {
        private var buffer = Data()

        public init() {}

        public mutating func append(_ data: Data) {
            buffer.append(data)
        }

        /// Returns the next complete body, or nil if more bytes are needed.
        /// Throws `badRequest` on a frame that claims more than `maxFrameBytes`.
        public mutating func next() throws -> Data? {
            guard buffer.count >= 4 else { return nil }
            let length = buffer.prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            guard length <= CLIProtocol.maxFrameBytes else {
                throw CLIError(.badRequest, "frame of \(length) bytes exceeds the limit")
            }
            let total = 4 + Int(length)
            guard buffer.count >= total else { return nil }
            // buffer is a root Data (append/removeSubrange keep it 0-based).
            let body = buffer.subdata(in: 4..<total)
            buffer.removeSubrange(0..<total)
            return body
        }
    }
}
