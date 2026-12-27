import Foundation

/// SSH wire-format primitives (RFC 4251 §5): length-prefixed strings and
/// mpints. Shared by SSH public-key blobs, signatures, the OpenSSH private-key
/// container, and (later) the agent protocol framing.
///
/// The reader is bounds-checked on every field — it parses attacker-controlled
/// bytes in the agent, so "read past the end" must be a thrown error, never a
/// trap or an out-of-range allocation.
public enum SshWire {
    /// A length-prefixed byte string: `uint32` big-endian length + bytes.
    public static func string(_ bytes: Data) -> Data {
        var out = Data(capacity: 4 + bytes.count)
        out.append(uint32: UInt32(bytes.count))
        out.append(bytes)
        return out
    }

    public static func string(_ text: String) -> Data { string(Data(text.utf8)) }

    /// A bare big-endian `uint32` (not length-prefixed) — for message counts and
    /// the agent framing.
    public static func uint32(_ value: UInt32) -> Data {
        var out = Data()
        out.append(uint32: value)
        return out
    }

    /// A multiple-precision integer (RFC 4251): two's-complement big-endian,
    /// minimal length, with a leading `0x00` when the high bit would otherwise
    /// read as negative. Positive integers only (all SSH key components are).
    public static func mpint(_ magnitude: Data) -> Data {
        var bytes = magnitude
        while bytes.first == 0x00 { bytes = bytes.dropFirst() }        // minimal
        if let first = bytes.first, first & 0x80 != 0 {               // sign guard
            bytes = Data([0x00]) + bytes
        }
        return string(Data(bytes))
    }

    /// Left-pads (or minimally trims leading zeros of) a big-endian magnitude to
    /// exactly `count` bytes — for feeding an SSH mpint scalar into a CryptoKit
    /// fixed-width raw representation.
    static func fixedWidth(_ magnitude: Data, count: Int) throws -> Data {
        var bytes = Data(magnitude)
        while bytes.count > count, bytes.first == 0x00 { bytes = bytes.dropFirst() }
        guard bytes.count <= count else { throw CryptoError.invalidSshKey(reason: "scalar wider than \(count) bytes") }
        return Data(repeating: 0, count: count - bytes.count) + bytes
    }

    /// A cursor over SSH wire bytes with bounds-checked reads.
    public struct Reader {
        private let data: Data
        private var offset: Int
        /// Hard cap on any single length-prefixed field, so a hostile length
        /// prefix can't drive a huge allocation. 256 KiB dwarfs any real SSH
        /// key component or signature while bounding the blast radius.
        public static let maxField = 256 * 1024

        public init(_ data: Data) { self.data = data; self.offset = data.startIndex }

        public var isAtEnd: Bool { offset >= data.endIndex }
        public var remaining: Int { data.endIndex - offset }

        public mutating func readUInt32() throws -> UInt32 {
            guard remaining >= 4 else { throw CryptoError.invalidSshKey(reason: "truncated uint32") }
            var value: UInt32 = 0
            for _ in 0..<4 { value = (value << 8) | UInt32(data[offset]); offset += 1 }
            return value
        }

        public mutating func readString() throws -> Data {
            let length = Int(try readUInt32())
            guard length <= Self.maxField else { throw CryptoError.invalidSshKey(reason: "field length \(length) exceeds cap") }
            guard remaining >= length else { throw CryptoError.invalidSshKey(reason: "truncated string of \(length)") }
            let start = offset
            offset += length
            return data.subdata(in: start..<offset)
        }

        public mutating func readStringUTF8() throws -> String {
            let bytes = try readString()
            guard let text = String(data: bytes, encoding: .utf8) else {
                throw CryptoError.invalidSshKey(reason: "non-UTF8 string field")
            }
            return text
        }

        /// Reads exactly `count` raw (not length-prefixed) bytes — for the
        /// fixed `openssh-key-v1\0` magic header.
        public mutating func readFixedBytes(_ count: Int) throws -> Data {
            guard remaining >= count else { throw CryptoError.invalidSshKey(reason: "truncated fixed \(count)") }
            let start = offset
            offset += count
            return data.subdata(in: start..<offset)
        }
    }
}

private extension Data {
    mutating func append(uint32 value: UInt32) {
        append(UInt8((value >> 24) & 0xff))
        append(UInt8((value >> 16) & 0xff))
        append(UInt8((value >> 8) & 0xff))
        append(UInt8(value & 0xff))
    }
}
