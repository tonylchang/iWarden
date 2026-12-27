import Foundation

/// A decoded MessagePack value. Only the subset the notifications hub uses is
/// modeled with intent; the reader still walks (and skips) the rest so an
/// unexpected message type can't derail parsing.
enum MessagePackValue: Equatable {
    case null
    case bool(Bool)
    case int(Int64)
    case uint(UInt64)
    case double(Double)
    case string(String)
    case binary(Data)
    case array([MessagePackValue])
    case map([(MessagePackValue, MessagePackValue)])
    case ext(type: Int8, data: Data)

    static func == (lhs: MessagePackValue, rhs: MessagePackValue) -> Bool {
        switch (lhs, rhs) {
        case (.null, .null): return true
        case let (.bool(a), .bool(b)): return a == b
        case let (.int(a), .int(b)): return a == b
        case let (.uint(a), .uint(b)): return a == b
        case let (.double(a), .double(b)): return a == b
        case let (.string(a), .string(b)): return a == b
        case let (.binary(a), .binary(b)): return a == b
        case let (.array(a), .array(b)): return a == b
        case let (.ext(ta, da), .ext(tb, db)): return ta == tb && da == db
        case let (.map(a), .map(b)):
            return a.count == b.count && zip(a, b).allSatisfy { $0.0 == $1.0 && $0.1 == $1.1 }
        default: return false
        }
    }

    /// Integer value for `.int`/`.uint`, else nil — the notification `Type`.
    var intValue: Int? {
        switch self {
        case .int(let v): return Int(v)
        case .uint(let v): return Int(exactly: v)
        default: return nil
        }
    }

    /// For a `.map`, the value under a string key (first match).
    func value(forKey key: String) -> MessagePackValue? {
        guard case .map(let pairs) = self else { return nil }
        return pairs.first { if case .string(key) = $0.0 { return true } else { return false } }?.1
    }
}

/// Minimal MessagePack reader (spec-complete for the common families; unknown
/// bytes throw rather than mis-parse). No third-party dependency — hand-rolled
/// per STACK.md, like the rest of the wire code.
enum MessagePack {
    enum DecodeError: Error, Equatable { case truncated, unsupported(UInt8), tooDeep }

    /// How deeply containers may nest. Every level costs a stack frame, and
    /// the hub messages this decoder exists for nest about three deep, so 32 is
    /// generous. Without a cap, ~5 KB of repeated `0x91` (fixarray-1) recurses
    /// far enough to overflow the 512 KiB stack of a Swift cooperative-pool
    /// thread and take the process down with SIGBUS — which a hostile server
    /// can send on every reconnect. The breadth channel is capped separately in
    /// `readArray`/`readMap`; this is the depth channel.
    static let maxDepth = 32

    /// Decodes exactly one value at `index`, advancing it past the value.
    static func read(_ bytes: [UInt8], _ index: inout Int, depth: Int = 0) throws -> MessagePackValue {
        guard depth <= maxDepth else { throw DecodeError.tooDeep }
        guard index < bytes.count else { throw DecodeError.truncated }
        let byte = bytes[index]; index += 1

        switch byte {
        case 0x00...0x7f: return .uint(UInt64(byte))                    // positive fixint
        case 0xe0...0xff: return .int(Int64(Int8(bitPattern: byte)))    // negative fixint
        case 0x80...0x8f: return try readMap(bytes, &index, count: Int(byte & 0x0f), depth: depth + 1)
        case 0x90...0x9f: return try readArray(bytes, &index, count: Int(byte & 0x0f), depth: depth + 1)
        case 0xa0...0xbf: return try readString(bytes, &index, count: Int(byte & 0x1f))
        case 0xc0: return .null
        case 0xc2: return .bool(false)
        case 0xc3: return .bool(true)
        case 0xc4: return try .binary(readData(bytes, &index, count: Int(try u8(bytes, &index))))
        case 0xc5: return try .binary(readData(bytes, &index, count: Int(try u16(bytes, &index))))
        case 0xc6: return try .binary(readData(bytes, &index, count: Int(try u32(bytes, &index))))
        case 0xca: return .double(Double(Float(bitPattern: UInt32(try u32(bytes, &index)))))
        case 0xcb: return .double(Double(bitPattern: try u64(bytes, &index)))
        case 0xcc: return .uint(UInt64(try u8(bytes, &index)))
        case 0xcd: return .uint(UInt64(try u16(bytes, &index)))
        case 0xce: return .uint(UInt64(try u32(bytes, &index)))
        case 0xcf: return .uint(try u64(bytes, &index))
        case 0xd0: return .int(Int64(Int8(bitPattern: try u8(bytes, &index))))
        case 0xd1: return .int(Int64(Int16(bitPattern: UInt16(try u16(bytes, &index)))))
        case 0xd2: return .int(Int64(Int32(bitPattern: UInt32(try u32(bytes, &index)))))
        case 0xd3: return .int(Int64(bitPattern: try u64(bytes, &index)))
        case 0xd9: return try readString(bytes, &index, count: Int(try u8(bytes, &index)))
        case 0xda: return try readString(bytes, &index, count: Int(try u16(bytes, &index)))
        case 0xdb: return try readString(bytes, &index, count: Int(try u32(bytes, &index)))
        case 0xdc: return try readArray(bytes, &index, count: Int(try u16(bytes, &index)), depth: depth + 1)
        case 0xdd: return try readArray(bytes, &index, count: Int(try u32(bytes, &index)), depth: depth + 1)
        case 0xde: return try readMap(bytes, &index, count: Int(try u16(bytes, &index)), depth: depth + 1)
        case 0xdf: return try readMap(bytes, &index, count: Int(try u32(bytes, &index)), depth: depth + 1)
        case 0xd4: return try readExt(bytes, &index, count: 1)
        case 0xd5: return try readExt(bytes, &index, count: 2)
        case 0xd6: return try readExt(bytes, &index, count: 4)
        case 0xd7: return try readExt(bytes, &index, count: 8)
        case 0xd8: return try readExt(bytes, &index, count: 16)
        case 0xc7: return try readExt(bytes, &index, count: Int(try u8(bytes, &index)))
        case 0xc8: return try readExt(bytes, &index, count: Int(try u16(bytes, &index)))
        case 0xc9: return try readExt(bytes, &index, count: Int(try u32(bytes, &index)))
        default: throw DecodeError.unsupported(byte)
        }
    }

    private static func readArray(_ b: [UInt8], _ i: inout Int, count: Int, depth: Int) throws -> MessagePackValue {
        var items: [MessagePackValue] = []
        // Cap the pre-allocation to the bytes actually left: `count` comes
        // straight off the wire (array-32 is a u32), and an element is at least
        // one byte, so a bogus huge count can't exceed the remaining budget.
        // Without this, `dd ff ff ff ff` would reserve billions of slots (OOM
        // crash); the loop still throws `.truncated` when the bytes run out.
        items.reserveCapacity(min(count, max(0, b.count - i)))
        for _ in 0..<count { items.append(try read(b, &i, depth: depth)) }
        return .array(items)
    }

    private static func readMap(_ b: [UInt8], _ i: inout Int, count: Int, depth: Int) throws -> MessagePackValue {
        var pairs: [(MessagePackValue, MessagePackValue)] = []
        // A map pair is at least two bytes; same untrusted-length cap as readArray.
        pairs.reserveCapacity(min(count, max(0, b.count - i) / 2))
        for _ in 0..<count { pairs.append((try read(b, &i, depth: depth), try read(b, &i, depth: depth))) }
        return .map(pairs)
    }

    private static func readString(_ b: [UInt8], _ i: inout Int, count: Int) throws -> MessagePackValue {
        .string(String(decoding: try readData(b, &i, count: count), as: UTF8.self))
    }

    private static func readExt(_ b: [UInt8], _ i: inout Int, count: Int) throws -> MessagePackValue {
        guard i < b.count else { throw DecodeError.truncated }
        let type = Int8(bitPattern: b[i]); i += 1
        return .ext(type: type, data: try readData(b, &i, count: count))
    }

    private static func readData(_ b: [UInt8], _ i: inout Int, count: Int) throws -> Data {
        guard count >= 0, i + count <= b.count else { throw DecodeError.truncated }
        defer { i += count }
        return Data(b[i..<i + count])
    }

    private static func u8(_ b: [UInt8], _ i: inout Int) throws -> UInt8 {
        guard i < b.count else { throw DecodeError.truncated }
        defer { i += 1 }
        return b[i]
    }
    private static func u16(_ b: [UInt8], _ i: inout Int) throws -> UInt64 { try uint(b, &i, 2) }
    private static func u32(_ b: [UInt8], _ i: inout Int) throws -> UInt64 { try uint(b, &i, 4) }
    private static func u64(_ b: [UInt8], _ i: inout Int) throws -> UInt64 { try uint(b, &i, 8) }
    private static func uint(_ b: [UInt8], _ i: inout Int, _ n: Int) throws -> UInt64 {
        guard i + n <= b.count else { throw DecodeError.truncated }
        var value: UInt64 = 0
        for k in 0..<n { value = value << 8 | UInt64(b[i + k]) }
        i += n
        return value
    }
}
