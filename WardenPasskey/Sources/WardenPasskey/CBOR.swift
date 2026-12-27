import Foundation

/// Errors thrown by the CBOR encoder and decoder.
///
/// Cases carry no key material, so they are safe to log.
public enum CBORError: Error, Equatable, Sendable {
    /// The input ended before a complete item could be read.
    case truncated
    /// A byte or additional-information value the minimal codec does not model.
    case unsupported(String)
    /// Extra bytes remained after the top-level item was decoded.
    case trailingData(count: Int)
    /// An integer argument did not fit the platform `Int`.
    case integerOverflow
}

/// A CBOR data item, limited to the subset WebAuthn/CTAP2 needs: unsigned and
/// negative integers, byte and text strings, arrays, and maps.
///
/// Floats, tags, indefinite-length items, and simple values other than the
/// container heads are intentionally out of scope — a passkey authenticator
/// never emits them, and refusing them keeps the decoder honest.
public enum CBORValue: Equatable, Sendable {
    /// Major type 0. A non-negative integer.
    case unsigned(UInt64)
    /// Major type 1. Stores the wire *argument* `n`; the modelled value is
    /// `-1 - n` (so `.negative(6)` is the integer `-7`).
    case negative(UInt64)
    /// Major type 2.
    case byteString(Data)
    /// Major type 3.
    case textString(String)
    /// Major type 4.
    case array([CBORValue])
    /// Major type 5. Pairs are held in insertion order; the encoder re-sorts
    /// them into CTAP2 canonical order on output.
    case map([Pair])

    /// One key/value entry of a CBOR map.
    public struct Pair: Equatable, Sendable {
        public let key: CBORValue
        public let value: CBORValue
        public init(_ key: CBORValue, _ value: CBORValue) {
            self.key = key
            self.value = value
        }
    }

    /// Builds an integer item, choosing the unsigned or negative major type.
    public static func int(_ value: Int) -> CBORValue {
        value >= 0 ? .unsigned(UInt64(value)) : .negative(UInt64(-1 - value))
    }

    /// The modelled integer value for an `.unsigned` or `.negative` item, or
    /// `nil` for the other cases. Returns `nil` on `Int` overflow rather than
    /// trapping.
    public var intValue: Int? {
        switch self {
        case .unsigned(let u):
            return Int(exactly: u)
        case .negative(let n):
            guard let m = Int(exactly: n) else { return nil }
            return -1 - m
        default:
            return nil
        }
    }

    /// The value stored under an integer key of a `.map`, or `nil`.
    public subscript(intKey key: Int) -> CBORValue? {
        guard case .map(let pairs) = self else { return nil }
        return pairs.first { $0.key == .int(key) }?.value
    }

    /// The value stored under a text key of a `.map`, or `nil`.
    public subscript(textKey key: String) -> CBORValue? {
        guard case .map(let pairs) = self else { return nil }
        return pairs.first { $0.key == .textString(key) }?.value
    }
}

/// A minimal, deterministic CBOR encoder (RFC 8949) that emits the CTAP2
/// canonical form: shortest-possible integer arguments and map keys sorted
/// length-first, then bytewise.
///
/// This is only enough to serialize COSE keys and attestation objects; it is
/// not a general-purpose CBOR library.
public enum CBOREncoder {
    /// Encodes one item to its canonical CBOR bytes.
    public static func encode(_ value: CBORValue) -> Data {
        var out = Data()
        append(value, to: &out)
        return out
    }

    private static func append(_ value: CBORValue, to out: inout Data) {
        switch value {
        case .unsigned(let u):
            appendHead(major: 0, u, to: &out)
        case .negative(let n):
            appendHead(major: 1, n, to: &out)
        case .byteString(let bytes):
            appendHead(major: 2, UInt64(bytes.count), to: &out)
            out.append(bytes)
        case .textString(let text):
            let bytes = Data(text.utf8)
            appendHead(major: 3, UInt64(bytes.count), to: &out)
            out.append(bytes)
        case .array(let items):
            appendHead(major: 4, UInt64(items.count), to: &out)
            for item in items { append(item, to: &out) }
        case .map(let pairs):
            appendHead(major: 5, UInt64(pairs.count), to: &out)
            // CTAP2 canonical order: sort by the encoded key, shorter first,
            // then bytewise lexicographic. Deterministic regardless of the
            // order the caller inserted the pairs.
            let sorted = pairs
                .map { (key: encode($0.key), pair: $0) }
                .sorted { lhs, rhs in
                    if lhs.key.count != rhs.key.count { return lhs.key.count < rhs.key.count }
                    return lhs.key.lexicographicallyPrecedes(rhs.key)
                }
            for entry in sorted {
                out.append(entry.key)
                append(entry.pair.value, to: &out)
            }
        }
    }

    /// Emits an initial byte plus argument for `major`, using the shortest
    /// deterministic form (RFC 8949 §4.2.1).
    private static func appendHead(major: UInt8, _ argument: UInt64, to out: inout Data) {
        let mt = major << 5
        switch argument {
        case ..<24:
            out.append(mt | UInt8(argument))
        case ...UInt64(UInt8.max):
            out.append(mt | 0x18)
            out.append(UInt8(argument))
        case ...UInt64(UInt16.max):
            out.append(mt | 0x19)
            out.append(bigEndianBytes(argument, count: 2))
        case ...UInt64(UInt32.max):
            out.append(mt | 0x1A)
            out.append(bigEndianBytes(argument, count: 4))
        default:
            out.append(mt | 0x1B)
            out.append(bigEndianBytes(argument, count: 8))
        }
    }

    private static func bigEndianBytes(_ value: UInt64, count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        for i in 0..<count {
            bytes[count - 1 - i] = UInt8((value >> (8 * i)) & 0xFF)
        }
        return Data(bytes)
    }
}

/// A minimal CBOR decoder covering the same subset as ``CBOREncoder`` — just
/// enough for tests (and future assertion parsing) to inspect an attestation
/// object or COSE key. It does not accept indefinite-length items, tags, or
/// floats.
public enum CBORDecoder {
    /// How deeply containers may nest. WebAuthn attestation objects and
    /// assertions nest a handful of levels; 32 is generous. Each level is a
    /// stack frame, so without a cap a few KB of repeated `0x81` (array-of-1)
    /// overflows the stack and kills the process — uncatchable, and the input
    /// here is relying-party-supplied.
    public static let maxDepth = 32

    /// Decodes a single top-level item, rejecting any trailing bytes.
    public static func decode(_ data: Data) throws -> CBORValue {
        var cursor = Cursor(data)
        let value = try cursor.readItem()
        let remaining = cursor.remaining
        guard remaining == 0 else { throw CBORError.trailingData(count: remaining) }
        return value
    }

    private struct Cursor {
        private let data: Data
        private var index: Data.Index

        init(_ data: Data) {
            self.data = data
            self.index = data.startIndex
        }

        var remaining: Int { data.distance(from: index, to: data.endIndex) }

        mutating func readItem(depth: Int = 0) throws -> CBORValue {
            guard depth <= CBORDecoder.maxDepth else {
                throw CBORError.unsupported("nesting deeper than \(CBORDecoder.maxDepth) levels")
            }
            let initial = try readByte()
            let major = initial >> 5
            let info = initial & 0x1F
            let argument = try readArgument(info)
            switch major {
            case 0:
                return .unsigned(argument)
            case 1:
                return .negative(argument)
            case 2:
                return .byteString(try readBytes(count: argument))
            case 3:
                let bytes = try readBytes(count: argument)
                guard let text = String(data: bytes, encoding: .utf8) else {
                    throw CBORError.unsupported("invalid UTF-8 text string")
                }
                return .textString(text)
            case 4:
                let count = try intCount(argument)
                var items = [CBORValue]()
                // `count` is off the wire and an element is at least one byte,
                // so it cannot exceed what's left; without this a 5-byte input
                // declaring 2^31 elements drives a 2 GiB reservation.
                guard count <= remaining else { throw CBORError.truncated }
                items.reserveCapacity(count)
                for _ in 0..<count { items.append(try readItem(depth: depth + 1)) }
                return .array(items)
            case 5:
                let count = try intCount(argument)
                var pairs = [CBORValue.Pair]()
                // A pair is at least two bytes; same untrusted-length cap.
                guard count <= remaining / 2 else { throw CBORError.truncated }
                pairs.reserveCapacity(count)
                for _ in 0..<count {
                    let key = try readItem(depth: depth + 1)
                    let value = try readItem(depth: depth + 1)
                    pairs.append(.init(key, value))
                }
                return .map(pairs)
            default:
                throw CBORError.unsupported("major type \(major)")
            }
        }

        private mutating func readArgument(_ info: UInt8) throws -> UInt64 {
            switch info {
            case ..<24:
                return UInt64(info)
            case 24:
                return UInt64(try readByte())
            case 25:
                return try readBigEndian(count: 2)
            case 26:
                return try readBigEndian(count: 4)
            case 27:
                return try readBigEndian(count: 8)
            default:
                // 28–30 reserved, 31 indefinite — neither is emitted by a
                // canonical authenticator.
                throw CBORError.unsupported("additional information \(info)")
            }
        }

        private mutating func readByte() throws -> UInt8 {
            guard index < data.endIndex else { throw CBORError.truncated }
            defer { index = data.index(after: index) }
            return data[index]
        }

        private mutating func readBigEndian(count: Int) throws -> UInt64 {
            var value: UInt64 = 0
            for _ in 0..<count { value = value << 8 | UInt64(try readByte()) }
            return value
        }

        private mutating func readBytes(count argument: UInt64) throws -> Data {
            let count = try intCount(argument)
            guard remaining >= count else { throw CBORError.truncated }
            let end = data.index(index, offsetBy: count)
            defer { index = end }
            return data.subdata(in: index..<end)
        }

        private func intCount(_ argument: UInt64) throws -> Int {
            guard let count = Int(exactly: argument) else { throw CBORError.integerOverflow }
            return count
        }
    }
}
