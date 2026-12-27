import Compression
import Foundation

/// Errors thrown by ``ZipReader``.
///
/// Cases carry only structural detail (offsets, sizes, limits), never file
/// contents, so they are safe to log.
public enum ZipError: Error, Equatable, Sendable {
    /// The archive was smaller than the minimum valid ZIP.
    case tooSmall
    /// The whole archive exceeded ``ZipLimits/maxArchiveBytes``.
    case archiveTooLarge(bytes: Int, limit: Int)
    /// No End Of Central Directory record could be located.
    case endOfCentralDirectoryNotFound
    /// A record signature did not match the expected value.
    case badSignature(expected: UInt32, found: UInt32, atOffset: Int)
    /// A stored offset or length pointed outside the archive bounds.
    case corruptOffset(atOffset: Int)
    /// The Central Directory declared more entries than ``ZipLimits/maxEntries``.
    case tooManyEntries(count: Int, limit: Int)
    /// An entry's uncompressed size exceeded ``ZipLimits/maxEntryUncompressedBytes``.
    case entryTooLarge(name: String, size: UInt64, limit: UInt64)
    /// The sum of uncompressed sizes exceeded ``ZipLimits/maxTotalUncompressedBytes``.
    case archiveContentsTooLarge(limit: UInt64)
    /// The entry used a compression method other than store (0) or DEFLATE (8).
    case unsupportedCompressionMethod(name: String, method: UInt16)
    /// The archive used a ZIP64 extension this reader does not implement.
    case zip64Unsupported
    /// A filename could not be decoded as UTF-8.
    case invalidFilename(atOffset: Int)
    /// DEFLATE inflation failed or produced the wrong number of bytes.
    case inflationFailed(name: String)
    /// No entry with the requested name exists.
    case entryNotFound(name: String)
}

/// Defensive caps applied while reading a ZIP archive. All limits are inclusive.
///
/// The uncompressed-size caps are the zip-bomb guard: a small DEFLATE stream can
/// expand enormously, so extraction refuses to allocate past these bounds.
public struct ZipLimits: Sendable, Equatable {
    /// Maximum accepted archive size in bytes.
    public var maxArchiveBytes: Int
    /// Maximum number of Central Directory entries.
    public var maxEntries: Int
    /// Maximum uncompressed size of any single entry.
    public var maxEntryUncompressedBytes: UInt64
    /// Maximum summed uncompressed size across all entries.
    public var maxTotalUncompressedBytes: UInt64

    public init(
        maxArchiveBytes: Int = 512 * 1024 * 1024,
        maxEntries: Int = 65_535,
        maxEntryUncompressedBytes: UInt64 = 256 * 1024 * 1024,
        maxTotalUncompressedBytes: UInt64 = 1024 * 1024 * 1024
    ) {
        self.maxArchiveBytes = maxArchiveBytes
        self.maxEntries = maxEntries
        self.maxEntryUncompressedBytes = maxEntryUncompressedBytes
        self.maxTotalUncompressedBytes = maxTotalUncompressedBytes
    }

    /// The default limits.
    public static let `default` = ZipLimits()
}

/// A single archive member described by the Central Directory.
public struct ZipEntry: Sendable, Equatable {
    /// The member's path as stored in the archive.
    public let name: String
    /// The uncompressed size in bytes.
    public let uncompressedSize: UInt64
    /// The compressed size in bytes.
    public let compressedSize: UInt64
    /// The ZIP compression method (0 = stored, 8 = DEFLATE).
    public let compressionMethod: UInt16
    /// Whether this entry is a directory (name ends in `/` and has no data).
    public var isDirectory: Bool { name.hasSuffix("/") }

    /// Byte offset of the Local File Header within the archive.
    let localHeaderOffset: UInt64
}

/// A Foundation-only reader for ZIP archives held entirely in memory.
///
/// Reads the End Of Central Directory record, walks the Central Directory, and
/// exposes each ``ZipEntry`` for listing or extraction. Supports the stored
/// (method 0) and DEFLATE (method 8) compression methods; DEFLATE is inflated
/// with Apple's Compression framework. ZIP64, encryption, and other methods are
/// rejected with a typed ``ZipError``. The reader is total over all input:
/// malformed or oversized archives throw rather than crash.
public final class ZipReader {
    private let data: Data
    private let limits: ZipLimits

    /// The archive's members, in Central Directory order.
    public let entries: [ZipEntry]

    // ZIP record signatures.
    private static let eocdSignature: UInt32 = 0x0605_4B50
    private static let centralDirSignature: UInt32 = 0x0201_4B50
    private static let localHeaderSignature: UInt32 = 0x0403_4B50
    private static let zip64EocdLocatorSignature: UInt32 = 0x0706_4B50

    /// Parses `data` as a ZIP archive.
    ///
    /// - Parameters:
    ///   - data: The complete archive bytes.
    ///   - limits: Defensive caps to enforce.
    /// - Throws: ``ZipError`` if the archive is malformed or exceeds a limit.
    public init(data: Data, limits: ZipLimits = .default) throws {
        guard data.count <= limits.maxArchiveBytes else {
            throw ZipError.archiveTooLarge(bytes: data.count, limit: limits.maxArchiveBytes)
        }
        // Minimum: an empty archive is just a 22-byte EOCD.
        guard data.count >= 22 else { throw ZipError.tooSmall }

        self.data = data
        self.limits = limits
        self.entries = try Self.readCentralDirectory(data, limits: limits)
    }

    /// Returns the entry with the given name, or `nil` if absent.
    public func entry(named name: String) -> ZipEntry? {
        entries.first { $0.name == name }
    }

    /// Extracts and (if needed) inflates an entry's bytes.
    ///
    /// - Parameter entry: An entry obtained from this reader's ``entries``.
    /// - Returns: The uncompressed contents.
    /// - Throws: ``ZipError`` on a bad signature, unsupported method, oversize
    ///   entry, or inflation failure.
    public func extract(_ entry: ZipEntry) throws -> Data {
        guard entry.uncompressedSize <= limits.maxEntryUncompressedBytes else {
            throw ZipError.entryTooLarge(
                name: entry.name, size: entry.uncompressedSize,
                limit: limits.maxEntryUncompressedBytes
            )
        }

        let reader = ByteReader(data)
        let base = Int(entry.localHeaderOffset)

        // Validate the Local File Header and compute where the data begins.
        let sig = try reader.u32(at: base)
        guard sig == Self.localHeaderSignature else {
            throw ZipError.badSignature(
                expected: Self.localHeaderSignature, found: sig, atOffset: base
            )
        }
        // Local header layout: filename length at +26, extra length at +28.
        let nameLen = Int(try reader.u16(at: base + 26))
        let extraLen = Int(try reader.u16(at: base + 28))
        let dataStart = base + 30 + nameLen + extraLen
        let compressedLen = Int(entry.compressedSize)

        guard dataStart >= 0, compressedLen >= 0,
              dataStart + compressedLen <= data.count else {
            throw ZipError.corruptOffset(atOffset: base)
        }

        let compressed = data.subdata(in: (data.startIndex + dataStart)..<(data.startIndex + dataStart + compressedLen))

        switch entry.compressionMethod {
        case 0: // stored
            guard UInt64(compressed.count) == entry.uncompressedSize else {
                throw ZipError.inflationFailed(name: entry.name)
            }
            return compressed
        case 8: // DEFLATE
            return try Self.inflate(
                compressed, expectedSize: Int(entry.uncompressedSize), name: entry.name
            )
        default:
            throw ZipError.unsupportedCompressionMethod(
                name: entry.name, method: entry.compressionMethod
            )
        }
    }

    /// Extracts an entry by name.
    ///
    /// - Throws: ``ZipError/entryNotFound(name:)`` if no such entry exists, plus
    ///   any error from ``extract(_:)``.
    public func extract(named name: String) throws -> Data {
        guard let entry = entry(named: name) else {
            throw ZipError.entryNotFound(name: name)
        }
        return try extract(entry)
    }

    // MARK: - Central Directory

    private static func readCentralDirectory(_ data: Data, limits: ZipLimits) throws -> [ZipEntry] {
        let reader = ByteReader(data)
        let eocd = try locateEOCD(data)

        let totalEntries = Int(try reader.u16(at: eocd + 10))
        let cdSize = Int(try reader.u32(at: eocd + 12))
        let cdOffset = Int(try reader.u32(at: eocd + 16))

        // ZIP64 sentinel values indicate the real numbers live in a ZIP64 record.
        if totalEntries == 0xFFFF || cdSize == 0xFFFF_FFFF || cdOffset == 0xFFFF_FFFF {
            throw ZipError.zip64Unsupported
        }
        guard totalEntries <= limits.maxEntries else {
            throw ZipError.tooManyEntries(count: totalEntries, limit: limits.maxEntries)
        }
        guard cdOffset >= 0, cdSize >= 0, cdOffset + cdSize <= data.count else {
            throw ZipError.corruptOffset(atOffset: eocd + 16)
        }

        var entries: [ZipEntry] = []
        entries.reserveCapacity(totalEntries)
        var totalUncompressed: UInt64 = 0
        var offset = cdOffset
        let cdEnd = cdOffset + cdSize

        for _ in 0..<totalEntries {
            guard offset + 46 <= cdEnd else {
                throw ZipError.corruptOffset(atOffset: offset)
            }
            let sig = try reader.u32(at: offset)
            guard sig == centralDirSignature else {
                throw ZipError.badSignature(
                    expected: centralDirSignature, found: sig, atOffset: offset
                )
            }

            let method = try reader.u16(at: offset + 10)
            let compressedSize = UInt64(try reader.u32(at: offset + 20))
            let uncompressedSize = UInt64(try reader.u32(at: offset + 24))
            let nameLen = Int(try reader.u16(at: offset + 28))
            let extraLen = Int(try reader.u16(at: offset + 30))
            let commentLen = Int(try reader.u16(at: offset + 32))
            let localOffset = UInt64(try reader.u32(at: offset + 42))

            // ZIP64 sentinels in a per-entry record.
            if compressedSize == 0xFFFF_FFFF || uncompressedSize == 0xFFFF_FFFF
                || localOffset == 0xFFFF_FFFF {
                throw ZipError.zip64Unsupported
            }

            let nameStart = offset + 46
            guard nameStart + nameLen <= cdEnd else {
                throw ZipError.corruptOffset(atOffset: offset + 46)
            }
            let nameData = data.subdata(
                in: (data.startIndex + nameStart)..<(data.startIndex + nameStart + nameLen)
            )
            guard let name = String(data: nameData, encoding: .utf8) else {
                throw ZipError.invalidFilename(atOffset: nameStart)
            }

            guard uncompressedSize <= limits.maxEntryUncompressedBytes else {
                throw ZipError.entryTooLarge(
                    name: name, size: uncompressedSize, limit: limits.maxEntryUncompressedBytes
                )
            }
            let (sum, overflow) = totalUncompressed.addingReportingOverflow(uncompressedSize)
            if overflow || sum > limits.maxTotalUncompressedBytes {
                throw ZipError.archiveContentsTooLarge(limit: limits.maxTotalUncompressedBytes)
            }
            totalUncompressed = sum

            entries.append(ZipEntry(
                name: name,
                uncompressedSize: uncompressedSize,
                compressedSize: compressedSize,
                compressionMethod: method,
                localHeaderOffset: localOffset
            ))

            offset = nameStart + nameLen + extraLen + commentLen
        }

        return entries
    }

    /// Scans backward from the end of the archive for the EOCD signature.
    ///
    /// The EOCD is 22 bytes plus a variable comment of up to 65 535 bytes, so we
    /// search the last 65 557 bytes for the signature and validate the record.
    private static func locateEOCD(_ data: Data) throws -> Int {
        let reader = ByteReader(data)
        let minEOCD = 22
        let maxComment = 0xFFFF
        let searchSpan = min(data.count, minEOCD + maxComment)
        let lowerBound = data.count - searchSpan
        // Latest possible position of the 4-byte signature.
        var pos = data.count - minEOCD
        while pos >= lowerBound {
            if (try? reader.u32(at: pos)) == eocdSignature {
                // Validate the declared comment length lands exactly at EOF, to
                // avoid matching a signature-like sequence inside the comment.
                if let commentLen = try? reader.u16(at: pos + 20),
                   pos + minEOCD + Int(commentLen) == data.count {
                    return pos
                }
            }
            pos -= 1
        }
        throw ZipError.endOfCentralDirectoryNotFound
    }

    // MARK: - DEFLATE

    /// Inflates a raw DEFLATE stream to exactly `expectedSize` bytes.
    ///
    /// Apple's `COMPRESSION_ZLIB` algorithm operates on raw DEFLATE data (no
    /// zlib header or trailing checksum), which is exactly what ZIP method 8
    /// stores.
    private static func inflate(_ compressed: Data, expectedSize: Int, name: String) throws -> Data {
        if expectedSize == 0 { return Data() }
        guard expectedSize > 0 else { throw ZipError.inflationFailed(name: name) }

        var dst = Data(count: expectedSize)
        let written: Int = dst.withUnsafeMutableBytes { dstRaw -> Int in
            guard let dstPtr = dstRaw.bindMemory(to: UInt8.self).baseAddress else { return -1 }
            return compressed.withUnsafeBytes { srcRaw -> Int in
                guard let srcPtr = srcRaw.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                return compression_decode_buffer(
                    dstPtr, expectedSize,
                    srcPtr, srcRaw.count,
                    nil, COMPRESSION_ZLIB
                )
            }
        }
        guard written == expectedSize else {
            throw ZipError.inflationFailed(name: name)
        }
        return dst
    }
}

/// A bounds-checked little-endian reader over a `Data` value.
///
/// All reads validate their range against the backing buffer and throw
/// ``ZipError/corruptOffset(atOffset:)`` rather than trapping, so hostile or
/// truncated archives cannot crash the parser.
private struct ByteReader {
    private let data: Data
    private let base: Data.Index

    init(_ data: Data) {
        self.data = data
        self.base = data.startIndex
    }

    /// Reads a little-endian `UInt16` at byte offset `at` from the buffer start.
    func u16(at offset: Int) throws -> UInt16 {
        guard offset >= 0, offset + 2 <= data.count else {
            throw ZipError.corruptOffset(atOffset: offset)
        }
        let i = base + offset
        return UInt16(data[i]) | (UInt16(data[i + 1]) << 8)
    }

    /// Reads a little-endian `UInt32` at byte offset `at` from the buffer start.
    func u32(at offset: Int) throws -> UInt32 {
        guard offset >= 0, offset + 4 <= data.count else {
            throw ZipError.corruptOffset(atOffset: offset)
        }
        let i = base + offset
        return UInt32(data[i])
            | (UInt32(data[i + 1]) << 8)
            | (UInt32(data[i + 2]) << 16)
            | (UInt32(data[i + 3]) << 24)
    }
}
