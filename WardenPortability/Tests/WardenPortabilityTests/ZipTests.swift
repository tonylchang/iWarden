import Compression
import XCTest
@testable import WardenPortability

final class ZipTests: XCTestCase {

    // MARK: - Fixture helpers

    /// Raw-DEFLATE compresses `data` the way ZIP method 8 stores it.
    private func rawDeflate(_ data: Data) -> Data {
        let dstCap = max(64, data.count)
        var dst = Data(count: dstCap)
        let written = dst.withUnsafeMutableBytes { dstRaw -> Int in
            let dstPtr = dstRaw.bindMemory(to: UInt8.self).baseAddress!
            return data.withUnsafeBytes { srcRaw -> Int in
                let srcPtr = srcRaw.bindMemory(to: UInt8.self).baseAddress!
                return compression_encode_buffer(
                    dstPtr, dstCap, srcPtr, data.count, nil, COMPRESSION_ZLIB
                )
            }
        }
        XCTAssertGreaterThan(written, 0, "compression_encode_buffer produced no output")
        return dst.prefix(written)
    }

    private func le16(_ v: UInt16) -> [UInt8] { [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF)] }
    private func le32(_ v: UInt32) -> [UInt8] {
        [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8((v >> 24) & 0xFF)]
    }

    private struct Member {
        let name: String
        let content: Data
        let method: UInt16 // 0 stored, 8 deflate
    }

    /// Hand-assembles a valid ZIP archive from members, using stored or raw
    /// DEFLATE bytes as requested. CRC-32 is left zero (readers do not require
    /// it for extraction here).
    private func buildZip(_ members: [Member]) -> Data {
        var archive = Data()
        var central = Data()
        var localOffsets: [Int] = []

        for m in members {
            let stored: Data = m.method == 8 ? rawDeflate(m.content) : m.content
            let offset = archive.count
            localOffsets.append(offset)

            let nameBytes = Array(m.name.utf8)
            // Local file header.
            archive.append(contentsOf: le32(0x0403_4B50))
            archive.append(contentsOf: le16(20))            // version needed
            archive.append(contentsOf: le16(0))             // flags
            archive.append(contentsOf: le16(m.method))      // method
            archive.append(contentsOf: le16(0))             // mod time
            archive.append(contentsOf: le16(0))             // mod date
            archive.append(contentsOf: le32(0))             // crc-32
            archive.append(contentsOf: le32(UInt32(stored.count)))       // compressed size
            archive.append(contentsOf: le32(UInt32(m.content.count)))    // uncompressed size
            archive.append(contentsOf: le16(UInt16(nameBytes.count)))    // name length
            archive.append(contentsOf: le16(0))             // extra length
            archive.append(contentsOf: nameBytes)
            archive.append(stored)

            // Central directory record.
            central.append(contentsOf: le32(0x0201_4B50))
            central.append(contentsOf: le16(20))            // version made by
            central.append(contentsOf: le16(20))            // version needed
            central.append(contentsOf: le16(0))             // flags
            central.append(contentsOf: le16(m.method))      // method
            central.append(contentsOf: le16(0))             // mod time
            central.append(contentsOf: le16(0))             // mod date
            central.append(contentsOf: le32(0))             // crc-32
            central.append(contentsOf: le32(UInt32(stored.count)))       // compressed size
            central.append(contentsOf: le32(UInt32(m.content.count)))    // uncompressed size
            central.append(contentsOf: le16(UInt16(nameBytes.count)))    // name length
            central.append(contentsOf: le16(0))             // extra length
            central.append(contentsOf: le16(0))             // comment length
            central.append(contentsOf: le16(0))             // disk number start
            central.append(contentsOf: le16(0))             // internal attrs
            central.append(contentsOf: le32(0))             // external attrs
            central.append(contentsOf: le32(UInt32(offset))) // local header offset
            central.append(contentsOf: nameBytes)
        }

        let cdOffset = archive.count
        let cdSize = central.count
        archive.append(central)

        // End of central directory.
        archive.append(contentsOf: le32(0x0605_4B50))
        archive.append(contentsOf: le16(0))                 // disk number
        archive.append(contentsOf: le16(0))                 // cd start disk
        archive.append(contentsOf: le16(UInt16(members.count))) // entries this disk
        archive.append(contentsOf: le16(UInt16(members.count))) // entries total
        archive.append(contentsOf: le32(UInt32(cdSize)))
        archive.append(contentsOf: le32(UInt32(cdOffset)))
        archive.append(contentsOf: le16(0))                 // comment length
        return archive
    }

    private var exportJSON: Data {
        // Repetitive JSON so DEFLATE clearly shrinks it, mirroring a .1pux export.data.
        var s = "{\"accounts\":["
        for i in 0..<200 {
            s += "{\"id\":\(i),\"title\":\"Login \(i)\",\"type\":\"login\"},"
        }
        s += "{\"id\":9999,\"title\":\"last\"}]}"
        return Data(s.utf8)
    }

    // MARK: - Tests over hand-assembled fixtures

    func testListsStoredAndDeflateEntries() throws {
        let json = exportJSON
        let zip = buildZip([
            Member(name: "readme.txt", content: Data("hello".utf8), method: 0),
            Member(name: "export.data", content: json, method: 8),
        ])
        let reader = try ZipReader(data: zip)
        XCTAssertEqual(reader.entries.map(\.name), ["readme.txt", "export.data"])
        XCTAssertEqual(reader.entry(named: "export.data")?.compressionMethod, 8)
        XCTAssertEqual(reader.entry(named: "export.data")?.uncompressedSize, UInt64(json.count))
    }

    func testExtractStored() throws {
        let zip = buildZip([Member(name: "a.txt", content: Data("hello world".utf8), method: 0)])
        let reader = try ZipReader(data: zip)
        XCTAssertEqual(try reader.extract(named: "a.txt"), Data("hello world".utf8))
    }

    func testExtractDeflateExportData() throws {
        let json = exportJSON
        let zip = buildZip([
            Member(name: "files/att1.bin", content: Data(repeating: 7, count: 4096), method: 8),
            Member(name: "export.data", content: json, method: 8),
        ])
        let reader = try ZipReader(data: zip)
        let extracted = try reader.extract(named: "export.data")
        XCTAssertEqual(extracted, json)
        // Round-trip the attachment too.
        XCTAssertEqual(try reader.extract(named: "files/att1.bin"), Data(repeating: 7, count: 4096))
    }

    func testEmptyEntry() throws {
        let zip = buildZip([Member(name: "empty.txt", content: Data(), method: 8)])
        let reader = try ZipReader(data: zip)
        XCTAssertEqual(try reader.extract(named: "empty.txt"), Data())
    }

    func testEntryNotFoundThrows() throws {
        let zip = buildZip([Member(name: "a.txt", content: Data("x".utf8), method: 0)])
        let reader = try ZipReader(data: zip)
        XCTAssertThrowsError(try reader.extract(named: "missing")) { error in
            XCTAssertEqual(error as? ZipError, .entryNotFound(name: "missing"))
        }
    }

    // MARK: - Malformed / limits

    func testTooSmallThrows() {
        XCTAssertThrowsError(try ZipReader(data: Data([0, 1, 2]))) { error in
            XCTAssertEqual(error as? ZipError, .tooSmall)
        }
    }

    func testNoEOCDThrows() {
        let junk = Data(repeating: 0x41, count: 100)
        XCTAssertThrowsError(try ZipReader(data: junk)) { error in
            XCTAssertEqual(error as? ZipError, .endOfCentralDirectoryNotFound)
        }
    }

    func testArchiveTooLargeThrows() {
        let zip = buildZip([Member(name: "a", content: Data("x".utf8), method: 0)])
        let limits = ZipLimits(maxArchiveBytes: 4)
        XCTAssertThrowsError(try ZipReader(data: zip, limits: limits)) { error in
            guard case .archiveTooLarge = (error as? ZipError) else {
                return XCTFail("wrong error: \(error)")
            }
        }
    }

    func testEntryTooLargeThrowsAtParse() {
        let zip = buildZip([Member(name: "big.txt", content: Data(repeating: 9, count: 5000), method: 8)])
        let limits = ZipLimits(maxEntryUncompressedBytes: 100)
        XCTAssertThrowsError(try ZipReader(data: zip, limits: limits)) { error in
            guard case .entryTooLarge = (error as? ZipError) else {
                return XCTFail("wrong error: \(error)")
            }
        }
    }

    func testTotalContentsTooLargeThrows() {
        let members = (0..<5).map {
            Member(name: "f\($0)", content: Data(repeating: 1, count: 1000), method: 8)
        }
        let zip = buildZip(members)
        let limits = ZipLimits(maxTotalUncompressedBytes: 2500)
        XCTAssertThrowsError(try ZipReader(data: zip, limits: limits)) { error in
            guard case .archiveContentsTooLarge = (error as? ZipError) else {
                return XCTFail("wrong error: \(error)")
            }
        }
    }

    func testCorruptedLocalHeaderSignatureThrowsOnExtract() throws {
        var zip = buildZip([Member(name: "a.txt", content: Data("hello".utf8), method: 0)])
        // Corrupt the first byte of the local header signature (offset 0).
        zip[zip.startIndex] = 0x00
        let reader = try ZipReader(data: zip)
        XCTAssertThrowsError(try reader.extract(named: "a.txt")) { error in
            guard case .badSignature = (error as? ZipError) else {
                return XCTFail("wrong error: \(error)")
            }
        }
    }

    // MARK: - Interop with the system /usr/bin/zip tool

    func testReadsArchiveMadeByUsrBinZip() throws {
        let zipTool = "/usr/bin/zip"
        guard FileManager.default.isExecutableFile(atPath: zipTool) else {
            throw XCTSkip("/usr/bin/zip not available")
        }
        let tmp = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("codecs-zip-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let json = exportJSON
        try json.write(to: tmp.appendingPathComponent("export.data"))
        try Data("attachment bytes".utf8).write(to: tmp.appendingPathComponent("att.bin"))

        let archiveURL = tmp.appendingPathComponent("out.1pux")
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: zipTool)
        proc.currentDirectoryURL = tmp
        proc.arguments = [archiveURL.path, "export.data", "att.bin"]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        try proc.run()
        proc.waitUntilExit()
        try XCTSkipUnless(proc.terminationStatus == 0, "/usr/bin/zip failed")

        let zipData = try Data(contentsOf: archiveURL)
        let reader = try ZipReader(data: zipData)
        let names = Set(reader.entries.map(\.name))
        XCTAssertTrue(names.contains("export.data"))
        XCTAssertEqual(try reader.extract(named: "export.data"), json)
        XCTAssertEqual(try reader.extract(named: "att.bin"), Data("attachment bytes".utf8))
    }
}
