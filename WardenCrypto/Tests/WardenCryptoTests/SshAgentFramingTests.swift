import Foundation
import XCTest
@testable import WardenCrypto

/// Covers the agent transport framing: a stream can split a frame across reads
/// or pack several into one, and a hostile length prefix must be refused before
/// it allocates. Getting this wrong desyncs the stream or opens a DoS.
final class SshAgentFramingTests: XCTestCase {
    func testFrameRoundTrips() throws {
        let body = Data([11])                                   // REQUEST_IDENTITIES
        var decoder = SshAgentFraming.Decoder()
        decoder.append(SshAgentFraming.frame(body))
        XCTAssertEqual(try decoder.next(), body)
        XCTAssertNil(try decoder.next())
    }

    func testPartialFrameAcrossReads() throws {
        let body = Data("a slightly longer body".utf8)
        let framed = SshAgentFraming.frame(body)
        var decoder = SshAgentFraming.Decoder()

        // Deliver a byte at a time; nothing completes until the last byte.
        for i in 0..<framed.count {
            decoder.append(framed.subdata(in: (framed.startIndex + i)..<(framed.startIndex + i + 1)))
            if i < framed.count - 1 {
                XCTAssertNil(try decoder.next(), "must not yield before the frame is whole (byte \(i))")
            }
        }
        XCTAssertEqual(try decoder.next(), body)
    }

    func testSplitInsideLengthPrefix() throws {
        let body = Data([13, 1, 2, 3])
        let framed = SshAgentFraming.frame(body)
        var decoder = SshAgentFraming.Decoder()
        decoder.append(framed.prefix(2))                        // half the length word
        XCTAssertNil(try decoder.next())
        decoder.append(framed.dropFirst(2))
        XCTAssertEqual(try decoder.next(), body)
    }

    func testMultipleFramesInOneChunk() throws {
        let a = Data([11]), b = Data([13, 9])
        var decoder = SshAgentFraming.Decoder()
        decoder.append(SshAgentFraming.frame(a) + SshAgentFraming.frame(b))
        XCTAssertEqual(try decoder.next(), a)
        XCTAssertEqual(try decoder.next(), b)
        XCTAssertNil(try decoder.next())
    }

    func testOversizedLengthIsRejected() {
        var decoder = SshAgentFraming.Decoder()
        // Length prefix just over the cap, no body bytes needed — the guard
        // fires on the declared length before waiting for data.
        let huge = UInt32(SshAgentFraming.maxFrameLength + 1)
        decoder.append(SshWire.uint32(huge))
        XCTAssertThrowsError(try decoder.next())
    }

    func testEmptyBodyFrame() throws {
        var decoder = SshAgentFraming.Decoder()
        decoder.append(SshAgentFraming.frame(Data()))
        XCTAssertEqual(try decoder.next(), Data())
    }
}
