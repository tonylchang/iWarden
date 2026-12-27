import Foundation
import XCTest
@testable import WardenPasskey

final class CBORTests: XCTestCase {
    private func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    // MARK: RFC 8949 Appendix A reference vectors

    func testUnsignedIntegerVectors() {
        XCTAssertEqual(hex(CBOREncoder.encode(.unsigned(0))), "00")
        XCTAssertEqual(hex(CBOREncoder.encode(.unsigned(10))), "0a")
        XCTAssertEqual(hex(CBOREncoder.encode(.unsigned(23))), "17")
        XCTAssertEqual(hex(CBOREncoder.encode(.unsigned(24))), "1818")
        XCTAssertEqual(hex(CBOREncoder.encode(.unsigned(100))), "1864")
        XCTAssertEqual(hex(CBOREncoder.encode(.unsigned(1000))), "1903e8")
        XCTAssertEqual(hex(CBOREncoder.encode(.unsigned(1_000_000))), "1a000f4240")
        XCTAssertEqual(hex(CBOREncoder.encode(.unsigned(1_000_000_000_000))), "1b000000e8d4a51000")
    }

    func testNegativeIntegerVectors() {
        // -7 (ES256) → major type 1, argument 6.
        XCTAssertEqual(hex(CBOREncoder.encode(.int(-7))), "26")
        XCTAssertEqual(hex(CBOREncoder.encode(.int(-1))), "20")
        XCTAssertEqual(hex(CBOREncoder.encode(.int(-100))), "3863")
        XCTAssertEqual(hex(CBOREncoder.encode(.int(-1000))), "3903e7")
    }

    func testStringAndArrayVectors() {
        XCTAssertEqual(hex(CBOREncoder.encode(.byteString(Data([1, 2, 3, 4])))), "4401020304")
        XCTAssertEqual(hex(CBOREncoder.encode(.byteString(Data()))), "40")
        XCTAssertEqual(hex(CBOREncoder.encode(.textString("a"))), "6161")
        XCTAssertEqual(hex(CBOREncoder.encode(.textString("IETF"))), "6449455446")
        XCTAssertEqual(hex(CBOREncoder.encode(.textString(""))), "60")
        XCTAssertEqual(
            hex(CBOREncoder.encode(.array([.int(1), .int(2), .int(3)]))),
            "83010203"
        )
    }

    func testMapReferenceVector() {
        // RFC 8949: {1: 2, 3: 4} → a201020304.
        let map = CBORValue.map([.init(.int(1), .int(2)), .init(.int(3), .int(4))])
        XCTAssertEqual(hex(CBOREncoder.encode(map)), "a201020304")
    }

    // MARK: CTAP2 canonical map ordering

    func testMapKeysEmitInCanonicalOrderRegardlessOfInsertion() {
        // Insert 3 before 1; canonical output still sorts 1 before 3.
        let map = CBORValue.map([.init(.int(3), .int(4)), .init(.int(1), .int(2))])
        XCTAssertEqual(hex(CBOREncoder.encode(map)), "a201020304")
    }

    func testMapCanonicalOrderingIsLengthFirst() {
        // Key 10 encodes to one byte (0a); key 100 to two bytes (1864).
        // Length-first ordering puts 10 before 100 even inserted the other way.
        let map = CBORValue.map([.init(.int(100), .int(0)), .init(.int(10), .int(1))])
        // a2 | key 10 (0a) value 1 (01) | key 100 (1864) value 0 (00)
        XCTAssertEqual(hex(CBOREncoder.encode(map)), "a20a01186400")
    }

    func testMapCanonicalOrderingMixedIntAndNegativeKeys() {
        // COSE key label order: 1, 3, -1, -2, -3 → bytes 01, 03, 20, 21, 22.
        // Insert them shuffled and confirm the canonical sort.
        let map = CBORValue.map([
            .init(.int(-3), .int(0)),
            .init(.int(1), .int(0)),
            .init(.int(-1), .int(0)),
            .init(.int(3), .int(0)),
            .init(.int(-2), .int(0)),
        ])
        let bytes = [UInt8](CBOREncoder.encode(map))
        // Head a5, then the five keys in order 01, 03, 20, 21, 22 each followed
        // by value 00.
        XCTAssertEqual(bytes, [0xa5, 0x01, 0x00, 0x03, 0x00, 0x20, 0x00, 0x21, 0x00, 0x22, 0x00])
    }

    // MARK: Decoder round-trips

    func testDecodeRoundTrips() throws {
        let values: [CBORValue] = [
            .unsigned(0), .unsigned(24), .unsigned(1_000_000),
            .int(-7), .int(-1000),
            .byteString(Data([9, 8, 7])), .textString("passkey"),
            .array([.int(1), .textString("x"), .byteString(Data([0]))]),
            .map([.init(.int(1), .int(2)), .init(.textString("k"), .array([.int(3)]))]),
        ]
        for value in values {
            let encoded = CBOREncoder.encode(value)
            XCTAssertEqual(try CBORDecoder.decode(encoded), value)
        }
    }

    func testDecodeRejectsTruncatedInput() {
        XCTAssertThrowsError(try CBORDecoder.decode(Data([0x44, 0x01, 0x02]))) { error in
            XCTAssertEqual(error as? CBORError, .truncated)
        }
    }

    func testDecodeRejectsTrailingBytes() {
        XCTAssertThrowsError(try CBORDecoder.decode(Data([0x00, 0x00]))) { error in
            XCTAssertEqual(error as? CBORError, .trailingData(count: 1))
        }
    }

    func testDecodeRejectsIndefiniteLength() {
        // 0x5F = indefinite-length byte string — not canonical, must be refused.
        XCTAssertThrowsError(try CBORDecoder.decode(Data([0x5F]))) { error in
            XCTAssertEqual(error as? CBORError, .unsupported("additional information 31"))
        }
    }

    // MARK: Hostile input

    /// Nesting must be rejected rather than recursed into. The input here is
    /// relying-party-supplied once assertion/attestation parsing goes through
    /// this decoder, and a stack overflow is uncatchable — reaching the
    /// assertion is most of what this proves.
    func testDeeplyNestedInputIsRejected() {
        for depth in [CBORDecoder.maxDepth + 1, 5_000] {
            var bytes = [UInt8](repeating: 0x81, count: depth) // array-of-1, nested
            bytes.append(0x00)                                 // integer leaf
            XCTAssertThrowsError(try CBORDecoder.decode(Data(bytes)), "depth \(depth) must throw") { error in
                XCTAssertEqual(
                    error as? CBORError,
                    .unsupported("nesting deeper than \(CBORDecoder.maxDepth) levels")
                )
            }
        }
    }

    /// A declared element count far beyond the remaining bytes must be refused
    /// before it is used to size an allocation: `0x9A 7F FF FF FF` is a 5-byte
    /// input claiming 2,147,483,647 array elements.
    func testOversizedDeclaredCountDoesNotPreallocate() {
        XCTAssertThrowsError(try CBORDecoder.decode(Data([0x9A, 0x7F, 0xFF, 0xFF, 0xFF]))) { error in
            XCTAssertEqual(error as? CBORError, .truncated)
        }
        // Map form: 0xBA is major type 5 with a 4-byte argument.
        XCTAssertThrowsError(try CBORDecoder.decode(Data([0xBA, 0x7F, 0xFF, 0xFF, 0xFF]))) { error in
            XCTAssertEqual(error as? CBORError, .truncated)
        }
    }

    /// The caps must not reject the shapes WebAuthn actually uses.
    func testRealisticNestingStillDecodes() {
        // {1: {2: [3, 4]}} — three levels, well inside the budget.
        let bytes: [UInt8] = [0xA1, 0x01, 0xA1, 0x02, 0x82, 0x03, 0x04]
        XCTAssertNoThrow(try CBORDecoder.decode(Data(bytes)))
    }
}
