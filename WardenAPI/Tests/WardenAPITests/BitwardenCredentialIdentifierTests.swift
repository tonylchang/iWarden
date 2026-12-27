import Foundation
import XCTest
@testable import WardenAPI

final class BitwardenCredentialIdentifierTests: XCTestCase {
    func testOfficialUUIDAndPrefixedFormatsHaveIdenticalNetworkOrderBytes() {
        let expected = Data([0x08, 0xd7, 0x0b, 0x74, 0xe9, 0xf5, 0x45, 0x22, 0xa4, 0x25, 0xe5, 0xdc, 0xd4, 0x01, 0x07, 0xe7])
        XCTAssertEqual(BitwardenCredentialIdentifier.decode("08d70b74-e9f5-4522-a425-e5dcd40107e7"), expected)
        XCTAssertEqual(BitwardenCredentialIdentifier.decode("b64.CNcLdOn1RSKkJeXc1AEH5w"), expected)
        XCTAssertEqual(BitwardenCredentialIdentifier.encode(expected), "b64.CNcLdOn1RSKkJeXc1AEH5w")
    }

    func testOldNativeBareEncodingRemainsReadable() {
        XCTAssertEqual(BitwardenCredentialIdentifier.decode("AP-A"), Data([0, 255, 128]))
        XCTAssertEqual(BitwardenCredentialIdentifier.encode(Data([0, 255, 128])), "b64.AP-A")
    }

    func testMalformedAndOversizedIdentifiersFailWithoutNormalization() {
        for invalid in ["", "b64.", "b64.###", "b64.AB", "b64.AQ==", "b64.A", String(repeating: "a", count: 1401)] {
            XCTAssertNil(BitwardenCredentialIdentifier.decode(invalid))
        }
    }
}
