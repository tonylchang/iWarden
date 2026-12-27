import Foundation
import WardenCrypto
import XCTest

final class ConstantTimeTests: XCTestCase {
    func testEqualInputs() {
        XCTAssertTrue(constantTimeEquals([0x00, 0xFF, 0x7A], [0x00, 0xFF, 0x7A]))
    }

    func testUnequalInputs() {
        XCTAssertFalse(constantTimeEquals([0x00, 0xFF, 0x7A], [0x00, 0xFF, 0x7B]))
    }

    func testFirstByteDiffers() {
        XCTAssertFalse(constantTimeEquals([0x01, 0xFF, 0x7A], [0x00, 0xFF, 0x7A]))
    }

    func testLengthMismatch() {
        XCTAssertFalse(constantTimeEquals([0x00, 0xFF], [0x00, 0xFF, 0x7A]))
    }

    func testEmptyInputs() {
        XCTAssertTrue(constantTimeEquals([UInt8](), [UInt8]()))
    }

    func testDataAndArrayInterop() {
        XCTAssertTrue(constantTimeEquals(Data([0x01, 0x02, 0x03]), [0x01, 0x02, 0x03]))
    }
}
