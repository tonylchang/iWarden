import Foundation
import XCTest
@testable import WardenSecurity

final class PinKeyWrapperTests: XCTestCase {
    private let userKey = Data((0..<64).map { UInt8($0) })

    func testWrapUnwrapRoundTrip() throws {
        let wrapped = try PinKeyWrapper.wrap(userKeyMaterial: userKey, pin: "482913")
        XCTAssertEqual(try PinKeyWrapper.unwrap(wrapped, pin: "482913"), userKey)
    }

    func testWrongPinFails() throws {
        let wrapped = try PinKeyWrapper.wrap(userKeyMaterial: userKey, pin: "482913")
        XCTAssertThrowsError(try PinKeyWrapper.unwrap(wrapped, pin: "482914")) { error in
            XCTAssertEqual(error as? WardenSecurityError, .invalidPin)
        }
    }

    func testTamperedBlobFails() throws {
        let wrapped = try PinKeyWrapper.wrap(userKeyMaterial: userKey, pin: "482913")
        var tampered = wrapped.sealedBox
        tampered[tampered.count - 1] ^= 0x01
        let corrupted = PinKeyWrapper.WrappedKey(
            salt: wrapped.salt,
            iterations: wrapped.iterations,
            memoryKiB: wrapped.memoryKiB,
            parallelism: wrapped.parallelism,
            sealedBox: tampered
        )
        XCTAssertThrowsError(try PinKeyWrapper.unwrap(corrupted, pin: "482913")) { error in
            XCTAssertEqual(error as? WardenSecurityError, .invalidPin)
        }
    }

    func testFreshSaltPerWrap() throws {
        let first = try PinKeyWrapper.wrap(userKeyMaterial: userKey, pin: "482913")
        let second = try PinKeyWrapper.wrap(userKeyMaterial: userKey, pin: "482913")
        XCTAssertNotEqual(first.salt, second.salt)
        XCTAssertNotEqual(first.sealedBox, second.sealedBox)
    }

    func testMemoryHardParametersRecorded() throws {
        let wrapped = try PinKeyWrapper.wrap(userKeyMaterial: userKey, pin: "482913")
        XCTAssertEqual(wrapped.iterations, 3)
        XCTAssertEqual(wrapped.memoryKiB, 32 * 1024)
        XCTAssertEqual(wrapped.parallelism, 4)
        XCTAssertEqual(wrapped.salt.count, 16)
    }

    func testMalformedKdfParametersAreCorruptionRatherThanFailedGuesses() {
        for (salt, memory) in [(Data(), UInt32(16 * 1024)), (Data(repeating: 0, count: 16), UInt32(0))] {
            let wrapped = PinKeyWrapper.WrappedKey(salt: salt, iterations: 3, memoryKiB: memory,
                parallelism: 4, sealedBox: Data(repeating: 0, count: 28))
            XCTAssertThrowsError(try PinKeyWrapper.unwrap(wrapped, pin: "482913")) { error in
                XCTAssertEqual(error as? WardenSecurityError, .corruptWrappedKey)
            }
        }
    }

    func testEmptyPinRejected() {
        XCTAssertThrowsError(try PinKeyWrapper.wrap(userKeyMaterial: userKey, pin: "")) { error in
            XCTAssertEqual(error as? WardenSecurityError, .invalidPin)
        }
    }

    func testCodableRoundTrip() throws {
        let wrapped = try PinKeyWrapper.wrap(userKeyMaterial: userKey, pin: "482913")
        let encoded = try JSONEncoder().encode(wrapped)
        let decoded = try JSONDecoder().decode(PinKeyWrapper.WrappedKey.self, from: encoded)
        XCTAssertEqual(decoded, wrapped)
        XCTAssertEqual(try PinKeyWrapper.unwrap(decoded, pin: "482913"), userKey)
    }
}
