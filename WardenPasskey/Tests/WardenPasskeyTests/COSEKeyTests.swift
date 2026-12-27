import CryptoKit
import Foundation
import XCTest
@testable import WardenPasskey

final class COSEKeyTests: XCTestCase {
    func testEncodesFixedCoordinatesToKnownBytes() throws {
        // Fixed, arbitrary 32-byte coordinates for a known-answer test.
        let x = Data((0..<32).map { UInt8($0) })          // 00 01 02 … 1f
        let y = Data((0..<32).map { UInt8(0x80 + $0) })    // 80 81 82 … 9f

        let encoded = try COSEKey.es256(x: x, y: y)

        // Expected canonical COSE_Key:
        //   a5                          map(5)
        //     01 02                     kty: EC2
        //     03 26                     alg: ES256 (-7)
        //     20 01                     crv: P-256 (1)
        //     21 5820 <x>               x: bstr(32)
        //     22 5820 <y>               y: bstr(32)
        var expected = Data([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20])
        expected.append(x)
        expected.append(Data([0x22, 0x58, 0x20]))
        expected.append(y)

        XCTAssertEqual(encoded, expected)
    }

    func testEncodesCryptoKitPublicKeyAndDecodesBack() throws {
        let key = P256.Signing.PrivateKey()
        let encoded = try COSEKey.es256(publicKey: key.publicKey)

        let decoded = try CBORDecoder.decode(encoded)
        XCTAssertEqual(decoded[intKey: 1], .int(2))    // kty EC2
        XCTAssertEqual(decoded[intKey: 3], .int(-7))   // alg ES256
        XCTAssertEqual(decoded[intKey: -1], .int(1))   // crv P-256

        let raw = key.publicKey.rawRepresentation
        XCTAssertEqual(decoded[intKey: -2], .byteString(raw.prefix(32)))
        XCTAssertEqual(decoded[intKey: -3], .byteString(raw.suffix(32)))
    }

    func testRejectsWrongCoordinateLength() {
        XCTAssertThrowsError(try COSEKey.es256(x: Data(repeating: 0, count: 31),
                                               y: Data(repeating: 0, count: 32))) { error in
            XCTAssertEqual(error as? PasskeyError, .invalidCoordinateLength(actual: 31))
        }
    }

    // MARK: - Ed25519 (EdDSA)

    func testEdDSALayout() throws {
        let key = Curve25519.Signing.PrivateKey()
        let encoded = try COSEKey.edDSA(publicKey: key.publicKey)

        let decoded = try CBORDecoder.decode(encoded)
        XCTAssertEqual(decoded[intKey: 1], .int(1))    // kty OKP
        XCTAssertEqual(decoded[intKey: 3], .int(-8))   // alg EdDSA
        XCTAssertEqual(decoded[intKey: -1], .int(6))   // crv Ed25519
        XCTAssertEqual(decoded[intKey: -2], .byteString(key.publicKey.rawRepresentation))
        // OKP keys have no y coordinate.
        XCTAssertNil(decoded[intKey: -3])
    }

    func testEdDSARejectsWrongLength() {
        XCTAssertThrowsError(try COSEKey.edDSA(x: Data(repeating: 0, count: 31))) { error in
            XCTAssertEqual(error as? PasskeyError, .invalidCoordinateLength(actual: 31))
        }
    }
}
