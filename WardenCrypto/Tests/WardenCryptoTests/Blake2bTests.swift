import Foundation
import XCTest
@testable import WardenCrypto

final class Blake2bTests: XCTestCase {
    /// Expected values from `scripts/generate_test_vectors.py` (Python
    /// hashlib); the "abc" vector also appears in RFC 7693 appendix A.
    private func assertHash(
        _ message: [UInt8],
        outputByteCount: Int,
        equals expectedHex: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertEqual(
            Data(Blake2b.hash(message, outputByteCount: outputByteCount)),
            Data(hex: expectedHex),
            file: file,
            line: line
        )
    }

    func testRfc7693AbcVector() {
        assertHash(
            [UInt8]("abc".utf8),
            outputByteCount: 64,
            equals: "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        )
    }

    func testEmptyInput() {
        assertHash(
            [],
            outputByteCount: 64,
            equals: "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        )
    }

    func testExactlyOneBlock() {
        assertHash(
            (0..<128).map { UInt8($0) },
            outputByteCount: 64,
            equals: "2319e3789c47e2daa5fe807f61bec2a1a6537fa03f19ff32e87eecbfd64b7e0e8ccff439ac333b040f19b0c4ddd11a61e24ac1fe0f10a039806c5dcc0da3d115"
        )
    }

    func testOneByteOverBlockBoundary() {
        assertHash(
            (0..<129).map { UInt8($0) },
            outputByteCount: 64,
            equals: "f59711d44a031d5f97a9413c065d1e614c417ede998590325f49bad2fd444d3e4418be19aec4e11449ac1a57207898bc57d76a1bcf3566292c20c683a5c4648f"
        )
    }

    func testTwoFullBlocks() {
        assertHash(
            (0..<256).map { UInt8($0) },
            outputByteCount: 64,
            equals: "1ecc896f34d3f9cac484c73f75f6a5fb58ee6784be41b35f46067b9c65c63a6794d3d744112c653f73dd7deb6666204c5a9bfa5b46081fc10fdbe7884fa5cbf8"
        )
    }

    func testVariableDigestLengths() {
        let message = [UInt8]("iWarden".utf8)
        assertHash(message, outputByteCount: 32, equals: "5cbff16065bd38a0fb7873c0c86bdabcfd10c1fc82b665b27c2f26364a0a6215")
        assertHash(message, outputByteCount: 28, equals: "92b6657f48b562abd291eb829a641c70511e0997d11fbcde8cabafd5")
        assertHash(message, outputByteCount: 1, equals: "59")
    }
}
