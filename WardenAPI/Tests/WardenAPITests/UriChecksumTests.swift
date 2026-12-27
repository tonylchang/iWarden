import Foundation
import WardenCrypto
import XCTest
@testable import WardenAPI

final class UriChecksumTests: XCTestCase {
    func testUriChecksumsMatchIndependentSha256Vectors() throws {
        let key = try SymmetricCryptoKey.generate()
        let vectors = [
            ("https://example.test/login", "c5BbtAfsH99Uli1wQKGKCWswbG4gBySJ6ko0l6bA22w="),
            ("https://example.test/login?x=1", "MJwutBVXEWu//jMiZe+ovBdCDCY8+GEUxNAJVk6RK+0="),
            ("https://例子.test/登录", "LSuY8LTffCDsBaYd+lQmXz7b7fKGZserQ9SDNJxXl8k="),
        ]
        for (address, checksum) in vectors {
            let write = try CipherWriteRequest.UriWrite.encrypting(address, match: 3, using: key)
            XCTAssertEqual(try key.decryptUTF8(EncString(parsing: XCTUnwrap(write.uri))), address)
            XCTAssertEqual(try key.decryptUTF8(EncString(parsing: XCTUnwrap(write.uriChecksum))), checksum)
            XCTAssertEqual(write.match, 3)
            let read = try JSONDecoder().decode(Cipher.Uri.self, from: JSONEncoder().encode(write))
            XCTAssertEqual(read.uriChecksum, write.uriChecksum)
        }
    }
}
