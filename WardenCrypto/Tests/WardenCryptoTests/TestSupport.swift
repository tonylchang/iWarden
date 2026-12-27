import Foundation
import WardenCrypto
import XCTest

extension Data {
    /// Strict hex decoding for embedded test vectors.
    init(hex: String) {
        precondition(hex.count.isMultiple(of: 2), "hex string must have even length")
        var bytes = [UInt8]()
        bytes.reserveCapacity(hex.count / 2)
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else {
                preconditionFailure("invalid hex in test vector")
            }
            bytes.append(byte)
            index = next
        }
        self.init(bytes)
    }
}

func assertThrowsCryptoError<T>(
    _ expected: CryptoError,
    _ expression: @autoclosure () throws -> T,
    file: StaticString = #filePath,
    line: UInt = #line
) {
    XCTAssertThrowsError(try expression(), file: file, line: line) { error in
        XCTAssertEqual(error as? CryptoError, expected, file: file, line: line)
    }
}

/// Vectors produced by `scripts/generate_test_vectors.py`, computed with
/// Python hashlib/hmac and the openssl CLI — independent of the Swift code
/// under test. Re-running the script must reproduce these values.
enum TestVectors {
    // NIST SP 800-38A F.2.5 CBC-AES256.Encrypt, block 1, PKCS#7-padded.
    static let nistKey = Data(hex: "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    static let nistIv = Data(hex: "000102030405060708090a0b0c0d0e0f")
    static let nistPlaintext = Data(hex: "6bc1bee22e409f96e93d7e117393172a")
    static let nistCiphertextPkcs7 = Data(hex: "f58c4c04d6e5f1ba779eabfb5f7bfbd6485a5c81519cf378fa36d42b8547edc0")

    // RFC 7914 section 11: PBKDF2-HMAC-SHA-256.
    static let rfc7914Vector1 = Data(hex: "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783")
    static let rfc7914Vector2 = Data(hex: "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d")

    // Bitwarden-shaped account scenario.
    static let email = "user@example.com"
    static let password = "correct horse battery staple"
    static let iterations: UInt32 = 600_000
    static let masterKey = Data(hex: "55dc4a94e4881ffd792d6cb4173d7145756cd95ddc9b2310bb0fc931123c8248")
    static let serverAuthorizationHash = "nfEypS52oCiXbQyehOT45BcIhAJYN/5ltdzSYVXHaWg="
    static let localAuthorizationHash = "s1PFzE2Xr/Pxi0GUuUB5zdNHWuSl4MPFDH0R+lKnizU="
    static let stretchedEncKey = Data(hex: "93ded3e35b9346cf64c4bdead65723856c45867ef3c3fb28696269fc2444394b")
    static let stretchedMacKey = Data(hex: "29eaff41674c0bbb38f09f8fde3c77000e040ecc0e109479039c69b65acba1b7")
    static let userKey = Data(hex: "9ff89ba9f9ecf57ba2c4a18f86846b8d25b6b303e8d0ded59a494d3406e405c674be1f86284d64a6a0e9b91e0341667d786745686f54183140a18bb0eba55de6")
    static let protectedUserKey = "2.mUGuC8LkPM2oW41j8vpAhg==|bk1xJDpH8txb5V9rlYdqf3/xWsGz+KQNGs9+0prRbLFIKwRkV0g+zx2ZeGhROAuCA6Xo1d/gGXTEw6CgNQ784eEJVs1HgOYk4HX4INBC4K4=|9xcrb7R8yIrix8IssDJ6rdSu2Y0sqZ+vpJmPFAdErH0="
    static let legacyProtectedUserKey = "0.IFZdpQlo1QU0sNozsx/1Yw==|lFSHMk7VsV1kWmNsDzmKnNd7hpTJu6v8tPGGTxmBcyG4eYRgiFvqS7o4GY2+U5FdSTR/iGV4X23LO2jITT4dQAcSPHCdxO5oEaEH8XUI88w="
    // Argon2id variant of the same account (iterations 3, memory 1 MiB,
    // parallelism 4; salt = SHA-256 of the email), from argon2-cffi.
    static let argon2MasterKey = Data(hex: "3b219ec26bb0a9888588474a4e2449e80164073abc7f28dd1bd6a88b3b4ac925")
    static let argon2ServerAuthorizationHash = "NH9OqMFAFDyabu9oAOn90ONLYZj9DYiY4exMsOCTmj8="
    static let argon2ProtectedUserKey = "2.bFKNbby+dy+FZLW8jbm+PA==|qhvQ9HUn4EFSpT1AQhEXJZhP4sVXdvE3WuUbfg4rjJ+kVUvC/zrqDUVznSiflBJ0YklqhQWCL+YYYbSnx1BKIqPiAa2FHe1hdLoC+wrZw1c=|9iLyQYO6pAK45UzxSk4oXUSoRnTOz6L5tPumuCT4u9s="
    static let vaultItemPlaintext = "The quick brown fox jumps over the lazy dog."
    static let vaultItem = "2.rxxrso2vJU9JXDwTOXXr6w==|NnllZzIBqT8BZ4ttzMex3nMeDIgKid3oZjXxQatGpWrGYbw4J1g2fBX9QCKhqYxU|crzsQIin6wUJuuGkAwpA/i3MR3FH5AXPKby2PepioGs="
}
