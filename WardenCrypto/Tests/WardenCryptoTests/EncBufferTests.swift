import Foundation
import XCTest
@testable import WardenCrypto

/// The binary EncArrayBuffer form used by attachments (and Send files).
final class EncBufferTests: XCTestCase {
    private func makeKey() throws -> SymmetricCryptoKey {
        try SymmetricCryptoKey(keyMaterial: Data(repeating: 0xA5, count: 64))
    }

    func testEncryptBufferRoundTrip() throws {
        let key = try makeKey()
        let plaintext = Data("attachment content — not very secret".utf8)

        let buffer = try key.encrypt(plaintext).bufferRepresentation
        let decrypted = try key.decrypt(EncString(parsingBuffer: buffer))
        XCTAssertEqual(decrypted, plaintext)
    }

    func testBufferLayoutMatchesBitwarden() throws {
        // [2][16-byte IV][32-byte MAC][ciphertext], MAC over IV‖ciphertext —
        // the same segments as the text form, binary-packed.
        let key = try makeKey()
        let encString = try key.encrypt(Data("layout".utf8))
        guard case let .aesCbc256Hmac(iv, ciphertext, mac) = encString else {
            return XCTFail("expected a type-2 EncString")
        }

        let buffer = try encString.bufferRepresentation
        XCTAssertEqual(buffer.count, 1 + 16 + 32 + ciphertext.count)
        XCTAssertEqual(buffer.first, 2)
        XCTAssertEqual(buffer.subdata(in: 1..<17), iv)
        XCTAssertEqual(buffer.subdata(in: 17..<49), mac)
        XCTAssertEqual(buffer.subdata(in: 49..<buffer.count), ciphertext)
    }

    func testParsedBufferEqualsTextForm() throws {
        // The buffer and "2.iv|ct|mac" forms of one payload parse identically.
        let key = try makeKey()
        let encString = try key.encrypt(Data("same payload".utf8))
        XCTAssertEqual(
            try EncString(parsingBuffer: encString.bufferRepresentation),
            try EncString(parsing: encString.serialized)
        )
    }

    func testTamperedBufferFailsMac() throws {
        let key = try makeKey()
        var buffer = try key.encrypt(Data("integrity matters".utf8)).bufferRepresentation
        buffer[buffer.count - 1] ^= 0x01 // flip one ciphertext bit

        XCTAssertThrowsError(try key.decrypt(EncString(parsingBuffer: buffer))) { error in
            guard case CryptoError.macValidationFailed = error else {
                return XCTFail("expected macValidationFailed, got \(error)")
            }
        }
    }

    func testBufferSliceParsesWithOriginalIndices() throws {
        // Data slices keep parent indices; parsing must not assume base 0.
        let key = try makeKey()
        let buffer = try key.encrypt(Data("sliced".utf8)).bufferRepresentation
        var padded = Data([0xFF, 0xFF, 0xFF, 0xFF])
        padded.append(buffer)
        let slice = padded.dropFirst(4)

        XCTAssertEqual(try key.decrypt(EncString(parsingBuffer: slice)), Data("sliced".utf8))
    }

    func testTruncatedAndEmptyBuffersAreRejected() throws {
        XCTAssertThrowsError(try EncString(parsingBuffer: Data()))
        XCTAssertThrowsError(try EncString(parsingBuffer: Data([2]))) // header only
        XCTAssertThrowsError(try EncString(parsingBuffer: Data(repeating: 2, count: 49))) // no ciphertext
        XCTAssertThrowsError(try EncString(parsingBuffer: Data([0] + Array(repeating: 0, count: 16)))) // type 0, no ct
    }

    func testUnknownBufferTypeIsRejected() {
        XCTAssertThrowsError(try EncString(parsingBuffer: Data([9] + Array(repeating: 0, count: 64))))
    }

    func testLegacyType0BufferParses() throws {
        // Legacy unauthenticated form: [0][iv][ct]. Parsed; decryption is
        // then governed by the existing key-type rules (a MAC-carrying key
        // refuses it).
        var buffer = Data([0])
        buffer.append(Data(repeating: 1, count: 16))
        buffer.append(Data(repeating: 2, count: 32))
        let parsed = try EncString(parsingBuffer: buffer)
        guard case let .aesCbc256(iv, ciphertext) = parsed else {
            return XCTFail("expected a type-0 EncString")
        }
        XCTAssertEqual(iv, Data(repeating: 1, count: 16))
        XCTAssertEqual(ciphertext, Data(repeating: 2, count: 32))

        XCTAssertThrowsError(try makeKey().decrypt(parsed)) { error in
            guard case CryptoError.keyTypeMismatch = error else {
                return XCTFail("expected keyTypeMismatch, got \(error)")
            }
        }
    }

    func testRsaEncStringHasNoBufferForm() throws {
        let rsa = EncString.rsa2048OaepSha1(ciphertext: Data(repeating: 3, count: 256))
        XCTAssertThrowsError(try rsa.bufferRepresentation)
    }
}
