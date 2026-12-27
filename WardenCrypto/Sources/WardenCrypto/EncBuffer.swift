import Foundation

/// The binary serialization of an `EncString` — Bitwarden's `EncArrayBuffer`
/// format, used for attachment file contents (and Send files):
///
/// - type 0: `[0][16-byte IV][ciphertext]` (legacy, unauthenticated)
/// - type 1: `[1][16-byte IV][32-byte MAC][ciphertext]` (legacy AES-128)
/// - type 2: `[2][16-byte IV][32-byte MAC][ciphertext]` (current)
///
/// The MAC covers IV‖ciphertext with the same encrypt-then-MAC scheme as the
/// text form, so parsing produces a regular ``EncString`` and the existing
/// key-type and MAC checks in ``SymmetricCryptoKey/decrypt(_:)`` apply
/// unchanged.
extension EncString {
    /// Parses a binary encrypted buffer. Only the symmetric types exist in
    /// this format; anything else is rejected.
    public init(parsingBuffer data: Data) throws {
        // Data slices keep their parent's indices; normalize to zero-based.
        let bytes = Data(data)
        guard let type = bytes.first else {
            throw CryptoError.invalidEncString(reason: "empty encrypted buffer")
        }
        switch type {
        case 0:
            guard bytes.count > 1 + 16 else {
                throw CryptoError.invalidEncString(reason: "type-0 buffer too short")
            }
            self = .aesCbc256(
                iv: bytes.subdata(in: 1..<17),
                ciphertext: bytes.subdata(in: 17..<bytes.count)
            )
        case 1, 2:
            guard bytes.count > 1 + 16 + 32 else {
                throw CryptoError.invalidEncString(reason: "type-\(type) buffer too short")
            }
            let iv = bytes.subdata(in: 1..<17)
            let mac = bytes.subdata(in: 17..<49)
            let ciphertext = bytes.subdata(in: 49..<bytes.count)
            self = type == 1
                ? .aesCbc128Hmac(iv: iv, ciphertext: ciphertext, mac: mac)
                : .aesCbc256Hmac(iv: iv, ciphertext: ciphertext, mac: mac)
        default:
            throw CryptoError.invalidEncString(reason: "unknown buffer type \(type)")
        }
    }

    /// The binary wire form, byte-for-byte compatible with official clients.
    /// Only symmetric payloads have one.
    public var bufferRepresentation: Data {
        get throws {
            switch self {
            case let .aesCbc256(iv, ciphertext):
                var buffer = Data([0])
                buffer.append(iv)
                buffer.append(ciphertext)
                return buffer
            case let .aesCbc128Hmac(iv, ciphertext, mac):
                var buffer = Data([1])
                buffer.append(iv)
                buffer.append(mac)
                buffer.append(ciphertext)
                return buffer
            case let .aesCbc256Hmac(iv, ciphertext, mac):
                var buffer = Data([2])
                buffer.append(iv)
                buffer.append(mac)
                buffer.append(ciphertext)
                return buffer
            case .rsa2048OaepSha256, .rsa2048OaepSha1, .rsa2048OaepSha256Hmac, .rsa2048OaepSha1Hmac:
                throw CryptoError.unsupportedOperation("RSA EncStrings have no buffer form")
            }
        }
    }
}
