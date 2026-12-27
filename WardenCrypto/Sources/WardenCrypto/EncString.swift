import Foundation

/// A Bitwarden `EncString`: the serialized form Bitwarden servers and clients
/// use for encrypted payloads, e.g. `2.<iv>|<ciphertext>|<mac>` with
/// base64-encoded segments and a numeric type header.
///
/// Parsing is strict about segment counts, base64 validity, and IV/MAC
/// lengths. Headerless legacy strings (predating the type prefix) are
/// accepted and re-serialize with their inferred type header, matching how
/// official clients canonicalize them.
public enum EncString: Equatable, Sendable {
    /// Type 0 — AES-256-CBC, unauthenticated. Legacy; still appears as the
    /// master-key-protected user key on old accounts.
    case aesCbc256(iv: Data, ciphertext: Data)
    /// Type 1 — AES-128-CBC + HMAC-SHA-256. Legacy; parsed for
    /// compatibility, decryption unsupported (matches Bitwarden's SDK).
    case aesCbc128Hmac(iv: Data, ciphertext: Data, mac: Data)
    /// Type 2 — AES-256-CBC + HMAC-SHA-256 (encrypt-then-MAC). The standard
    /// symmetric format for all current vault data.
    case aesCbc256Hmac(iv: Data, ciphertext: Data, mac: Data)
    /// Type 3 — RSA-2048-OAEP-SHA-256.
    case rsa2048OaepSha256(ciphertext: Data)
    /// Type 4 — RSA-2048-OAEP-SHA-1. Used for organization key sharing.
    case rsa2048OaepSha1(ciphertext: Data)
    /// Type 5 — RSA-2048-OAEP-SHA-256 + HMAC. Deprecated by Bitwarden.
    case rsa2048OaepSha256Hmac(ciphertext: Data, mac: Data)
    /// Type 6 — RSA-2048-OAEP-SHA-1 + HMAC. Deprecated by Bitwarden.
    case rsa2048OaepSha1Hmac(ciphertext: Data, mac: Data)

    public init(parsing serialized: String) throws {
        guard !serialized.isEmpty else {
            throw CryptoError.invalidEncString(reason: "empty string")
        }
        let headerParts = serialized.split(separator: ".", maxSplits: 1, omittingEmptySubsequences: false)
        if headerParts.count == 2, let type = UInt8(headerParts[0]) {
            let segments = headerParts[1].split(separator: "|", omittingEmptySubsequences: false)
            try self.init(type: type, segments: segments)
        } else {
            // Headerless legacy form: three segments is AES-128 + HMAC,
            // two is unauthenticated AES-256.
            let segments = serialized.split(separator: "|", omittingEmptySubsequences: false)
            switch segments.count {
            case 3: try self.init(type: 1, segments: segments)
            case 2: try self.init(type: 0, segments: segments)
            default: throw CryptoError.invalidEncString(reason: "unrecognized format")
            }
        }
    }

    private init(type: UInt8, segments: [Substring]) throws {
        func segment(_ index: Int) throws -> Data {
            guard let decoded = Data(base64Encoded: String(segments[index])), !decoded.isEmpty else {
                throw CryptoError.invalidEncString(reason: "segment \(index) is not valid non-empty base64")
            }
            return decoded
        }
        func iv(_ index: Int) throws -> Data {
            let decoded = try segment(index)
            guard decoded.count == 16 else {
                throw CryptoError.invalidEncString(reason: "IV must be 16 bytes")
            }
            return decoded
        }
        func mac(_ index: Int) throws -> Data {
            let decoded = try segment(index)
            guard decoded.count == 32 else {
                throw CryptoError.invalidEncString(reason: "MAC must be 32 bytes")
            }
            return decoded
        }

        switch (type, segments.count) {
        case (0, 2):
            self = .aesCbc256(iv: try iv(0), ciphertext: try segment(1))
        case (1, 3):
            self = .aesCbc128Hmac(iv: try iv(0), ciphertext: try segment(1), mac: try mac(2))
        case (2, 3):
            self = .aesCbc256Hmac(iv: try iv(0), ciphertext: try segment(1), mac: try mac(2))
        case (3, 1):
            self = .rsa2048OaepSha256(ciphertext: try segment(0))
        case (4, 1):
            self = .rsa2048OaepSha1(ciphertext: try segment(0))
        case (5, 2):
            self = .rsa2048OaepSha256Hmac(ciphertext: try segment(0), mac: try mac(1))
        case (6, 2):
            self = .rsa2048OaepSha1Hmac(ciphertext: try segment(0), mac: try mac(1))
        case (0...6, _):
            throw CryptoError.invalidEncString(reason: "wrong segment count for type \(type)")
        default:
            throw CryptoError.invalidEncString(reason: "unknown type \(type)")
        }
    }

    /// The canonical wire form, byte-for-byte compatible with official clients.
    public var serialized: String {
        switch self {
        case let .aesCbc256(iv, ciphertext):
            return "0.\(iv.base64EncodedString())|\(ciphertext.base64EncodedString())"
        case let .aesCbc128Hmac(iv, ciphertext, mac):
            return "1.\(iv.base64EncodedString())|\(ciphertext.base64EncodedString())|\(mac.base64EncodedString())"
        case let .aesCbc256Hmac(iv, ciphertext, mac):
            return "2.\(iv.base64EncodedString())|\(ciphertext.base64EncodedString())|\(mac.base64EncodedString())"
        case let .rsa2048OaepSha256(ciphertext):
            return "3.\(ciphertext.base64EncodedString())"
        case let .rsa2048OaepSha1(ciphertext):
            return "4.\(ciphertext.base64EncodedString())"
        case let .rsa2048OaepSha256Hmac(ciphertext, mac):
            return "5.\(ciphertext.base64EncodedString())|\(mac.base64EncodedString())"
        case let .rsa2048OaepSha1Hmac(ciphertext, mac):
            return "6.\(ciphertext.base64EncodedString())|\(mac.base64EncodedString())"
        }
    }
}
