import Foundation

/// Base64url (RFC 4648 §5, unpadded) — the encoding WebAuthn and Bitwarden use
/// for credential ids, key values, and user handles.
extension Data {
    /// Encodes to unpadded base64url.
    public var base64URLEncodedString: String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Decodes unpadded (or padded) base64url, restoring the standard alphabet
    /// and any missing `=` padding. Throws ``PasskeyError/invalidInput(reason:)``
    /// on malformed input.
    public init(base64URLEncoded string: String) throws {
        var s = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = s.count % 4
        if remainder > 0 { s += String(repeating: "=", count: 4 - remainder) }
        guard let data = Data(base64Encoded: s) else {
            throw PasskeyError.invalidInput(reason: "not valid base64url")
        }
        self = data
    }
}
