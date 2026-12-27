import Foundation

/// Bitwarden stores a passkey ID as a UUID or `b64.` plus unpadded base64url.
/// Bare base64url is accepted only for compatibility with earlier iWarden
/// writes. New records always use the interoperable, explicit prefix.
public enum BitwardenCredentialIdentifier {
    public static func encode(_ bytes: Data) -> String { "b64." + base64(bytes) }

    public static func decode(_ text: String) -> Data? {
        guard !text.isEmpty, text.utf8.count <= 1400 else { return nil }
        if let id = UUID(uuidString: text), id.uuidString.lowercased() == text.lowercased() {
            var bytes = id.uuid
            return withUnsafeBytes(of: &bytes) { Data($0) }
        }
        let value = text.hasPrefix("b64.") ? String(text.dropFirst(4)) : text
        guard !value.isEmpty, value.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0)
            || (48...57).contains($0) || $0 == 45 || $0 == 95 }) else { return nil }
        let standard = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard let data = Data(base64Encoded: standard + String(repeating: "=", count: (4 - standard.count % 4) % 4)),
              data.count <= 1023, base64(data) == value else { return nil }
        return data
    }

    private static func base64(_ bytes: Data) -> String {
        bytes.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
}
