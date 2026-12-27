import CryptoKit
import Foundation

/// Bitwarden Send key handling.
///
/// A Send is encrypted under a key derived from 16 bytes of url-key material:
/// the material rides in the share link's fragment (never sent to the
/// server), and the owner keeps a copy wrapped by the user key in the Send's
/// `key` field. Recipient and owner both derive the same 64-byte
/// encryption key from it via HKDF.
public enum SendKey {
    /// Fresh 16-byte url-key material from the system CSPRNG.
    public static func generateMaterial() throws -> Data {
        try Data(randomBytes: 16)
    }

    /// Derives the 64-byte Send encryption key (enc 32 + MAC 32):
    /// **HKDF-SHA-256 extract+expand** with salt `"bitwarden-send"` and info
    /// `"send"`.
    ///
    /// This is proven against the deployed web-vault client itself, not
    /// inferred: Vaultwarden's bundled web vault implements
    /// `makeSendKey(material)` as WebCrypto `HKDF` (salt + info = extract
    /// then expand) with exactly these parameters. A brief detour to
    /// expand-only (misdiagnosing a web-vault failure that turned out to be
    /// a Vaultwarden server/web-vault version mismatch around the new
    /// `send_access` token grant) was reverted here.
    public static func deriveKey(fromMaterial material: Data) throws -> SymmetricCryptoKey {
        guard material.count == 16 else {
            throw CryptoError.invalidKeyLength(actual: material.count)
        }
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: material),
            salt: Data("bitwarden-send".utf8),
            info: Data("send".utf8),
            outputByteCount: 64
        )
        var keyMaterial = derived.withUnsafeBytes { Data($0) }
        defer { keyMaterial.zeroize() }
        return try SymmetricCryptoKey(keyMaterial: keyMaterial)
    }

    /// The hash a password-protected Send uses, both when setting the
    /// password at creation and when a recipient proves it on access:
    /// base64(PBKDF2-HMAC-SHA-256(password, salt: url-key material, 100k)).
    /// The server only ever sees this hash, never the password.
    public static func passwordHash(_ password: String, material: Data) throws -> String {
        var derived = try Pbkdf2.deriveKey(
            password: Data(password.utf8),
            salt: material,
            iterations: 100_000,
            outputByteCount: 32
        )
        defer { derived.zeroize() }
        return derived.base64EncodedString()
    }
}
