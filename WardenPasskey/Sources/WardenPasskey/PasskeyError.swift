import Foundation

/// Errors thrown by WardenPasskey's WebAuthn building blocks.
///
/// Cases carry lengths and reasons but no secret material, so they are safe to
/// log.
public enum PasskeyError: Error, Equatable, Sendable {
    /// An EC coordinate (x or y) was not exactly 32 bytes.
    case invalidCoordinateLength(actual: Int)
    /// The AAGUID was not exactly 16 bytes.
    case invalidAAGUIDLength(actual: Int)
    /// The credential id was empty or longer than the 65535-byte field allows.
    case invalidCredentialIdLength(actual: Int)
    /// The PKCS#8 private key blob could not be parsed or imported by CryptoKit.
    case invalidPrivateKey(reason: String)
    /// A supplied input (base64url text, a hash length, …) was malformed.
    case invalidInput(reason: String)
    /// CryptoKit failed to produce a signature.
    case signingFailed(reason: String)
}
