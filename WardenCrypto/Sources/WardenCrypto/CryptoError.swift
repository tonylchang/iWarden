/// Errors thrown by WardenCrypto operations.
///
/// Cases carry no secret material, so they are safe to log.
public enum CryptoError: Error, Equatable, Sendable {
    /// The serialized EncString could not be parsed.
    case invalidEncString(reason: String)
    /// Key material had an unexpected length.
    case invalidKeyLength(actual: Int)
    /// The key's shape (authenticated or not) does not match the EncString type.
    case keyTypeMismatch
    /// The message authentication code did not validate; the payload is corrupt or forged.
    case macValidationFailed
    case encryptionFailed
    case decryptionFailed
    case keyDerivationFailed
    case randomGenerationFailed
    /// KDF parameters were out of the accepted range.
    case invalidKdfParameters(reason: String)
    /// Password generator options were contradictory or out of range.
    case invalidGeneratorOptions(reason: String)
    /// The operation is part of the Bitwarden format but not implemented yet.
    case unsupportedOperation(String)
    /// The RSA private key blob could not be parsed or imported.
    case invalidRsaKey(reason: String)
    /// An OpenSSH key blob could not be parsed, or its algorithm is unsupported.
    case invalidSshKey(reason: String)
}
