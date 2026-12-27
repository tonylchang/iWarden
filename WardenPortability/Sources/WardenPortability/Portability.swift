import Foundation

/// Reads a file's bytes into the format-agnostic ``PortableVault``.
public protocol VaultImporter {
    func parse(_ data: Data) throws -> PortableVault
}

/// Serializes a ``PortableVault`` into a format's file bytes.
public protocol VaultExporter {
    func serialize(_ vault: PortableVault) throws -> Data
}

/// Typed failures from parsing or serialization. Parsers must throw one of
/// these rather than trap on hostile input; messages describe the *reason*,
/// never leak field values.
public enum PortabilityError: Error, Equatable {
    /// The input could not be parsed into the expected structure.
    case malformedData(String)
    /// The input exceeded a defensive size cap.
    case inputTooLarge(bytes: Int)
    /// The chosen format cannot represent the requested operation.
    case unsupportedFormat(String)
    /// Producing the output bytes failed (e.g. JSON encoding).
    case serializationFailed(String)
    /// A field could not be encrypted for an encrypted export.
    case encryptionFailed(String)
    /// A present encrypted field or content key could not be recovered. Export
    /// must stop rather than manufacture an incomplete successful backup.
    case decryptionFailed
}
