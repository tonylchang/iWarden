import Foundation

/// The file formats iWarden can read and/or write. A `PortableFormat` selects
/// which ``VaultImporter``/``VaultExporter`` implementation to use and carries
/// the metadata the UI needs (name, extensions, supported direction).
///
/// Only Bitwarden's own formats round-trip both ways; the foreign formats are
/// import sources. Importers/exporters for individual cases arrive in later
/// PRs — this enum only enumerates and describes them.
public enum PortableFormat: CaseIterable, Sendable {
    case bitwardenJSON
    case bitwardenEncryptedJSON
    case bitwardenCSV
    case lastpassCSV
    case applePasswordsCSV
    case onePasswordCSV
    case onePassword1pux
    case icloudKeychainCSV

    /// Whether a format can be read, written, or both.
    public enum Direction: Sendable, Equatable {
        case importOnly
        case exportOnly
        case both
    }

    /// Human-facing label for pickers.
    public var displayName: String {
        switch self {
        case .bitwardenJSON: "Bitwarden (.json)"
        case .bitwardenEncryptedJSON: "Bitwarden Encrypted (.json)"
        case .bitwardenCSV: "Bitwarden (.csv)"
        case .lastpassCSV: "LastPass (.csv)"
        case .applePasswordsCSV: "Apple Passwords (.csv)"
        case .onePasswordCSV: "1Password (.csv)"
        case .onePassword1pux: "1Password (.1pux)"
        case .icloudKeychainCSV: "iCloud Keychain (.csv)"
        }
    }

    /// Lowercased file extensions (without the leading dot) this format uses.
    public var fileExtensions: [String] {
        switch self {
        case .bitwardenJSON, .bitwardenEncryptedJSON: ["json"]
        case .bitwardenCSV, .lastpassCSV, .applePasswordsCSV, .onePasswordCSV, .icloudKeychainCSV: ["csv"]
        case .onePassword1pux: ["1pux"]
        }
    }

    /// Which directions this format supports.
    public var direction: Direction {
        switch self {
        case .bitwardenJSON, .bitwardenEncryptedJSON, .bitwardenCSV: .both
        case .lastpassCSV, .applePasswordsCSV, .onePasswordCSV, .onePassword1pux, .icloudKeychainCSV: .importOnly
        }
    }
}
