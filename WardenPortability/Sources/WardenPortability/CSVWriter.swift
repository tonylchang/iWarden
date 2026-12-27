import Foundation

/// Serializes rows of fields to RFC 4180 CSV text.
///
/// A field is quoted when it contains a comma, double-quote, carriage return,
/// or line feed; embedded double-quotes are doubled (`"` → `""`). Output uses
/// `\r\n` line endings by default, as RFC 4180 specifies, but the terminator is
/// configurable so importers that expect bare `\n` can be served too.
public enum CSVWriter {
    /// The record terminator written between rows.
    public enum LineEnding: String, Sendable {
        case crlf = "\r\n"
        case lf = "\n"
    }

    /// Serializes `rows` to a CSV `String`.
    ///
    /// - Parameters:
    ///   - rows: The records to write; each inner array is one row of fields.
    ///   - lineEnding: The terminator between records. Defaults to ``LineEnding/crlf``.
    ///   - trailingNewline: Whether to emit a terminator after the final row.
    /// - Returns: The RFC 4180 CSV text.
    public static func writeString(
        _ rows: [[String]],
        lineEnding: LineEnding = .crlf,
        trailingNewline: Bool = false
    ) -> String {
        let terminator = lineEnding.rawValue
        var out = ""
        for (index, row) in rows.enumerated() {
            if index > 0 { out += terminator }
            for (col, field) in row.enumerated() {
                if col > 0 { out += "," }
                out += quoteIfNeeded(field)
            }
        }
        if trailingNewline, !rows.isEmpty { out += terminator }
        return out
    }

    /// Serializes `rows` to UTF-8 CSV `Data`.
    ///
    /// - SeeAlso: ``writeString(_:lineEnding:trailingNewline:)``.
    public static func writeData(
        _ rows: [[String]],
        lineEnding: LineEnding = .crlf,
        trailingNewline: Bool = false
    ) -> Data {
        Data(writeString(rows, lineEnding: lineEnding, trailingNewline: trailingNewline).utf8)
    }

    /// Returns `field` wrapped in quotes with internal quotes doubled, but only
    /// when RFC 4180 requires quoting.
    ///
    /// Deliberately *nothing* beyond RFC 4180. A field beginning with `=`, `+`,
    /// `-`, or `@` is evaluated as a formula by Excel and Numbers, and the
    /// usual mitigation is to prefix an apostrophe — but this is Bitwarden's
    /// interchange CSV, and its contract is defined by what other clients
    /// parse. They know nothing of that convention, so the apostrophe would
    /// arrive as part of the value: a password of `@x9!kQ2` imports elsewhere
    /// as `'@x9!kQ2` and silently locks the user out. `@` is in this app's own
    /// generator character set, so that is not a hypothetical.
    ///
    /// Export fidelity wins. Spreadsheet-formula risk is surfaced in the
    /// export confirmation instead (see `ExportView`), where the user can act
    /// on it, rather than paid for with silent corruption of everyone's
    /// migration.
    static func quoteIfNeeded(_ field: String) -> String {
        var needsQuoting = false
        for scalar in field.unicodeScalars {
            if scalar == "," || scalar == "\"" || scalar == "\n" || scalar == "\r" {
                needsQuoting = true
                break
            }
        }
        guard needsQuoting else { return field }
        let escaped = field.replacingOccurrences(of: "\"", with: "\"\"")
        return "\"\(escaped)\""
    }
}
