import Foundation

/// Errors thrown by ``CSVReader`` and ``CSVWriter``.
///
/// Cases carry only structural detail (positions, sizes, limits), never field
/// contents, so they are safe to log.
public enum CSVError: Error, Equatable, Sendable {
    /// The input could not be decoded as UTF-8.
    case invalidEncoding
    /// A quoted field was opened but never closed before end of input.
    case unterminatedQuotedField(row: Int)
    /// A closing quote was followed by a character other than a delimiter,
    /// line ending, or end of input (malformed per RFC 4180).
    case unexpectedCharacterAfterQuote(row: Int, column: Int)
    /// The total input exceeded ``CSVLimits/maxInputBytes``.
    case inputTooLarge(bytes: Int, limit: Int)
    /// The parsed row count exceeded ``CSVLimits/maxRows``.
    case tooManyRows(limit: Int)
    /// A row's column count exceeded ``CSVLimits/maxColumns``.
    case tooManyColumns(row: Int, limit: Int)
    /// A single field's length exceeded ``CSVLimits/maxFieldLength``.
    case fieldTooLong(row: Int, column: Int, limit: Int)
    /// Header-keyed reading was requested but the input had no rows.
    case missingHeader
    /// A data row had more fields than the header declared columns.
    case rowWiderThanHeader(row: Int, headerColumns: Int, rowColumns: Int)
}

/// Defensive caps applied while parsing. All limits are inclusive maximums.
///
/// The defaults are generous enough for real password-manager exports yet
/// bounded so hostile input cannot exhaust memory.
public struct CSVLimits: Sendable, Equatable {
    /// Maximum number of UTF-8 bytes accepted for the whole input.
    public var maxInputBytes: Int
    /// Maximum number of rows (records) produced.
    public var maxRows: Int
    /// Maximum number of columns (fields) permitted in any single row.
    public var maxColumns: Int
    /// Maximum length, in Unicode scalars, of any single field.
    public var maxFieldLength: Int

    public init(
        maxInputBytes: Int = 64 * 1024 * 1024,
        maxRows: Int = 1_000_000,
        maxColumns: Int = 4_096,
        maxFieldLength: Int = 8 * 1024 * 1024
    ) {
        self.maxInputBytes = maxInputBytes
        self.maxRows = maxRows
        self.maxColumns = maxColumns
        self.maxFieldLength = maxFieldLength
    }

    /// The default limits.
    public static let `default` = CSVLimits()
}

/// A streaming RFC 4180 CSV parser producing rows of `String` fields.
///
/// Handles quoted fields, embedded commas and newlines inside quotes, escaped
/// double-quotes (`""`), and both `\n` and `\r\n` line endings. The parser is
/// total over all input: malformed or oversized input throws a typed
/// ``CSVError`` rather than crashing.
public enum CSVReader {
    /// Parses UTF-8 `Data` into rows of fields.
    ///
    /// - Parameters:
    ///   - data: The raw CSV bytes.
    ///   - limits: Defensive caps to enforce.
    /// - Returns: The parsed rows, each an array of field strings.
    /// - Throws: ``CSVError`` on malformed or oversized input.
    public static func parse(_ data: Data, limits: CSVLimits = .default) throws -> [[String]] {
        guard data.count <= limits.maxInputBytes else {
            throw CSVError.inputTooLarge(bytes: data.count, limit: limits.maxInputBytes)
        }
        guard let string = String(data: data, encoding: .utf8) else {
            throw CSVError.invalidEncoding
        }
        return try parse(string, limits: limits)
    }

    /// Parses a CSV `String` into rows of fields.
    ///
    /// - Parameters:
    ///   - string: The CSV text.
    ///   - limits: Defensive caps to enforce.
    /// - Returns: The parsed rows, each an array of field strings.
    /// - Throws: ``CSVError`` on malformed or oversized input.
    public static func parse(_ string: String, limits: CSVLimits = .default) throws -> [[String]] {
        // Fast reject on the byte budget before allocating scalar storage.
        if string.utf8.count > limits.maxInputBytes {
            throw CSVError.inputTooLarge(bytes: string.utf8.count, limit: limits.maxInputBytes)
        }

        var rows: [[String]] = []
        var row: [String] = []
        var field = String.UnicodeScalarView()
        var inQuotes = false

        let scalars = Array(string.unicodeScalars)
        var i = 0
        let count = scalars.count

        // 1-based positions used only for error reporting.
        func currentRowNumber() -> Int { rows.count + 1 }
        func currentColumnNumber() -> Int { row.count + 1 }

        func appendScalar(_ s: Unicode.Scalar) throws {
            if field.count >= limits.maxFieldLength {
                throw CSVError.fieldTooLong(
                    row: currentRowNumber(), column: currentColumnNumber(), limit: limits.maxFieldLength
                )
            }
            field.append(s)
        }

        func endField() throws {
            if row.count >= limits.maxColumns {
                throw CSVError.tooManyColumns(row: currentRowNumber(), limit: limits.maxColumns)
            }
            row.append(String(field))
            field = String.UnicodeScalarView()
        }

        func endRow() throws {
            try endField()
            if rows.count >= limits.maxRows {
                throw CSVError.tooManyRows(limit: limits.maxRows)
            }
            rows.append(row)
            row = []
        }

        let quote: Unicode.Scalar = "\""
        let comma: Unicode.Scalar = ","
        let lf: Unicode.Scalar = "\n"
        let cr: Unicode.Scalar = "\r"

        while i < count {
            let c = scalars[i]

            if inQuotes {
                if c == quote {
                    // Either an escaped quote ("") or the closing quote.
                    if i + 1 < count, scalars[i + 1] == quote {
                        try appendScalar(quote)
                        i += 2
                        continue
                    }
                    inQuotes = false
                    i += 1
                    // After a closing quote only a delimiter/newline/EOF is valid.
                    if i < count {
                        let next = scalars[i]
                        if next != comma, next != lf, next != cr {
                            throw CSVError.unexpectedCharacterAfterQuote(
                                row: currentRowNumber(), column: currentColumnNumber()
                            )
                        }
                    }
                    continue
                }
                try appendScalar(c)
                i += 1
                continue
            }

            // Not inside quotes.
            switch c {
            case quote:
                inQuotes = true
                i += 1
            case comma:
                try endField()
                i += 1
            case cr:
                // Treat CR, CRLF, and lone LF uniformly as a record terminator.
                try endRow()
                if i + 1 < count, scalars[i + 1] == lf {
                    i += 2
                } else {
                    i += 1
                }
            case lf:
                try endRow()
                i += 1
            default:
                try appendScalar(c)
                i += 1
            }
        }

        if inQuotes {
            throw CSVError.unterminatedQuotedField(row: currentRowNumber())
        }

        // Flush the final record. A file ending in a newline produces no extra
        // empty row; a file with trailing content does.
        if !field.isEmpty || !row.isEmpty {
            try endRow()
        }

        return rows
    }

    /// Parses CSV `Data` treating the first row as a header, producing one
    /// dictionary per data row keyed by column name.
    ///
    /// Duplicate header names keep the last occurrence's value. Rows shorter
    /// than the header are padded with empty strings; rows wider than the
    /// header throw ``CSVError/rowWiderThanHeader(row:headerColumns:rowColumns:)``.
    ///
    /// - Returns: A tuple of the header names (in order) and the keyed rows.
    /// - Throws: ``CSVError`` on malformed/oversized input or an empty file.
    public static func parseWithHeader(
        _ data: Data, limits: CSVLimits = .default
    ) throws -> (header: [String], rows: [[String: String]]) {
        let raw = try parse(data, limits: limits)
        return try keyByHeader(raw)
    }

    /// String overload of ``parseWithHeader(_:limits:)-(Data,_)``.
    public static func parseWithHeader(
        _ string: String, limits: CSVLimits = .default
    ) throws -> (header: [String], rows: [[String: String]]) {
        let raw = try parse(string, limits: limits)
        return try keyByHeader(raw)
    }

    private static func keyByHeader(
        _ raw: [[String]]
    ) throws -> (header: [String], rows: [[String: String]]) {
        guard let header = raw.first else {
            throw CSVError.missingHeader
        }
        var out: [[String: String]] = []
        out.reserveCapacity(raw.count - 1)
        for (index, row) in raw.dropFirst().enumerated() {
            if row.count > header.count {
                // +2: skip the header row (1) and convert 0-based to 1-based.
                throw CSVError.rowWiderThanHeader(
                    row: index + 2, headerColumns: header.count, rowColumns: row.count
                )
            }
            var dict: [String: String] = [:]
            dict.reserveCapacity(header.count)
            for (col, name) in header.enumerated() {
                dict[name] = col < row.count ? row[col] : ""
            }
            out.append(dict)
        }
        return (header, out)
    }
}
