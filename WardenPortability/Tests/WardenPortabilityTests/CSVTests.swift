import XCTest
@testable import WardenPortability

final class CSVTests: XCTestCase {

    // MARK: - Basic parsing

    func testSimpleRows() throws {
        let rows = try CSVReader.parse("a,b,c\n1,2,3")
        XCTAssertEqual(rows, [["a", "b", "c"], ["1", "2", "3"]])
    }

    func testEmptyInputProducesNoRows() throws {
        XCTAssertEqual(try CSVReader.parse(""), [])
    }

    func testTrailingNewlineDoesNotAddEmptyRow() throws {
        XCTAssertEqual(try CSVReader.parse("a,b\n"), [["a", "b"]])
    }

    func testEmptyFieldsPreserved() throws {
        XCTAssertEqual(try CSVReader.parse("a,,c"), [["a", "", "c"]])
        XCTAssertEqual(try CSVReader.parse(",,"), [["", "", ""]])
    }

    // MARK: - Quoting edge cases

    func testCommaInsideQuotes() throws {
        XCTAssertEqual(try CSVReader.parse("\"a,b\",c"), [["a,b", "c"]])
    }

    func testNewlineInsideQuotes() throws {
        XCTAssertEqual(try CSVReader.parse("\"line1\nline2\",x"), [["line1\nline2", "x"]])
    }

    func testEscapedQuotes() throws {
        XCTAssertEqual(try CSVReader.parse("\"she said \"\"hi\"\"\",y"),
                       [["she said \"hi\"", "y"]])
    }

    func testCRLFLineEndings() throws {
        XCTAssertEqual(try CSVReader.parse("a,b\r\nc,d\r\n"), [["a", "b"], ["c", "d"]])
    }

    func testMixedCRLFAndLF() throws {
        XCTAssertEqual(try CSVReader.parse("a\r\nb\nc"), [["a"], ["b"], ["c"]])
    }

    func testCRLFInsideQuotes() throws {
        XCTAssertEqual(try CSVReader.parse("\"a\r\nb\",c"), [["a\r\nb", "c"]])
    }

    // MARK: - Malformed input

    func testUnterminatedQuoteThrows() {
        XCTAssertThrowsError(try CSVReader.parse("\"abc")) { error in
            XCTAssertEqual(error as? CSVError, .unterminatedQuotedField(row: 1))
        }
    }

    func testUnexpectedCharacterAfterQuoteThrows() {
        XCTAssertThrowsError(try CSVReader.parse("\"ab\"c")) { error in
            guard case .unexpectedCharacterAfterQuote = (error as? CSVError) else {
                return XCTFail("wrong error: \(error)")
            }
        }
    }

    func testInvalidUTF8Throws() {
        let bad = Data([0xFF, 0xFE, 0x00])
        XCTAssertThrowsError(try CSVReader.parse(bad)) { error in
            XCTAssertEqual(error as? CSVError, .invalidEncoding)
        }
    }

    // MARK: - Limits

    func testInputTooLargeThrows() {
        let limits = CSVLimits(maxInputBytes: 4)
        XCTAssertThrowsError(try CSVReader.parse("abcdef", limits: limits)) { error in
            guard case .inputTooLarge = (error as? CSVError) else {
                return XCTFail("wrong error: \(error)")
            }
        }
    }

    func testTooManyRowsThrows() {
        let limits = CSVLimits(maxRows: 2)
        XCTAssertThrowsError(try CSVReader.parse("a\nb\nc", limits: limits)) { error in
            XCTAssertEqual(error as? CSVError, .tooManyRows(limit: 2))
        }
    }

    func testTooManyColumnsThrows() {
        let limits = CSVLimits(maxColumns: 2)
        XCTAssertThrowsError(try CSVReader.parse("a,b,c", limits: limits)) { error in
            guard case .tooManyColumns = (error as? CSVError) else {
                return XCTFail("wrong error: \(error)")
            }
        }
    }

    func testFieldTooLongThrows() {
        let limits = CSVLimits(maxFieldLength: 3)
        XCTAssertThrowsError(try CSVReader.parse("abcd", limits: limits)) { error in
            guard case .fieldTooLong = (error as? CSVError) else {
                return XCTFail("wrong error: \(error)")
            }
        }
    }

    // MARK: - Header-keyed reading

    func testParseWithHeader() throws {
        let (header, rows) = try CSVReader.parseWithHeader("name,url,pw\nGitHub,github.com,secret")
        XCTAssertEqual(header, ["name", "url", "pw"])
        XCTAssertEqual(rows.count, 1)
        XCTAssertEqual(rows[0]["name"], "GitHub")
        XCTAssertEqual(rows[0]["url"], "github.com")
        XCTAssertEqual(rows[0]["pw"], "secret")
    }

    func testHeaderShortRowPadsWithEmpty() throws {
        let (_, rows) = try CSVReader.parseWithHeader("a,b,c\n1,2")
        XCTAssertEqual(rows[0]["a"], "1")
        XCTAssertEqual(rows[0]["b"], "2")
        XCTAssertEqual(rows[0]["c"], "")
    }

    func testHeaderWideRowThrows() {
        XCTAssertThrowsError(try CSVReader.parseWithHeader("a,b\n1,2,3")) { error in
            guard case .rowWiderThanHeader = (error as? CSVError) else {
                return XCTFail("wrong error: \(error)")
            }
        }
    }

    func testMissingHeaderThrows() {
        XCTAssertThrowsError(try CSVReader.parseWithHeader("")) { error in
            XCTAssertEqual(error as? CSVError, .missingHeader)
        }
    }

    // MARK: - Writer + round trip

    func testWriterQuotesWhenNeeded() {
        XCTAssertEqual(CSVWriter.quoteIfNeeded("plain"), "plain")
        XCTAssertEqual(CSVWriter.quoteIfNeeded("a,b"), "\"a,b\"")
        XCTAssertEqual(CSVWriter.quoteIfNeeded("a\"b"), "\"a\"\"b\"")
        XCTAssertEqual(CSVWriter.quoteIfNeeded("a\nb"), "\"a\nb\"")
    }

    func testWriteStringBasic() {
        let out = CSVWriter.writeString([["a", "b"], ["c", "d"]], lineEnding: .lf)
        XCTAssertEqual(out, "a,b\nc,d")
    }

    func testRoundTrip() throws {
        let original: [[String]] = [
            ["name", "url", "notes"],
            ["GitHub", "github.com", "line1\nline2"],
            ["Comma, Inc.", "x.com", "quote \"here\""],
            ["", "", ""],
            ["tab\tok", "crlf\r\nembedded", "plain"],
        ]
        for ending in [CSVWriter.LineEnding.lf, .crlf] {
            let text = CSVWriter.writeString(original, lineEnding: ending)
            let parsed = try CSVReader.parse(text)
            XCTAssertEqual(parsed, original, "round trip failed for \(ending)")
        }
    }

    func testRoundTripViaData() throws {
        let original: [[String]] = [["h1", "h2"], ["v1", "v,2"], ["multi\nline", "\"q\""]]
        let data = CSVWriter.writeData(original)
        let parsed = try CSVReader.parse(data)
        XCTAssertEqual(parsed, original)
    }

    // MARK: Export fidelity

    /// Bitwarden CSV is an *interchange* format: whatever we write has to come
    /// back byte-identical through any spec-compliant RFC 4180 reader, because
    /// the client on the other end is not ours.
    ///
    /// This exists because a spreadsheet-injection guard (prefixing `'` to
    /// fields starting with `=`, `+`, `-`, `@`) was added here and then
    /// reverted: other clients know nothing of that convention, so a password
    /// of `@x9!kQ2` imported elsewhere as `'@x9!kQ2` and silently locked the
    /// user out of the account. `@` is in this app's own generator character
    /// set, so it was reachable with ordinary use. Do not reintroduce an escape
    /// that only our importer understands.
    func testFieldsRoundTripThroughASpecCompliantReader() throws {
        let values = [
            "@x9!kQ2mZ", "=hunter2", "-my-password", "+1secret", "\ttabbed",
            "normal_pw", "with,comma", "with\"quote", "with\nnewline", "",
            #"=HYPERLINK("https://example.test","x")"#,
        ]
        let data = CSVWriter.writeData([["password"], values])
        let parsed = try CSVReader.parse(data)
        XCTAssertEqual(parsed.count, 2)
        XCTAssertEqual(parsed[1], values, "every field must survive the writer/reader round trip unchanged")
    }

    /// The same guarantee through the real Bitwarden importer, which is what a
    /// user re-importing their own export actually hits.
    func testPasswordWithFormulaTriggerSurvivesBitwardenCSVRoundTrip() throws {
        let rows = [
            ["name", "login_username", "login_password", "login_uri"],
            ["Example", "user@example.com", "@x9!kQ2mZ", "https://example.com"],
        ]
        let vault = try BitwardenCSVImporter().parse(CSVWriter.writeData(rows))
        XCTAssertEqual(vault.items.first?.login?.password, "@x9!kQ2mZ")
    }
}