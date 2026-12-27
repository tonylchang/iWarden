import Foundation
import XCTest
@testable import WardenCLIProtocol

final class WardenCLIProtocolTests: XCTestCase {
    // MARK: Framing

    func testFrameRoundTripThroughDecoder() throws {
        let body = Data("hello frame".utf8)
        var decoder = CLIFraming.Decoder()
        decoder.append(CLIFraming.frame(body))
        XCTAssertEqual(try decoder.next(), body)
        XCTAssertNil(try decoder.next())  // buffer drained
    }

    func testDecoderReassemblesAcrossChunkBoundaries() throws {
        let a = Data("first".utf8), b = Data("second one".utf8)
        let wire = CLIFraming.frame(a) + CLIFraming.frame(b)
        var decoder = CLIFraming.Decoder()
        // Feed one byte at a time — the worst-case chunking a socket can hand us.
        var recovered: [Data] = []
        for byte in wire {
            decoder.append(Data([byte]))
            while let body = try decoder.next() { recovered.append(body) }
        }
        XCTAssertEqual(recovered, [a, b])
    }

    func testDecoderRejectsOversizedFrame() {
        var header = UInt32(CLIProtocol.maxFrameBytes + 1).bigEndian
        var decoder = CLIFraming.Decoder()
        decoder.append(Data(bytes: &header, count: 4))
        XCTAssertThrowsError(try decoder.next()) { error in
            XCTAssertEqual((error as? CLIError)?.code, .badRequest)
        }
    }

    // MARK: Codable round trips

    func testRequestCommandCodableRoundTrip() throws {
        let commands: [CLIRequest.Command] = [
            .status,
            .list(ListFilter(type: "login", folder: "Work", search: "mail")),
            .get(query: "GitHub"),
            .reveal(query: "GitHub", field: .password),
            .totp(query: "GitHub"),
            .lock,
        ]
        for command in commands {
            let original = CLIRequest(command: command)
            let data = try JSONEncoder().encode(original)
            let decoded = try JSONDecoder().decode(CLIRequest.self, from: data)
            XCTAssertEqual(decoded, original)
        }
    }

    func testResponseResultCodableRoundTrip() throws {
        let results: [CLIResponse.Result] = [
            .status(StatusInfo(unlocked: true, itemCount: 42, account: "a@b.test")),
            .items([ItemSummary(id: "1", name: "GitHub", type: "login", username: "octocat", hasPassword: true, hasTotp: true)]),
            .detail(ItemDetail(id: "1", name: "GitHub", type: "login", username: "octocat", uris: ["https://github.com"], hasPassword: true)),
            .secret("s3cr3t"),
            .ok,
            .failure(CLIError(.notFound, "no match")),
        ]
        for result in results {
            let original = CLIResponse(result: result)
            let data = try JSONEncoder().encode(original)
            let decoded = try JSONDecoder().decode(CLIResponse.self, from: data)
            XCTAssertEqual(decoded, original)
        }
    }
}
