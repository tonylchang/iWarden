import Foundation
import WardenAPI
import XCTest

final class ServerEnvironmentTests: XCTestCase {
    func testAcceptsHTTPS() throws {
        let environment = try ServerEnvironment.selfHosted(validating: "https://vault.example.com")
        XCTAssertEqual(environment.apiBaseURL.absoluteString, "https://vault.example.com/api")
        XCTAssertEqual(environment.identityBaseURL.absoluteString, "https://vault.example.com/identity")
    }

    func testBareHostDefaultsToHTTPS() throws {
        // What a reviewer or user types on a phone keyboard: no scheme.
        let environment = try ServerEnvironment.selfHosted(validating: "vault.example.com")
        XCTAssertEqual(environment.apiBaseURL.absoluteString, "https://vault.example.com/api")
        XCTAssertEqual(environment.identityBaseURL.absoluteString, "https://vault.example.com/identity")
        // A port is not mistaken for a scheme.
        let withPort = try ServerEnvironment.selfHosted(validating: "vault.example.com:8443")
        XCTAssertEqual(withPort.apiBaseURL.absoluteString, "https://vault.example.com:8443/api")
        // Surrounding whitespace and a trailing slash are tolerated.
        let padded = try ServerEnvironment.selfHosted(validating: "  vault.example.com/ ")
        XCTAssertEqual(padded.identityBaseURL.absoluteString, "https://vault.example.com/identity")
        // Bare localhost still defaults to https; cleartext stays explicit opt-in.
        let local = try ServerEnvironment.selfHosted(validating: "localhost:8888")
        XCTAssertEqual(local.apiBaseURL.absoluteString, "https://localhost:8888/api")
    }

    func testRejectsHTTPToRoutableHost() {
        XCTAssertThrowsError(try ServerEnvironment.selfHosted(validating: "http://vault.example.com")) { error in
            XCTAssertEqual(error as? ServerURLError, .insecureScheme)
        }
    }

    func testAllowsHTTPToLoopbackForDevelopment() throws {
        for url in ["http://localhost:8888", "http://127.0.0.1:8888", "http://sub.localhost"] {
            XCTAssertNoThrow(try ServerEnvironment.selfHosted(validating: url), url)
        }
    }

    func testRejectsUnsupportedSchemeAndGarbage() {
        XCTAssertThrowsError(try ServerEnvironment.selfHosted(validating: "ftp://vault.example.com")) { error in
            XCTAssertEqual(error as? ServerURLError, .unsupportedScheme("ftp"))
        }
        XCTAssertThrowsError(try ServerEnvironment.selfHosted(validating: "not a url")) { error in
            XCTAssertEqual(error as? ServerURLError, .malformed)
        }
        XCTAssertThrowsError(try ServerEnvironment.selfHosted(validating: "")) { error in
            XCTAssertEqual(error as? ServerURLError, .malformed)
        }
    }
}

extension ServerEnvironmentTests {
    func testIconsBaseURLDerivation() throws {
        // Bitwarden cloud: dedicated icon host.
        XCTAssertEqual(ServerEnvironment.bitwardenUS.iconsBaseURL.absoluteString, "https://icons.bitwarden.net")
        XCTAssertEqual(ServerEnvironment.bitwardenEU.iconsBaseURL.absoluteString, "https://icons.bitwarden.net")
        // Self-hosted: /icons at the same web root as /api.
        let selfHosted = try ServerEnvironment.selfHosted(validating: "https://vault.example.com")
        XCTAssertEqual(selfHosted.iconsBaseURL.absoluteString, "https://vault.example.com/icons")
        let local = ServerEnvironment.selfHosted(URL(string: "http://localhost:8888")!)
        XCTAssertEqual(local.iconsBaseURL.absoluteString, "http://localhost:8888/icons")
    }
}
