import Foundation
import WardenTestSupport
import XCTest

final class FixtureTransportTests: XCTestCase {
    func testFixtureTrustDoesNotChangeSystemTrust() async throws {
        guard ProcessInfo.processInfo.environment["VAULTWARDEN_CA_CERTIFICATE"] != nil else {
            throw XCTSkip("Only relevant to the disposable HTTPS fixture")
        }
        try await LiveVaultwarden.requireServer()
        let ordinary = URLSession(configuration: .ephemeral)
        defer { ordinary.invalidateAndCancel() }
        do {
            _ = try await ordinary.data(from: LiveVaultwarden.baseURL.appendingPathComponent("alive"))
            XCTFail("fixture CA must not become trusted by ordinary connections")
        } catch let error as URLError {
            XCTAssertTrue([.serverCertificateUntrusted, .serverCertificateHasUnknownRoot,
                           .secureConnectionFailed].contains(error.code))
        }
    }
}
