import Foundation
import WardenCrypto
import XCTest
@testable import WardenAPI

final class TransferTimeoutTests: XCTestCase {
    private let environment = ServerEnvironment.selfHosted(URL(string: "https://vault.example.com")!)

    /// A 500 MB file cannot finish inside the 90-second limit that protects
    /// ordinary calls, but a stalled transfer must still end.
    func testFileTransfersOutliveTheOrdinaryLimitButNotAStall() {
        let configuration = WardenClient(environment: environment).transferSession.configuration
        XCTAssertGreaterThanOrEqual(configuration.timeoutIntervalForResource, 60 * 60)
        XCTAssertEqual(configuration.timeoutIntervalForRequest, 30)
        XCTAssertNil(configuration.urlCache)
        XCTAssertNil(configuration.httpCookieStorage)
    }

    func testInjectedSessionCarriesTransfersToo() {
        let session = URLSession(configuration: .ephemeral)
        XCTAssertTrue(WardenClient(environment: environment, session: session).transferSession === session)
    }
}
