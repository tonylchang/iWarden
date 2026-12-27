import WardenTestSupport
import Foundation
import WardenAPI
import XCTest

final class DevicesTests: XCTestCase {
    func testDecodesDevice() throws {
        let json = """
        {"object":"device","id":"795212BD-0F2E-4A00-A770-70C670FF5578",
         "identifier":"abc-123","name":"iWarden","type":1,
         "creationDate":"2026-07-17T03:32:41.479661Z","isTrusted":false}
        """
        let device = try JSONDecoder().decode(Device.self, from: Data(json.utf8))
        XCTAssertEqual(device.id, "795212BD-0F2E-4A00-A770-70C670FF5578")
        XCTAssertEqual(device.identifier, "abc-123")
        XCTAssertEqual(device.name, "iWarden")
        XCTAssertEqual(device.type, 1)
        XCTAssertEqual(DeviceType(rawValue: try XCTUnwrap(device.type)), .iOS)
        XCTAssertEqual(device.isTrusted, false)
    }

    // MARK: Live

    private static let baseURL = URL(
        string: ProcessInfo.processInfo.environment["VAULTWARDEN_URL"] ?? "http://localhost:8888"
    )!
    private let client = WardenClient(environment: .selfHosted(baseURL), session: LiveVaultwarden.session)

    func testDevicesListRoundTrip() async throws {
        try await LiveVaultwarden.requireServer()

        let identifier = UUID().uuidString
        let login = try await client.loginWithMasterPassword(
            email: "pbkdf2-user@iwarden.test", masterPassword: "fixture master password 2026!",
            deviceIdentifier: identifier
        )
        let devices = try await client.devices(accessToken: login.token.accessToken)
        XCTAssertFalse(devices.isEmpty, "the account has at least this session's device")
        // The device we just logged in with is present by its identifier.
        XCTAssertTrue(devices.contains { $0.identifier == identifier })
        // Sorted newest-first.
        let dates = devices.compactMap(\.creationDate)
        XCTAssertEqual(dates, dates.sorted(by: >))
    }
}
