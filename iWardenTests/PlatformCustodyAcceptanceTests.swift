import AuthenticationServices
import Foundation
import WardenSecurity
import XCTest
@testable import iWarden

/// Explicitly opted-in, signed-host checks using actual platform services.
/// Only unique generated namespaces are accessed; never open a vault store or
/// enumerate the user's Keychain/credential identities.
@MainActor
final class PlatformCustodyAcceptanceTests: XCTestCase {
    private func requireOptIn() throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["IWARDEN_RUN_PLATFORM_ACCEPTANCE"] == "1",
            "Run with a signed, isolated test host and IWARDEN_RUN_PLATFORM_ACCEPTANCE=1")
    }

    func testActualSharedKeychainAndAppGroupSupportConditionalTokenCustody() throws {
        try requireOptIn()
        let group = try XCTUnwrap(FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: "group.net.1x0.iWarden"), "Signed App Group entitlement is unavailable")
        let accessGroup = try XCTUnwrap(KeychainAccessGroup.resolved(suffix: "net.1x0.iWarden.shared"),
            "The signed host cannot resolve its shared Keychain group")
        let run = UUID().uuidString
        let directory = group.appendingPathComponent("NativeAcceptance-\(run)", isDirectory: true)
        let keychain = SystemKeychain(service: "net.1x0.iWarden.acceptance.\(run)", accessGroup: accessGroup)
        let tokens = TokenVault(keychain: keychain, coordinationDirectory: directory, requiresCoordination: true)
        let profile = "generated-profile-\(run)"
        defer {
            try? tokens.removeRefreshToken(profileId: profile)
            try? FileManager.default.removeItem(at: directory)
        }
        try tokens.setRefreshToken("generated-predecessor", profileId: profile)
        XCTAssertTrue(try tokens.replaceRefreshToken("generated-rotation", profileId: profile, ifCurrent: "generated-predecessor"))
        XCTAssertFalse(try tokens.replaceRefreshToken("generated-stale", profileId: profile, ifCurrent: "generated-predecessor"))
        XCTAssertEqual(try tokens.refreshToken(profileId: profile), "generated-rotation")
        try tokens.removeRefreshToken(profileId: profile)
        XCTAssertFalse(try tokens.replaceRefreshToken("generated-after-signout", profileId: profile, ifCurrent: "generated-rotation"))
        XCTAssertNil(try tokens.refreshToken(profileId: profile))
    }

    func testConcurrentActualPrefixResolutionDoesNotLoseSharedGroup() async throws {
        try requireOptIn()
        let expected = try XCTUnwrap(KeychainAccessGroup.resolved(suffix: "net.1x0.iWarden.shared"))
        let results = await withTaskGroup(of: String?.self) { group in
            for _ in 0..<12 {
                group.addTask {
                    for _ in 0..<8 {
                        guard KeychainAccessGroup.resolved(suffix: "net.1x0.iWarden.shared") == expected else { return nil }
                    }
                    return expected
                }
            }
            var values: [String?] = []
            for await result in group { values.append(result) }
            return values
        }
        XCTAssertEqual(results.count, 12)
        XCTAssertTrue(results.allSatisfy { $0 == expected }, "Concurrent prefix probes lost the shared access group")
    }

    func testNativeImportUnissuedTokenProbe() async throws {
        try requireOptIn()
        var result: Result<ASExportedCredentialData, any Error>?
        let work = Task { @MainActor in
            do { result = .success(try await ASCredentialImportManager().importCredentials(token: UUID())) }
            catch { result = .failure(error) }
        }
        defer { work.cancel(); result = nil }
        let deadline = ContinuousClock.now + .seconds(8)
        while result == nil, ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(20)) }
        guard let result else { return XCTFail("The native import service did not respond to an unissued token") }
        switch result {
        case .success: XCTFail("The native service returned credentials for an unissued token")
        case .failure(let error):
            XCTAssertFalse(error is CancellationError, "This must be a native rejection, not test cancellation")
            let error = error as NSError
            XCTContext.runActivity(named: "native import rejection") { activity in
                let diagnostic = XCTAttachment(string: "\(error.domain):\(error.code)")
                diagnostic.lifetime = .keepAlways
                activity.add(diagnostic)
            }
            // An unissued token is not a valid transfer setup. In particular,
            // a generic service failure cannot prove token-ownership checks.
            throw XCTSkip("Native probe returned \(error.domain):\(error.code); valid system-issued transfer acceptance is still required")
        }
    }
}
