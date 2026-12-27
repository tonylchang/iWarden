import XCTest
@testable import iWarden

/// The 2FA method enum mirrors Bitwarden's provider ids; the login screen
/// filters the challenge's provider list down to methods iWarden can collect.
final class TwoFactorMethodTests: XCTestCase {
    /// Provider ids must match Bitwarden's wire values exactly — they are sent
    /// back as `twoFactorProvider`.
    func testProviderIdsMatchBitwarden() {
        XCTAssertEqual(TwoFactorMethod.authenticator.rawValue, 0)
        XCTAssertEqual(TwoFactorMethod.email.rawValue, 1)
        XCTAssertEqual(TwoFactorMethod.yubiKeyOTP.rawValue, 3)
        XCTAssertEqual(TwoFactorMethod.securityKey.rawValue, 7)
    }

    /// Only the FIDO2 security key is fulfilled by a native prompt; the others
    /// collect a typed code.
    func testOnlySecurityKeyUsesNativePrompt() {
        XCTAssertTrue(TwoFactorMethod.securityKey.usesNativePrompt)
        XCTAssertFalse(TwoFactorMethod.yubiKeyOTP.usesNativePrompt)
        XCTAssertFalse(TwoFactorMethod.authenticator.usesNativePrompt)
        XCTAssertFalse(TwoFactorMethod.email.usesNativePrompt)
    }

    /// Mirrors `AppModel.availableTwoFactorMethods`: only providers iWarden can
    /// collect survive, in declaration order.
    private func supported(_ providers: [Int]) -> [TwoFactorMethod] {
        TwoFactorMethod.allCases.filter { providers.contains($0.rawValue) }
    }

    func testYubiKeyOTPOfferedWhenServerAdvertisesIt() {
        XCTAssertEqual(supported([3]), [.yubiKeyOTP])
        XCTAssertEqual(supported([0, 1, 3]), [.authenticator, .email, .yubiKeyOTP])
    }

    /// An unsupported provider (e.g. Duo=2) never surfaces a method.
    func testUnknownProvidersAreIgnored() {
        XCTAssertEqual(supported([2]), [])
        XCTAssertEqual(supported([1, 2, 3]), [.email, .yubiKeyOTP])
    }

    func testYubiKeyOTPPromptMentionsTapping() {
        XCTAssertTrue(TwoFactorMethod.yubiKeyOTP.prompt.lowercased().contains("tap"))
    }
}
