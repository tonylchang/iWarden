import LocalAuthentication
import XCTest
@testable import iWarden

/// Guards the biometric-unlock security posture (docs/design/BIOMETRIC_UNLOCK.md):
/// a failed or absent Touch ID / Face ID must never let the device's
/// macOS/iOS account password unlock the vault. If a refactor flips the policy
/// to `.deviceOwnerAuthentication`, these fail loudly.
@MainActor
final class BiometricUnlockPolicyTests: XCTestCase {
    func testVaultUnlockUsesBiometricsOnly() {
        let policy = UnlockService.biometricUnlockPolicy
        XCTAssertEqual(
            policy,
            .deviceOwnerAuthenticationWithBiometrics,
            "Vault biometric unlock must be biometrics-only."
        )
    }

    /// `.deviceOwnerAuthentication` is the policy that *does* accept the device
    /// passcode / account password. The unlock gate must never be that one.
    func testVaultUnlockDoesNotAllowDevicePasscodeFallback() {
        let policy = UnlockService.biometricUnlockPolicy
        XCTAssertNotEqual(
            policy,
            .deviceOwnerAuthentication,
            "The vault unlock gate must not fall back to the device/account password."
        )
    }
}
