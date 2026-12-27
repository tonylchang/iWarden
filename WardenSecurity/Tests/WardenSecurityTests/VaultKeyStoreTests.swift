import Foundation
import LocalAuthentication
import XCTest
@testable import WardenSecurity

final class VaultKeyStoreTests: XCTestCase {
    private let userKey = Data((0..<64).map { UInt8($0 ^ 0xA5) })
    private let pid = "profile-1"

    func testBiometricEnableDisable() throws {
        let keychain = FakeKeychain()
        let store = VaultKeyStore(keychain: keychain)

        XCTAssertFalse(store.isBiometricUnlockEnabled(profileId: pid))
        try store.enableBiometricUnlock(userKeyMaterial: userKey, profileId: pid)
        XCTAssertTrue(store.isBiometricUnlockEnabled(profileId: pid))
        XCTAssertEqual(try store.userKeyWithBiometrics(context: LAContext(), profileId: pid), userKey)
        // The stored item must demand current-enrollment biometrics, and be
        // keyed per account.
        XCTAssertEqual(keychain.policy(forAccount: "vault-key.biometric.\(pid)"), .biometryCurrentSet)

        try store.disableBiometricUnlock(profileId: pid)
        XCTAssertFalse(store.isBiometricUnlockEnabled(profileId: pid))
    }

    func testPinEnableUnlockDisable() throws {
        let keychain = FakeKeychain()
        let store = VaultKeyStore(keychain: keychain)

        XCTAssertFalse(store.isPinUnlockEnabled(profileId: pid))
        try store.enablePinUnlock(userKeyMaterial: userKey, pin: "271828", profileId: pid)
        XCTAssertTrue(store.isPinUnlockEnabled(profileId: pid))
        let blob = try XCTUnwrap(try keychain.data(
            for: KeychainKey(account: "vault-key.pin.\(pid)", policy: .whenUnlockedThisDeviceOnly),
            context: nil
        ))
        XCTAssertNil(blob.range(of: userKey), "the blob at rest must not contain the raw key")

        XCTAssertEqual(try store.userKeyWithPin("271828", profileId: pid), userKey)
        XCTAssertThrowsError(try store.userKeyWithPin("314159", profileId: pid)) { error in
            XCTAssertEqual(error as? WardenSecurityError, .invalidPin)
        }

        try store.disablePinUnlock(profileId: pid)
        XCTAssertFalse(store.isPinUnlockEnabled(profileId: pid))
    }

    func testPinCannotBeTestedWhenAttemptStateCannotBePersisted() throws {
        let keychain = FakeKeychain()
        let store = VaultKeyStore(keychain: keychain)
        try store.enablePinUnlock(userKeyMaterial: userKey, pin: "271828", profileId: pid)
        keychain.fail("write", account: "vault-key.pin.failures." + pid)
        XCTAssertThrowsError(try store.userKeyWithPin("271828", profileId: pid),
            "even a correct PIN must not release a key if its attempt cannot be reserved")
    }

    func testRequiredCoordinationCannotFallBackToUnprotectedCustody() throws {
        let keychain = FakeKeychain()
        let unshared = VaultKeyStore(keychain: keychain)
        try unshared.enablePinUnlock(userKeyMaterial: userKey, pin: "271828", profileId: pid)
        let counter = KeychainKey(account: "vault-key.pin.failures." + pid, policy: .whenUnlockedThisDeviceOnly)
        try keychain.set(Data("2".utf8), for: counter)
        let shared = VaultKeyStore(keychain: keychain, requiresCoordination: true)
        XCTAssertFalse(shared.isPinUnlockEnabled(profileId: pid))
        XCTAssertEqual(shared.remainingPinAttempts(profileId: pid), 0)
        XCTAssertThrowsError(try shared.userKeyWithPin("271828", profileId: pid))
        XCTAssertThrowsError(try shared.disablePinUnlock(profileId: pid))
        shared.resetPinFailureCount(profileId: pid)
        XCTAssertEqual(try keychain.data(for: counter, context: nil), Data("2".utf8))
        XCTAssertTrue(unshared.isPinUnlockEnabled(profileId: pid))
    }

    func testFailedEnrollmentCounterResetCannotReplaceTheExistingWrap() throws {
        let keychain = FakeKeychain()
        let store = VaultKeyStore(keychain: keychain)
        try store.enablePinUnlock(userKeyMaterial: userKey, pin: "271828", profileId: pid)
        let wrapKey = KeychainKey(account: "vault-key.pin." + pid, policy: .whenUnlockedThisDeviceOnly)
        let previous = try keychain.data(for: wrapKey, context: nil)
        keychain.fail("delete", account: "vault-key.pin.failures." + pid)
        XCTAssertThrowsError(try store.enablePinUnlock(userKeyMaterial: Data(repeating: 1, count: 64), pin: "314159", profileId: pid))
        XCTAssertEqual(try keychain.data(for: wrapKey, context: nil), previous)
    }

    func testUnreadableOrCorruptAttemptCounterFailsClosed() throws {
        let keychain = FakeKeychain()
        let store = VaultKeyStore(keychain: keychain)
        try store.enablePinUnlock(userKeyMaterial: userKey, pin: "271828", profileId: pid)
        let counter = KeychainKey(account: "vault-key.pin.failures." + pid, policy: .whenUnlockedThisDeviceOnly)
        try keychain.set(Data("-1".utf8), for: counter)
        XCTAssertThrowsError(try store.userKeyWithPin("271828", profileId: pid))
        keychain.fail("read", account: counter.account)
        XCTAssertEqual(store.remainingPinAttempts(profileId: pid), 0)
        XCTAssertThrowsError(try store.userKeyWithPin("271828", profileId: pid))
    }

    func testFailedCounterResetDoesNotReleaseTheUnwrappedKey() throws {
        let keychain = FakeKeychain()
        let store = VaultKeyStore(keychain: keychain)
        try store.enablePinUnlock(userKeyMaterial: userKey, pin: "271828", profileId: pid)
        keychain.fail("delete", account: "vault-key.pin.failures." + pid)
        XCTAssertThrowsError(try store.userKeyWithPin("271828", profileId: pid))
    }

    func testExhaustedCounterStillBlocksWhenWrappedKeyCannotBeDeleted() throws {
        let keychain = FakeKeychain()
        let store = VaultKeyStore(keychain: keychain)
        try store.enablePinUnlock(userKeyMaterial: userKey, pin: "271828", profileId: pid)
        let counter = KeychainKey(account: "vault-key.pin.failures." + pid, policy: .whenUnlockedThisDeviceOnly)
        try keychain.set(Data(String(VaultKeyStore.maxPinAttempts - 1).utf8), for: counter)
        keychain.fail("delete", account: "vault-key.pin." + pid)
        for pin in ["000000", "271828"] {
            XCTAssertThrowsError(try store.userKeyWithPin(pin, profileId: pid)) { error in
                XCTAssertEqual(error as? WardenSecurityError, .pinLockedOut)
            }
            XCTAssertEqual(store.remainingPinAttempts(profileId: pid), 0)
        }
        XCTAssertEqual(try keychain.data(for: counter, context: nil), Data(String(VaultKeyStore.maxPinAttempts).utf8))
    }

    /// The load-bearing multi-account invariant: one account's quick-unlock
    /// material is never readable or removable under another account's id.
    func testQuickUnlockIsIsolatedPerAccount() throws {
        let keychain = FakeKeychain()
        let store = VaultKeyStore(keychain: keychain)
        let keyA = Data(repeating: 0xAA, count: 64)
        let keyB = Data(repeating: 0xBB, count: 64)

        try store.enablePinUnlock(userKeyMaterial: keyA, pin: "111111", profileId: "A")
        try store.enablePinUnlock(userKeyMaterial: keyB, pin: "222222", profileId: "B")

        // Each account's PIN only unwraps its own key.
        XCTAssertEqual(try store.userKeyWithPin("111111", profileId: "A"), keyA)
        XCTAssertEqual(try store.userKeyWithPin("222222", profileId: "B"), keyB)
        // Account A's PIN is not valid for account B.
        XCTAssertThrowsError(try store.userKeyWithPin("111111", profileId: "B"))
        // Removing A leaves B intact.
        try store.removeAll(profileId: "A")
        XCTAssertFalse(store.isPinUnlockEnabled(profileId: "A"))
        XCTAssertEqual(try store.userKeyWithPin("222222", profileId: "B"), keyB)
    }

    func testPinLockoutIsPerAccount() throws {
        let keychain = FakeKeychain()
        let store = VaultKeyStore(keychain: keychain)
        try store.enablePinUnlock(userKeyMaterial: userKey, pin: "271828", profileId: "A")
        try store.enablePinUnlock(userKeyMaterial: userKey, pin: "271828", profileId: "B")

        // Exhaust A's attempts; B's counter is untouched.
        for _ in 0..<VaultKeyStore.maxPinAttempts {
            _ = try? store.userKeyWithPin("000000", profileId: "A")
        }
        XCTAssertFalse(store.isPinUnlockEnabled(profileId: "A"), "A locked out")
        XCTAssertTrue(store.isPinUnlockEnabled(profileId: "B"), "B unaffected")
        XCTAssertEqual(store.remainingPinAttempts(profileId: "B"), VaultKeyStore.maxPinAttempts)
    }

    func testPinFailureCounterResetsOnSuccess() throws {
        let keychain = FakeKeychain()
        let store = VaultKeyStore(keychain: keychain)
        try store.enablePinUnlock(userKeyMaterial: userKey, pin: "271828", profileId: pid)
        for _ in 0..<(VaultKeyStore.maxPinAttempts - 1) {
            XCTAssertThrowsError(try store.userKeyWithPin("000000", profileId: pid))
        }
        // A correct PIN clears the counter, restoring the full attempt budget.
        XCTAssertEqual(try store.userKeyWithPin("271828", profileId: pid), userKey)
        XCTAssertEqual(store.remainingPinAttempts(profileId: pid), VaultKeyStore.maxPinAttempts)
    }

    func testUnlockWhenPinNotEnabledIsDistinctFromCorrupt() throws {
        let store = VaultKeyStore(keychain: FakeKeychain())
        XCTAssertThrowsError(try store.userKeyWithPin("271828", profileId: pid)) { error in
            XCTAssertEqual(error as? WardenSecurityError, .pinUnlockNotEnabled)
        }
    }

    func testCorruptPinBlobReported() throws {
        let keychain = FakeKeychain()
        let store = VaultKeyStore(keychain: keychain)
        try keychain.set(
            Data("not json".utf8),
            for: KeychainKey(account: "vault-key.pin.\(pid)", policy: .whenUnlockedThisDeviceOnly)
        )
        XCTAssertThrowsError(try store.userKeyWithPin("271828", profileId: pid)) { error in
            XCTAssertEqual(error as? WardenSecurityError, .corruptWrappedKey)
        }
    }

    func testLegacyQuickUnlockMigratesPinAndClearsBiometric() throws {
        let keychain = FakeKeychain()
        // Seed pre-multi-account fixed slots.
        let store = VaultKeyStore(keychain: keychain)
        // Reuse the store to write a legacy PIN by hand at the old account name.
        let legacyPin = KeychainKey(account: "vault-key.pin", policy: .whenUnlockedThisDeviceOnly)
        let legacyBio = KeychainKey(account: "vault-key.biometric", policy: .biometryCurrentSet)
        // A valid wrapped-PIN blob: create it under the per-account slot, read
        // it back, and copy to the legacy slot to simulate the old layout.
        try store.enablePinUnlock(userKeyMaterial: userKey, pin: "271828", profileId: "tmp")
        let wrapped = try XCTUnwrap(try keychain.data(
            for: KeychainKey(account: "vault-key.pin.tmp", policy: .whenUnlockedThisDeviceOnly), context: nil))
        try keychain.set(wrapped, for: legacyPin)
        try keychain.set(Data("dummy".utf8), for: legacyBio)
        try store.disablePinUnlock(profileId: "tmp")

        store.migrateLegacyQuickUnlock(toProfileId: pid)

        // PIN moved to the account slot and still unwraps; legacy slots cleared.
        XCTAssertEqual(try store.userKeyWithPin("271828", profileId: pid), userKey)
        XCTAssertNil(keychain.policy(forAccount: "vault-key.pin"))
        XCTAssertNil(keychain.policy(forAccount: "vault-key.biometric"), "biometric key cleared for re-enroll")
    }

    func testLegacyMigrationNeverOverwritesANewerEnrollmentOrItsCounter() throws {
        let keychain = FakeKeychain()
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("pin-migration-\(UUID())")
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = VaultKeyStore(keychain: keychain, coordinationDirectory: directory, requiresCoordination: true)
        try store.enablePinUnlock(userKeyMaterial: userKey, pin: "271828", profileId: pid)
        let wrap = KeychainKey(account: "vault-key.pin." + pid, policy: .whenUnlockedThisDeviceOnly)
        let counter = KeychainKey(account: "vault-key.pin.failures." + pid, policy: .whenUnlockedThisDeviceOnly)
        let existing = try keychain.data(for: wrap, context: nil)
        try keychain.set(Data("2".utf8), for: counter)
        try keychain.set(Data("obsolete enrollment".utf8), for: KeychainKey(account: "vault-key.pin", policy: .whenUnlockedThisDeviceOnly))
        try keychain.set(Data("4".utf8), for: KeychainKey(account: "vault-key.pin.failures", policy: .whenUnlockedThisDeviceOnly))
        store.migrateLegacyQuickUnlock(toProfileId: pid)
        XCTAssertEqual(try keychain.data(for: wrap, context: nil), existing)
        XCTAssertEqual(store.remainingPinAttempts(profileId: pid), 3)
        XCTAssertNil(keychain.policy(forAccount: "vault-key.pin"))
    }

    func testFailedLegacyCounterMigrationNeverInstallsAnUncountedWrap() throws {
        let keychain = FakeKeychain()
        let store = VaultKeyStore(keychain: keychain)
        let legacyWrap = KeychainKey(account: "vault-key.pin", policy: .whenUnlockedThisDeviceOnly)
        let legacyCounter = KeychainKey(account: "vault-key.pin.failures", policy: .whenUnlockedThisDeviceOnly)
        try keychain.set(Data("generated legacy blob".utf8), for: legacyWrap)
        try keychain.set(Data("4".utf8), for: legacyCounter)
        keychain.fail("write", account: "vault-key.pin.failures." + pid)
        store.migrateLegacyQuickUnlock(toProfileId: pid)
        XCTAssertFalse(store.isPinUnlockEnabled(profileId: pid))
        XCTAssertNotNil(try keychain.data(for: legacyWrap, context: nil))
        XCTAssertEqual(try keychain.data(for: legacyCounter, context: nil), Data("4".utf8))
    }
}
