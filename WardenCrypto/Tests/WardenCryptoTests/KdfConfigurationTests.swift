import XCTest
@testable import WardenCrypto

final class KdfConfigurationTests: XCTestCase {
    func testPbkdf2FewerIterationsIsWeaker() {
        let pinned = KdfConfiguration.pbkdf2(iterations: 600_000)
        XCTAssertTrue(KdfConfiguration.pbkdf2(iterations: 100_000).isWeaker(than: pinned))
        XCTAssertFalse(KdfConfiguration.pbkdf2(iterations: 600_000).isWeaker(than: pinned))
        XCTAssertFalse(KdfConfiguration.pbkdf2(iterations: 1_000_000).isWeaker(than: pinned))
    }

    func testArgon2LowerTimeOrMemoryIsWeaker() {
        let pinned = KdfConfiguration.argon2id(iterations: 3, memoryMiB: 64, parallelism: 4)
        XCTAssertTrue(KdfConfiguration.argon2id(iterations: 2, memoryMiB: 64, parallelism: 4).isWeaker(than: pinned))
        XCTAssertTrue(KdfConfiguration.argon2id(iterations: 3, memoryMiB: 32, parallelism: 4).isWeaker(than: pinned))
        XCTAssertFalse(KdfConfiguration.argon2id(iterations: 3, memoryMiB: 64, parallelism: 4).isWeaker(than: pinned))
        XCTAssertFalse(KdfConfiguration.argon2id(iterations: 4, memoryMiB: 128, parallelism: 4).isWeaker(than: pinned))
        // Parallelism alone does not determine brute-force cost.
        XCTAssertFalse(KdfConfiguration.argon2id(iterations: 3, memoryMiB: 64, parallelism: 1).isWeaker(than: pinned))
    }

    func testArgon2ToPbkdf2IsADowngradeButThePbkdf2ToArgon2UpgradeIsNot() {
        // Argon2id is memory-hard and PBKDF2 is not, so Argon2id -> PBKDF2 is a
        // genuine downgrade of the transmitted authorization hash and is
        // refused; PBKDF2 -> Argon2id is a strengthening and is allowed.
        let pbkdf2 = KdfConfiguration.pbkdf2(iterations: 600_000)
        let argon2 = KdfConfiguration.argon2id(iterations: 3, memoryMiB: 64, parallelism: 4)
        XCTAssertFalse(argon2.isWeaker(than: pbkdf2))   // upgrade: allowed
        XCTAssertTrue(pbkdf2.isWeaker(than: argon2))    // downgrade: refused
    }
}
