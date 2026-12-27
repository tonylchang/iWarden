import Foundation
import XCTest
@testable import WardenVault

/// The generic-request matcher behind "More from iWarden…" (Round 2 finding
/// B.5): same relying party, restricted by the RP's allow-list when present.
final class PasskeyMatchingTests: XCTestCase {
    private func passkey(_ rpId: String, user: String, credentialId: UInt8) -> PasskeyCredential {
        PasskeyCredential(
            id: "cipher-\(user)", name: "Login \(user)", rpId: rpId, userName: user,
            credentialId: Data([credentialId]), userHandle: Data([9]), encryptedKeyValue: "2.k|k|k"
        )
    }

    private lazy var vault: [PasskeyCredential] = [
        passkey("webauthn.io", user: "alice", credentialId: 1),
        passkey("webauthn.io", user: "bob", credentialId: 2),
        passkey("other.example", user: "carol", credentialId: 3),
    ]

    func testMatchesByRelyingParty() {
        let matches = ExtensionModel.matchingPasskeys(vault, rpId: "webauthn.io", allowedCredentialIds: [])
        XCTAssertEqual(matches.map(\.userName), ["alice", "bob"])
    }

    func testNoMatchForUnknownRelyingParty() {
        XCTAssertTrue(
            ExtensionModel.matchingPasskeys(vault, rpId: "unknown.example", allowedCredentialIds: []).isEmpty
        )
    }

    func testAllowListRestrictsWithinRelyingParty() {
        let matches = ExtensionModel.matchingPasskeys(
            vault, rpId: "webauthn.io", allowedCredentialIds: [Data([2])]
        )
        XCTAssertEqual(matches.map(\.userName), ["bob"])
    }

    func testAllowListCannotWidenBeyondRelyingParty() {
        // An allow-list naming another rp's credential must not leak it in.
        let matches = ExtensionModel.matchingPasskeys(
            vault, rpId: "webauthn.io", allowedCredentialIds: [Data([3])]
        )
        XCTAssertTrue(matches.isEmpty)
    }
}
