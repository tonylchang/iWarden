import Foundation
import WardenAPI
import XCTest
@testable import iWarden

/// The sync-ownership invariant (Round 16 A.3): a pulled sync may only be
/// written into the account it belongs to. A mis-homed refresh token (the
/// pre-multi-account legacy slot re-homed to the wrong account by migration)
/// otherwise syncs account B's vault into account A's cache, rendering it
/// entirely "(unable to decrypt)".
final class SyncOwnershipTests: XCTestCase {
    private func sync(profileId: String) throws -> SyncResponse {
        let json = """
        {"profile":{"id":"\(profileId)","email":"u@x.test","name":"u",
         "key":"2.k|k|k","privateKey":null},
         "folders":[],"ciphers":[]}
        """
        return try JSONDecoder().decode(SyncResponse.self, from: Data(json.utf8))
    }

    func testSyncBelongsOnlyToItsOwnProfile() throws {
        let response = try sync(profileId: "account-A")
        XCTAssertTrue(SyncService.syncBelongs(response, toProfileId: "account-A"))
        XCTAssertFalse(SyncService.syncBelongs(response, toProfileId: "account-B"),
                       "another account's sync must never be accepted")
        XCTAssertFalse(SyncService.syncBelongs(response, toProfileId: nil),
                       "an offline session (no profile) accepts nothing")
    }
}
