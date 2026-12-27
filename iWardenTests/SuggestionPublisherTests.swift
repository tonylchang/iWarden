import Foundation
import WardenAPI
import WardenCrypto
import WardenVault
import XCTest
@testable import iWarden

/// When AutoFill suggestions are rebuilt. Building them decrypts every login,
/// so it must not follow each change of session state.
@MainActor
final class SuggestionPublisherTests: XCTestCase {
    private var enabled = true
    private var builds = 0
    private var published: [[CredentialSuggestion]] = []

    private func source(_ revision: UUID, profile: String = "p") -> SuggestionPublisher.Source {
        let kdf = PreloginResponse(configuration: .pbkdf2(iterations: 1000))
        return .init(account: VaultAccountContext(profileId: profile, email: "p@test.invalid",
            environment: .selfHosted(URL(string: "https://test.invalid")!), protectedUserKey: "k",
            unlockParameters: kdf, authenticationParameters: kdf), itemsRevision: revision)
    }
    private func suggestion(_ name: String) -> [CredentialSuggestion] {
        [.password(uri: "https://example.test", username: name, record: "r")]
    }
    private func makePublisher() -> SuggestionPublisher { SuggestionPublisher(isEnabled: { [unowned self] in enabled }) }
    private func update(_ publisher: SuggestionPublisher, _ source: SuggestionPublisher.Source,
                        _ result: [CredentialSuggestion]?, error: Error? = nil) async {
        await publisher.update(source: source) { self.builds += 1; return result } publish: {
            if let error { throw error }
            self.published.append($0); return true
        }?.value
    }

    func testOnlyANewItemSetOrAccountRebuilds() async {
        let publisher = makePublisher(); let revision = UUID()
        for _ in 0..<3 { await update(publisher, source(revision), suggestion("a")) }
        XCTAssertEqual(builds, 1)
        await update(publisher, source(UUID()), suggestion("a"))
        XCTAssertEqual(builds, 2)
        XCTAssertEqual(published.count, 1, "the same suggestions are not published twice")
        await update(publisher, source(revision, profile: "other"), suggestion("b"))
        XCTAssertEqual(published, [suggestion("a"), suggestion("b")])
    }

    func testNothingIsBuiltUntilTheProviderIsEnabled() async {
        let publisher = makePublisher(); let current = source(UUID())
        enabled = false
        await update(publisher, current, suggestion("a"))
        publisher.retryIfUnpublished()
        await update(publisher, current, suggestion("a"))
        XCTAssertEqual(builds, 0)
        enabled = true
        publisher.retryIfUnpublished() // returning to the app after enabling it
        await update(publisher, current, suggestion("a"))
        XCTAssertEqual(published, [suggestion("a")])
        publisher.retryIfUnpublished()
        await update(publisher, current, suggestion("a"))
        XCTAssertEqual(builds, 1)
    }

    func testAFailedPublishOrBuildIsRetried() async {
        let publisher = makePublisher(); let current = source(UUID())
        await update(publisher, current, suggestion("a"), error: URLError(.unknown))
        await update(publisher, current, nil)
        await update(publisher, current, suggestion("a"))
        XCTAssertEqual(builds, 3)
        XCTAssertEqual(published, [suggestion("a")])
    }

    func testLockingAbandonsWorkThatHasNotBuiltYet() async {
        let publisher = makePublisher()
        let work = publisher.update(source: source(UUID())) { self.builds += 1; return [] } publish: { _ in true }
        publisher.stop()
        await work?.value
        XCTAssertEqual(builds, 0)
    }

    /// Items go A, B, then back to A while B is still being sent. The system
    /// will hold B, so A has to be sent again.
    func testRevertingDuringAPublishSendsTheOriginalAgain() async {
        let publisher = makePublisher()
        await update(publisher, source(UUID()), suggestion("a"))
        let started = expectation(description: "publishing B"); var release: CheckedContinuation<Void, Never>?
        let sending = publisher.update(source: source(UUID())) { self.suggestion("b") } publish: {
            await withCheckedContinuation { release = $0; started.fulfill() }
            self.published.append($0); return true
        }
        await fulfillment(of: [started], timeout: 5)
        let revert = publisher.update(source: source(UUID())) { self.suggestion("a") } publish: { self.published.append($0); return true }
        await revert?.value
        release?.resume()
        await sending?.value
        XCTAssertEqual(published.filter { $0 == suggestion("a") }.count, 2)
    }
}

/// ``VaultSession/itemsRevision`` stands in for comparing every item, so it
/// must change with any item and with nothing else.
@MainActor
final class ItemsRevisionTests: XCTestCase {
    private func item(_ name: String, tags: [String] = []) -> VaultItem {
        VaultItem(id: "1", type: .login, name: name, username: nil, uri: nil, notes: nil, encryptedPassword: "2.a",
            favorite: false, folderId: nil, revisionDate: nil, encryptedTotp: nil, firstURIMatch: nil,
            extraEncryptedURIs: [], passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
            card: nil, identity: nil, fido2Credentials: nil, attachments: nil, collectionIds: nil, tags: tags, searchableFields: [])
    }
    private func session(_ items: [VaultItem]) throws -> VaultSession {
        VaultSession(client: nil, accessToken: nil, profileId: "p", userKey: try .generate(), email: "e", items: items, folders: [])
    }

    func testRevisionFollowsTheItems() throws {
        var session = try session([item("A")])
        let first = session.itemsRevision
        session.accessToken = "renewed"
        session.folders = [VaultFolder(id: "f", name: "F")]
        session.allItems = [item("A")] // a sync that brought the same items
        XCTAssertEqual(session.itemsRevision, first)
        session.allItems = [item("A", tags: ["work"])]
        let second = session.itemsRevision
        XCTAssertNotEqual(second, first)
        session.allItems = [item("A")]
        XCTAssertFalse([first, second].contains(session.itemsRevision), "a revision is never reused")
        XCTAssertNotEqual(try self.session([item("A")]).itemsRevision, session.itemsRevision)
    }
}
