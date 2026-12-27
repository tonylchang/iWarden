#if os(iOS)
import SwiftUI
import UIKit
import WardenAPI
import WardenCrypto
import WardenVault
import XCTest
@testable import iWarden

/// On iPad, iOS 27 puts the list's title beside its toolbar buttons. The
/// buttons must leave it enough room.
@MainActor
final class VaultListTitlePadTests: XCTestCase {
    func testTitleFitsBesideTheToolbarButtons() async throws {
        try XCTSkipUnless(UIDevice.current.userInterfaceIdiom == .pad, "Covers the iPad's columns")
        guard #available(iOS 27, *) else { throw XCTSkip("Earlier versions show a large title below the buttons") }
        // Signed in and with a tag, so every toolbar button shows.
        let environment = ServerEnvironment.selfHosted(try XCTUnwrap(URL(string: "http://127.0.0.1:9")))
        let items = (0..<5).map { index in
            VaultItem(
                id: "item-\(index)", type: .login, name: "Service \(index)", username: "user\(index)@example.test",
                uri: nil, notes: nil, encryptedPassword: nil, favorite: false,
                folderId: nil, revisionDate: "2026-11-01T00:00:00Z",
                encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
                passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
                card: nil, identity: nil, fido2Credentials: nil, attachments: nil, collectionIds: nil,
                tags: ["Family"], searchableFields: []
            )
        }
        let session = VaultSession(
            client: WardenClient(environment: environment), accessToken: "token", profileId: "title-profile",
            userKey: try SymmetricCryptoKey.generate(), email: "title@example.test", items: items, folders: []
        )
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.rootViewController = UIHostingController(rootView: VaultView(model: AppModel(), session: session))
        window.makeKeyAndVisible()
        defer { window.isHidden = true }
        try await Task.sleep(for: .seconds(2))

        let titles = navigationBars(in: window).flatMap(labels).filter { $0.text == "All Items" && isShown($0) }
        XCTAssertFalse(titles.isEmpty, "No visible title")
        for title in titles {
            XCTAssertGreaterThanOrEqual(title.bounds.width + 1, title.intrinsicContentSize.width, "The title is cut off")
        }

        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in
            window.drawHierarchy(in: window.bounds, afterScreenUpdates: true)
        }
        let attachment = XCTAttachment(image: image)
        attachment.name = "iPad vault"
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    private func isShown(_ view: UIView) -> Bool {
        sequence(first: view, next: \.superview).allSatisfy { !$0.isHidden && $0.alpha > 0.01 }
    }

    private func navigationBars(in view: UIView) -> [UINavigationBar] {
        ((view as? UINavigationBar).map { [$0] } ?? []) + view.subviews.flatMap(navigationBars)
    }

    private func labels(in view: UIView) -> [UILabel] {
        ((view as? UILabel).map { [$0] } ?? []) + view.subviews.flatMap(labels)
    }
}
#endif
