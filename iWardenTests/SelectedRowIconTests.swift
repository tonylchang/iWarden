#if os(macOS)
import AppKit
import SwiftUI
import WardenVault
import XCTest
@testable import iWarden

/// A selected Mac row is filled with the accent color. The initial on its tile
/// must stand out from that fill, whatever color the item's name gives it.
@MainActor
final class SelectedRowIconTests: XCTestCase {
    func testInitialStandsOutOnEveryAccent() throws {
        // Names hash to a palette color; these spread across the palette.
        let names = ["Alder Bank", "Alder Visa", "Bluebird Air", "Cedar Mail", "Home Address", "Maple Grocer",
                     "Demo Login", "Kite Cloud", "Orchard Code", "Tidewater Energy", "Redwood Payroll", "Lantern Video"]
        for accent in AccentChoice.allCases {
            for name in names {
                let row = ZStack {
                    accent.color
                    MonogramIcon(name: name, size: 80, onAccent: true)
                }
                .frame(width: 80, height: 80)
                .environment(\.colorScheme, .light)
                let renderer = ImageRenderer(content: row)
                let bitmap = NSBitmapImageRep(cgImage: try XCTUnwrap(renderer.cgImage))
                XCTAssertTrue(hasWhitePixel(bitmap), "\(name) is hard to see on \(accent.label)")
            }
        }
    }

    func testRowPassesItsSelectionToTheIcon() throws {
        XCTAssertTrue(try rowHasWhiteInitial(selected: true))
        XCTAssertFalse(try rowHasWhiteInitial(selected: false))
    }

    private func rowHasWhiteInitial(selected: Bool) throws -> Bool {
        let item = VaultItem(
            id: "item", type: .login, name: "Alder Bank", username: nil,
            uri: nil, notes: nil, encryptedPassword: nil, favorite: false,
            folderId: nil, revisionDate: "2026-11-01T00:00:00Z",
            encryptedTotp: nil, firstURIMatch: nil, extraEncryptedURIs: [],
            passwordHistory: nil, customFields: nil, reprompt: nil, organizationId: nil,
            card: nil, identity: nil, fido2Credentials: nil, attachments: nil, collectionIds: nil,
            tags: [], searchableFields: []
        )
        let row = VaultItemRow(item: item, hasPendingChange: false, hasCustomIcon: false,
                               loadIconData: { _ in nil }, iconsBaseURL: nil, selected: selected)
            .frame(width: 300, height: Theme.macListRowHeight)
            .background(AccentChoice.grape.color)
            .environment(\.colorScheme, .light)
        let image = try XCTUnwrap(ImageRenderer(content: row).cgImage)
        // The icon tile only; the text beside it is white too.
        let tile = try XCTUnwrap(image.cropping(to: CGRect(x: 0, y: 0, width: Int(Theme.tileSize), height: image.height)))
        return hasWhitePixel(NSBitmapImageRep(cgImage: tile))
    }

    private func hasWhitePixel(_ bitmap: NSBitmapImageRep) -> Bool {
        for x in 0..<bitmap.pixelsWide {
            for y in 0..<bitmap.pixelsHigh {
                guard let color = bitmap.colorAt(x: x, y: y)?.usingColorSpace(.sRGB) else { continue }
                if min(color.redComponent, color.greenComponent, color.blueComponent) > 0.95 { return true }
            }
        }
        return false
    }
}
#endif
