import SwiftUI

/// The icon for a vault item: a user-set **custom icon** when the item has one,
/// otherwise the website favicon / monogram (`WebsiteIcon`). Custom icons
/// decrypt from the local cache (or download once and refill it) via the model.
/// See `docs/design/CUSTOM_ICONS_SECURITY.md`.
struct ItemIconView: View {
    let item: VaultItem
    /// Whether the item carries a user-set icon attachment. Passed as a leaf
    /// value instead of the whole `AppModel` so a row's identity doesn't churn
    /// whenever unrelated model state changes (see `VaultItemRow`).
    let hasCustomIcon: Bool
    /// Loads the decrypted custom-icon bytes on demand.
    let loadIconData: @MainActor (VaultItem) async -> Data?
    let iconsBaseURL: URL?
    var size: CGFloat = 34
    /// Whether the icon sits on an accent-colored fill (see `MonogramIcon`).
    var onAccent = false

    /// The decrypted custom icon, tagged with its item id so a recycled row
    /// never shows the previous item's icon.
    @State private var custom: (itemId: String, image: Image)?

    var body: some View {
        Group {
            if let custom, custom.itemId == item.id {
                custom.image
                    .resizable()
                    .interpolation(.high)
                    .scaledToFit()
                    .frame(width: size, height: size)
                    .clipShape(RoundedRectangle(cornerRadius: size * 0.26, style: .continuous))
            } else {
                WebsiteIcon(
                    name: item.name,
                    uri: item.uri,
                    iconsBaseURL: iconsBaseURL,
                    fallbackSystemImage: item.iconName,
                    size: size,
                    onAccent: onAccent
                )
            }
        }
        // A user-set custom icon is meaningful state, so it's announced
        // (Round 22, AX-3); the favicon/monogram stays decorative — the
        // adjacent item name conveys identity.
        .accessibilityHidden(custom?.itemId != item.id)
        .accessibilityLabel("Custom icon")
        .accessibilityIdentifier("item-custom-icon")
        // Reload when the item *or its attachments* change — so setting/removing
        // an icon on the currently-open item updates immediately. Keying on
        // `item.id` alone missed that (the id doesn't change on a set), leaving
        // the detail header stale until you navigated away and back.
        .task(id: reloadKey) {
            guard hasCustomIcon else {
                custom = nil
                return
            }
            if let data = await loadIconData(item), let image = Self.image(from: data) {
                custom = (item.id, image)
            } else {
                custom = nil
            }
        }
    }

    /// Changes whenever the item or its attachment set changes (an icon added,
    /// removed, or swapped alters an attachment id).
    private var reloadKey: String {
        item.id + "|" + (item.attachments ?? []).map(\.id).joined(separator: ",")
    }

    private static func image(from data: Data) -> Image? {
        #if canImport(UIKit)
        return UIImage(data: data).map(Image.init(uiImage:))
        #elseif canImport(AppKit)
        return NSImage(data: data).map(Image.init(nsImage:))
        #else
        return nil
        #endif
    }
}
