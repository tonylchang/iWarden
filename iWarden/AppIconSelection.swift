import SwiftUI
#if os(iOS)
import UIKit
#endif

/// Keeps the app icon matched to the picked accent (``AccentChoice``) on
/// iOS/iPadOS — every accent has an icon: the key mark on that accent's
/// gradient, shipped as alternate `.icon` files registered via
/// `ASSETCATALOG_COMPILER_ALTERNATE_APPICON_NAMES`.
///
/// Only an **explicitly picked** accent moves the icon. The shipped primary
/// is deliberately graphite rather than the default accent (grape): graphite
/// is the one color that sits next to any accent on the surfaces that can
/// never follow the picker — above all macOS's Touch ID sheet, which always
/// badges the bundle icon. A fresh install therefore shows the grape-tinted
/// app with the neutral graphite icon until the user touches the picker.
///
/// **macOS deliberately does not follow at all.** The OS has no persistent
/// alternate-icon API; a runtime `applicationIconImage` swap paints only
/// after launch (every launch would flash graphite → accent) and reaches
/// only the Dock, leaving it the lone accent-colored icon among the system
/// surfaces that always show the bundle icon (Touch ID sheet, Finder,
/// notifications). The Mac stays graphite everywhere instead. watchOS has
/// no alternate icons and stays on the default too.
enum AppIconSelection {
    /// The accent whose icon ships as the primary `AppIcon` asset.
    static let primary: AccentChoice = .graphite

    /// The bundled alternate-icon name, or `nil` for the primary icon.
    static func alternateIconName(for choice: AccentChoice) -> String? {
        choice == primary ? nil : "AppIcon-\(choice.label)"
    }

    /// Applies an accent's icon; no-op outside iOS/iPadOS.
    @MainActor
    static func apply(_ choice: AccentChoice) {
        #if os(iOS)
        guard UIApplication.shared.supportsAlternateIcons else { return }
        let name = alternateIconName(for: choice)
        // Skip the no-op call: setting even the same icon again makes the
        // system announce the change.
        guard UIApplication.shared.alternateIconName != name else { return }
        UIApplication.shared.setAlternateIconName(name)
        #endif
    }

    /// iOS launch re-sync: an accent picked before the icon tracked it (or
    /// while the icon call failed) would otherwise stay mismatched forever.
    /// Reads the raw stored value, not `AccentChoice.stored`: the
    /// default-accent fallback must NOT drag the icon off the graphite
    /// primary (that would even announce an icon change on a fresh
    /// install's first launch).
    @MainActor
    static func applyStored() {
        guard let raw = UserDefaults.standard.string(forKey: AccentChoice.storageKey),
              let picked = AccentChoice(rawValue: raw) else { return }
        apply(picked)
    }
}
