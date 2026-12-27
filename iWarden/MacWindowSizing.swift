#if os(macOS)
import AppKit
import SwiftUI

/// Grows the vault window to its intended size on unlock. The auth screens
/// shrink-wrap the window at 440pt, and the scene's `defaultSize` only
/// applies on first launch — so without this, the locked→unlocked transition
/// leaves the vault at the split view's minimum (~900pt wide) instead of
/// `Theme.vaultWindowSize`. On lock the window shrinks back naturally via
/// `authWindowFrame()`.
@MainActor
enum MacWindowSizing {
    /// Grows the key window to at least ``Theme/vaultWindowSize``, anchored
    /// at its top-left corner (the standard zoom anchor, so the title bar
    /// doesn't jump) and clamped to the screen. Grow-only: a user-enlarged
    /// window keeps its size, and neither dimension ever shrinks.
    static func growToVaultSize() {
        // Deferred a tick so it lands after SwiftUI's own content-driven
        // resize of the unlock transition (which would otherwise re-snap
        // the window to the split view's minimum over this frame).
        DispatchQueue.main.async {
            guard let window = NSApp.keyWindow ?? NSApp.mainWindow else { return }
            let current = window.frame
            var frame = current
            frame.size.width = max(current.width, Theme.vaultWindowSize.width)
            frame.size.height = max(current.height, Theme.vaultWindowSize.height)
            guard frame.size != current.size else { return }
            // AppKit origins are bottom-left; keep the top edge in place.
            frame.origin.y = current.maxY - frame.height
            if let visible = (window.screen ?? NSScreen.main)?.visibleFrame {
                frame.origin.x = max(min(frame.origin.x, visible.maxX - frame.width), visible.minX)
                frame.origin.y = max(frame.origin.y, visible.minY)
            }
            window.setFrame(frame, display: true, animate: true)
        }
    }
}
#endif
