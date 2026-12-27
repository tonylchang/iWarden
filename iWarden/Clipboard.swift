import UniformTypeIdentifiers
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

@MainActor
enum Clipboard {
    /// How long a copied secret may sit on the pasteboard.
    static let expiry: TimeInterval = 60

    /// Local-only pasteboard entry that self-clears after 60 seconds, so
    /// secrets don't linger or sync to other devices.
    ///
    /// iOS enforces both properties in the system: `.localOnly` keeps the item
    /// off Universal Clipboard and `.expirationDate` survives the app being
    /// killed. AppKit offers neither, so the macOS path reconstructs them —
    /// see ``clearIfPending()`` for why a timer alone is not enough.
    static func copyExpiring(_ value: String) {
        #if canImport(UIKit)
        UIPasteboard.general.setItems(
            [[UTType.utf8PlainText.identifier: value]],
            options: [
                .localOnly: true,
                .expirationDate: Date().addingTimeInterval(expiry),
            ]
        )
        #elseif canImport(AppKit)
        let pasteboard = NSPasteboard.general
        // `.currentHostOnly` is the closest AppKit analogue of iOS's
        // `.localOnly`: it keeps the contents off Universal Clipboard rather
        // than merely discouraging sync.
        pasteboard.prepareForNewContents(with: .currentHostOnly)
        // `org.nspasteboard.ConcealedType` marks the item transient/sensitive
        // so clipboard managers keep it out of history.
        pasteboard.setString(value, forType: .string)
        pasteboard.setString(value, forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))

        pendingChangeCount = pasteboard.changeCount
        installTerminationObserverIfNeeded()
        // Wall time, not `DispatchTime`: the mach clock pauses while the Mac
        // sleeps, so a lid-close inside the window would stretch it.
        DispatchQueue.main.asyncAfter(wallDeadline: .now() + expiry) {
            MainActor.assumeIsolated { clearIfPending() }
        }
        #endif
    }

    /// Clears the pasteboard if the secret this type last wrote is still on it.
    ///
    /// The 60-second timer only fires while the process is alive, so on macOS
    /// quitting (or crashing) inside the window would otherwise leave a
    /// plaintext password on the system pasteboard indefinitely, readable by
    /// every later process. Call this from vault lock and app termination too;
    /// the `changeCount` guard makes it a no-op if the user has copied
    /// something else since, so it can never clobber unrelated clipboard data.
    static func clearIfPending() {
        #if canImport(AppKit)
        guard let pending = pendingChangeCount else { return }
        pendingChangeCount = nil
        guard NSPasteboard.general.changeCount == pending else { return }
        NSPasteboard.general.clearContents()
        #endif
    }

    #if canImport(AppKit)
    /// `changeCount` of the last secret written here, or nil when the
    /// pasteboard no longer holds one of ours.
    private static var pendingChangeCount: Int?
    private static var installedTerminationObserver = false

    private static func installTerminationObserverIfNeeded() {
        guard !installedTerminationObserver else { return }
        installedTerminationObserver = true
        NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { _ in
            MainActor.assumeIsolated { clearIfPending() }
        }
    }
    #endif
}
