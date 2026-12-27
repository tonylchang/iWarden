import WidgetKit

/// Asks the system to rebuild the app's widget timelines.
///
/// This lives in WardenShared, not the app target, on purpose: WidgetKit adds
/// SwiftUI extensions, so importing it into the app module widens the
/// overload set the type-checker weighs for every heavy `body` in the app
/// (several of which sit near the solver's budget). Confining `import
/// WidgetKit` to this separately-compiled module keeps the app's overload
/// set lean — the app links WardenShared and calls this API without ever
/// importing WidgetKit. WardenShared is the natural home: it is already the
/// app↔widget bridge, and WidgetKit is a system framework (no third-party
/// runtime dependency, and no vault/crypto surface added).
public enum WidgetRefresh {
    /// Rebuilds all widget timelines. Called by the app after the favorites
    /// sidecar changes (write or clear) so the Favorites launcher reflects the
    /// new set promptly rather than waiting for a scheduled reload.
    public static func reloadAll() {
        WidgetCenter.shared.reloadAllTimelines()
    }
}
