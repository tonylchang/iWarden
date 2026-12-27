#if os(macOS)
import Foundation
import WardenAPI
import WardenSecurity

// The macOS menu-bar quick-access surface (MenuBarView). The menu never holds
// secret material: it renders only non-secret item summaries and asks the
// model to copy a field straight to the expiring clipboard. Every path here
// re-checks the unlock gate and the master-password re-prompt flag, so the
// menu can't surface or copy anything the main window wouldn't — a menu is
// just another entry point behind the same locks.
extension AppModel {
    /// A non-secret row for the quick-access list. Deliberately carries no
    /// password, TOTP seed, or code — only whether those fields exist, so the
    /// view can lay out (and disable) its copy affordances without ever
    /// touching plaintext.
    struct MenuBarItem: Identifiable {
        let id: String
        let name: String
        let subtitle: String
        let symbol: String
        let hasUsername: Bool
        let hasPassword: Bool
        let hasTotp: Bool
        /// The item's `reprompt == 1` flag. Its secret copies are gated off in
        /// the menu (a menu shortcut must not bypass the master-password
        /// re-prompt the detail view enforces); the row routes to the app
        /// instead.
        let needsReprompt: Bool
        let authorization: SessionAuthorization
    }

    /// SF Symbol for an item's type in the quick-access list (nil type — older
    /// cached items — reads as a login, the common case).
    private static func symbol(for type: CipherType?) -> String {
        switch type {
        case .login, .none: "key.fill"
        case .secureNote: "note.text"
        case .card: "creditcard"
        case .identity: "person.text.rectangle"
        case .sshKey: "terminal"
        }
    }

    /// Whether the menu bar has a vault to show. `false` while signed out or
    /// locked — the view shows its locked state and offers to open the app.
    var isMenuBarVaultAvailable: Bool { isUnlocked }

    /// Non-secret rows for the quick-access list, filtered by `query`. An empty
    /// query shows favorites (falling back to everything when none are marked),
    /// so opening the menu lands on the items the user reaches for most.
    /// Returns `[]` unless unlocked. Archived and trashed items are excluded by
    /// `session.items`.
    func menuBarItems(matching query: String, limit: Int = 50) -> [MenuBarItem] {
        guard case .unlocked(let session) = state else { return [] }
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let base: [VaultItem]
        if trimmed.isEmpty {
            let favorites = session.items.filter(\.favorite)
            base = favorites.isEmpty ? session.items : favorites
        } else {
            let query = SearchQuery(trimmed)
            base = session.items.filter { $0.matchesSearch(query) }
        }
        return base
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
            .prefix(limit)
            .map { item in
                MenuBarItem(
                    id: item.id,
                    name: item.name,
                    subtitle: item.username ?? "",
                    symbol: Self.symbol(for: item.type),
                    hasUsername: !(item.username ?? "").isEmpty,
                    hasPassword: item.encryptedPassword != nil,
                    hasTotp: session.totpGenerator(for: item) != nil,
                    needsReprompt: item.reprompt == 1,
                    authorization: session.authorization
                )
            }
    }
}
#endif
