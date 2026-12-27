import Foundation

/// A plaintext list of favorite vault items shared with the Home Screen
/// widget through the App Group container.
///
/// This is DELIBERATELY not vault content in the cryptographic sense — it is
/// the same non-secret metadata (item names + record ids) the app already
/// publishes to the OS AutoFill store via `updateCredentialIdentities()`,
/// scoped here to the user's favorited items. It carries **no secrets** (no
/// passwords, TOTP seeds, notes, or URIs), and the widget target links this
/// module ONLY — never WardenVault/WardenStore/WardenCrypto — so a widget
/// process has no path to keys or ciphertext.
///
/// Lifecycle mirrors the AutoFill identity store: written on unlock/sync,
/// left in place while the vault is locked (so the widget stays useful — and
/// exactly the exposure QuickType already accepts), and removed on sign-out.
public struct FavoritesSnapshot: Codable, Equatable, Sendable {
    public struct Item: Codable, Equatable, Sendable, Identifiable {
        public let id: String
        public let name: String
        public init(id: String, name: String) {
            self.id = id
            self.name = name
        }
    }

    public var items: [Item]

    public init(items: [Item]) {
        self.items = items
    }

    private static let fileName = "favorites-widget.json"

    private static func url(appGroupIdentifier: String) -> URL? {
        FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: appGroupIdentifier)?
            .appending(path: fileName)
    }

    /// Writes the snapshot (app side). A nil/empty write and `clear` both
    /// leave the widget with nothing to show.
    public static func write(_ snapshot: FavoritesSnapshot, appGroupIdentifier: String) {
        guard var url = url(appGroupIdentifier: appGroupIdentifier),
              let data = try? JSONEncoder().encode(snapshot) else { return }
        // Protection stops at "until first unlock": WidgetKit reloads a
        // timeline while the device is locked, so Complete would break the
        // widget. The contents are item *names*, not secrets.
        #if os(iOS)
        try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        #else
        try? data.write(to: url, options: [.atomic])
        #endif

        // Backup exclusion is not optional the way file protection is. The
        // App Group container *is* backed up — which is exactly why
        // `VaultStore.hardenStoreFile` excludes the store and its journals —
        // and these are decrypted vault item names, which the Bitwarden model
        // treats as end-to-end encrypted content. An unencrypted device backup
        // is in the threat model, so they must not ride along in one.
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? url.setResourceValues(values)
    }

    /// Removes the snapshot (sign-out).
    public static func clear(appGroupIdentifier: String) {
        guard let url = url(appGroupIdentifier: appGroupIdentifier) else { return }
        try? FileManager.default.removeItem(at: url)
    }

    /// Reads the snapshot (widget side). Empty when absent or unreadable.
    public static func read(appGroupIdentifier: String) -> FavoritesSnapshot {
        guard let url = url(appGroupIdentifier: appGroupIdentifier),
              let data = try? Data(contentsOf: url),
              let snapshot = try? JSONDecoder().decode(FavoritesSnapshot.self, from: data) else {
            return FavoritesSnapshot(items: [])
        }
        return snapshot
    }
}
