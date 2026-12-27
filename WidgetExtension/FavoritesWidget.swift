import SwiftUI
import WardenShared
import WidgetKit

/// iWarden's widgets. Per docs/design/WIDGETS_SECURITY.md this target links
/// ONLY WardenShared (no vault/crypto/store modules, no keychain access) — it
/// can read the non-secret favorites sidecar and nothing else. No secrets,
/// no TOTP, Home Screen families only.
@main
struct iWardenWidgets: WidgetBundle {
    var body: some Widget {
        FavoritesWidget()
    }
}

private let appGroupIdentifier = "group.net.1x0.iWarden"

struct FavoritesEntry: TimelineEntry {
    let date: Date
    let items: [FavoritesSnapshot.Item]
}

struct FavoritesProvider: TimelineProvider {
    func placeholder(in context: Context) -> FavoritesEntry {
        FavoritesEntry(date: .now, items: [
            .init(id: "0", name: "Bank"), .init(id: "1", name: "Email"), .init(id: "2", name: "GitHub"),
        ])
    }

    func getSnapshot(in context: Context, completion: @escaping (FavoritesEntry) -> Void) {
        completion(FavoritesEntry(date: .now, items: read()))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<FavoritesEntry>) -> Void) {
        // One entry, never auto-refreshed: the app reloads timelines when the
        // favorites set changes, so there is no polling and no schedule that
        // could serialize stale data.
        completion(Timeline(entries: [FavoritesEntry(date: .now, items: read())], policy: .never))
    }

    private func read() -> [FavoritesSnapshot.Item] {
        FavoritesSnapshot.read(appGroupIdentifier: appGroupIdentifier).items
    }
}

/// A Home-Screen launcher: favorite item names that deep-link into the app.
/// Never offered as an accessory (Lock Screen) family — that surface has no
/// gate at all.
struct FavoritesWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "net.1x0.iWarden.Favorites", provider: FavoritesProvider()) { entry in
            FavoritesWidgetView(entry: entry)
                .containerBackground(.fill.tertiary, for: .widget)
        }
        .configurationDisplayName("Favorites")
        .description("Open a favorite item in iWarden. Shows names only, never passwords or codes.")
        .supportedFamilies([.systemSmall, .systemMedium])
    }
}

struct FavoritesWidgetView: View {
    let entry: FavoritesEntry
    @Environment(\.widgetFamily) private var family

    private var maxItems: Int { family == .systemSmall ? 3 : 6 }

    /// Rows actually shown: everything when the favorites fit the family
    /// cap, else the first cap−1 so the trailing "+N more" row has a slot
    /// and truncation is visible instead of silent (UX-50).
    private var visibleItems: ArraySlice<FavoritesSnapshot.Item> {
        entry.items.prefix(entry.items.count > maxItems ? maxItems - 1 : maxItems)
    }

    private var overflowCount: Int { entry.items.count - visibleItems.count }

    var body: some View {
        if entry.items.isEmpty {
            VStack(spacing: 4) {
                Image(systemName: "star")
                    .foregroundStyle(.secondary)
                Text("No favorites")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            // A tap opens the app so the empty tile is a way in, not a dead
            // end (UX-49). The bare scheme URL carries no item id;
            // AppModel.open ignores it, so the app just comes to the
            // foreground in whatever state it's in.
            .widgetURL(URL(string: "iwarden://"))
        } else {
            VStack(alignment: .leading, spacing: 6) {
                Text("iWarden")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
                ForEach(visibleItems) { item in
                    Link(destination: URL(string: "iwarden://item/\(item.id)")!) {
                        Label(item.name, systemImage: "key.fill")
                            .font(.footnote)
                            .lineLimit(1)
                            // Redact names on a locked device. (Display-side
                            // only; the sidecar itself carries no secrets.)
                            .privacySensitive()
                    }
                }
                if overflowCount > 0 {
                    Text("+\(overflowCount) more")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .privacySensitive()
                }
                Spacer(minLength: 0)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
