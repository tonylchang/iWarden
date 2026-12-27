import CryptoKit
import SwiftUI
import WardenAPI
import WardenVault

/// User setting and storage for website icons. Stored in the shared App
/// Group suite so the AutoFill extension can honor it too.
enum WebsiteIcons {
    static let showKey = "iwarden.show-website-icons"
    static let appGroup = "group.net.1x0.iWarden"
    static var defaults: UserDefaults { UserDefaults(suiteName: appGroup) ?? .standard }
}

/// The registrable host for an icon lookup, or nil when the URI has none.
///
/// Memoized: every visible list row calls this on every render, and
/// `URLComponents` parsing is a real per-row cost. Pure function of the URI
/// string, so the cache can't go stale. Bounded (the vault's distinct URIs are
/// the working set; the cap only guards a pathological session).
private final class IconDomainCache: @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String: String?] = [:]
    private var order: [String] = []
    private static let limit = 4096

    func value(for uri: String, compute: () -> String?) -> String? {
        lock.lock()
        if let cached = values[uri] {
            lock.unlock()
            return cached
        }
        lock.unlock()
        let computed = compute()
        lock.lock()
        if values[uri] == nil {
            values[uri] = computed
            order.append(uri)
            if order.count > Self.limit {
                values.removeValue(forKey: order.removeFirst())
            }
        }
        lock.unlock()
        return computed
    }
}

private let iconDomainCache = IconDomainCache()

func iconDomain(fromURI uri: String) -> String? {
    iconDomainCache.value(for: uri) {
        var value = uri.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !value.isEmpty else { return nil }
        if !value.contains("://") { value = "https://" + value }
        guard let host = URLComponents(string: value)?.host, !host.isEmpty else { return nil }
        return host
    }
}

/// Memory- and disk-cached website icons fetched from the account's server
/// icon service (`iconsBaseURL/<domain>/icon.png`). A shared actor so
/// repeated rows and the detail view reuse one fetch per domain.
actor IconCache {
    static let shared = IconCache()

    private var memory: [String: Data] = [:]
    private var inFlight: [String: Task<Data?, Never>] = [:]
    private let directory: URL?
    private let session: URLSession

    init() {
        let fileManager = FileManager.default
        directory = (fileManager
            .containerURL(forSecurityApplicationGroupIdentifier: WebsiteIcons.appGroup)?
            .appendingPathComponent("Library/Caches/WebsiteIcons", isDirectory: true)
            ?? fileManager.urls(for: .cachesDirectory, in: .userDomainMask).first?
            .appendingPathComponent("WebsiteIcons", isDirectory: true))
        if let directory { try? fileManager.createDirectory(at: directory, withIntermediateDirectories: true) }

        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 15
        session = URLSession(configuration: configuration)
    }

    /// PNG data for `domain` from memory, disk, or a network fetch; nil when
    /// the server has no icon or the fetch fails.
    func icon(domain: String, iconsBaseURL: URL) async -> Data? {
        if let cached = memory[domain] { return cached }
        if let disk = diskData(domain) {
            memory[domain] = disk
            return disk
        }
        if let existing = inFlight[domain] { return await existing.value }

        let url = iconsBaseURL.appendingPathComponent(domain).appendingPathComponent("icon.png")
        let session = session
        let task = Task<Data?, Never> {
            guard let (data, response) = try? await session.data(from: url),
                  let http = response as? HTTPURLResponse, http.statusCode == 200,
                  !data.isEmpty, data.count < 512 * 1024 else { return nil }
            return data
        }
        inFlight[domain] = task
        let data = await task.value
        inFlight[domain] = nil
        if let data {
            memory[domain] = data
            writeDisk(domain, data)
        }
        return data
    }

    /// Removes every cached icon, in memory and on disk.
    ///
    /// The cache is per-device, not per-account, and outlives a session, so it
    /// has to be cleared explicitly on sign-out and account removal — the user
    /// is told their cached vault was removed from the device, and the icon
    /// directory must not outlive that.
    func clearAll() {
        memory.removeAll()
        inFlight.removeAll()
        if let directory {
            try? FileManager.default.removeItem(at: directory)
            try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        }
    }

    /// Cache file for `domain`, named by digest rather than by the domain
    /// itself.
    ///
    /// A directory listing of plaintext `<domain>.png` names is an index of
    /// every site the user holds credentials for — precisely the metadata the
    /// vault keeps as `EncString` ciphertext at rest, sitting unencrypted
    /// beside it. Hashing does not hide a *guessed* domain (the space is
    /// enumerable), but it does stop the directory from enumerating the vault
    /// for whoever reads the container.
    private func fileURL(_ domain: String) -> URL? {
        let digest = SHA256.hash(data: Data(domain.utf8))
        let name = digest.compactMap { String(format: "%02x", $0) }.joined()
        return directory?.appendingPathComponent("\(name).png")
    }

    private func diskData(_ domain: String) -> Data? {
        fileURL(domain).flatMap { try? Data(contentsOf: $0) }
    }

    private func writeDisk(_ domain: String, _ data: Data) {
        if let file = fileURL(domain) { try? data.write(to: file) }
    }
}

/// Shared store of decoded website icons keyed by domain, deliberately
/// *not* observable: each ``WebsiteIcon`` keeps its own per-row state, so an
/// icon finishing anywhere doesn't re-render every row in the list (with a
/// shared observed dictionary that was O(rows) invalidations per load).
/// Concurrent loads for one domain still collapse to a single fetch, in
/// ``IconCache``.
@MainActor
final class IconStore {
    static let shared = IconStore()

    private var images: [String: Image] = [:]

    /// A synchronous cache read so an already-loaded icon renders on the
    /// first frame — no monogram flash when a list cell is recycled.
    func cachedImage(for domain: String) -> Image? { images[domain] }

    /// Drops the decoded icons and the backing disk cache. The keys here are
    /// vault domains, so this belongs with the rest of the sign-out teardown.
    func clearAll() {
        images.removeAll()
        Task { await IconCache.shared.clearAll() }
    }

    /// The decoded icon for `domain`, fetching and caching it if needed.
    func image(domain: String, iconsBaseURL: URL) async -> Image? {
        if let cached = images[domain] { return cached }
        guard let data = await IconCache.shared.icon(domain: domain, iconsBaseURL: iconsBaseURL),
              let decoded = Image(platformData: data) else { return nil }
        images[domain] = decoded
        return decoded
    }
}

/// A vault item's icon: the site's favicon from the trusted server icon
/// service when enabled and available, otherwise the colored monogram. The
/// fetch is gated on the user's "Show Website Icons" setting, so no request
/// is made unless the user opted in.
struct WebsiteIcon: View {
    let name: String
    let uri: String?
    let iconsBaseURL: URL?
    var fallbackSystemImage = "key.fill"
    var size: CGFloat = 34
    var onAccent = false

    @AppStorage(WebsiteIcons.showKey, store: WebsiteIcons.defaults) private var showIcons = true
    /// This row's resolved icon, tagged with its domain so a recycled cell
    /// never shows the previous item's icon while the new one loads.
    @State private var loaded: LoadedIcon?

    private struct LoadedIcon {
        let domain: String
        let image: Image
    }

    var body: some View {
        Group {
            if showIcons, let domain, let image = displayImage(for: domain) {
                image
                    .resizable()
                    .interpolation(.high)
                    .scaledToFit()
                    .frame(width: size, height: size)
                    .clipShape(RoundedRectangle(cornerRadius: size * 0.26, style: .continuous))
            } else {
                MonogramIcon(name: name, fallbackSystemImage: fallbackSystemImage, size: size, onAccent: onAccent)
            }
        }
        // Purely decorative in every context — the adjacent item name conveys
        // identity. Hide both branches so a downloaded favicon behaves like the
        // monogram fallback (which hides itself).
        .accessibilityHidden(true)
        .task(id: loadKey) {
            guard showIcons, let domain, let iconsBaseURL else { return }
            if let image = await IconStore.shared.image(domain: domain, iconsBaseURL: iconsBaseURL) {
                loaded = LoadedIcon(domain: domain, image: image)
            }
        }
    }

    private func displayImage(for domain: String) -> Image? {
        if let loaded, loaded.domain == domain { return loaded.image }
        return IconStore.shared.cachedImage(for: domain)
    }

    private var domain: String? { uri.flatMap(iconDomain(fromURI:)) }

    private var loadKey: String {
        "\(showIcons)|\(domain ?? "")|\(iconsBaseURL?.absoluteString ?? "")"
    }
}
