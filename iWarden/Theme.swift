import SwiftUI
#if os(macOS)
import AppKit
#endif

/// The app's visual identity — the "Harbor" design language: a calm,
/// card-forward look (floating rounded surfaces, app-icon-style item tiles,
/// generous spacing, soft depth) with a single user-selectable **accent**
/// (see ``AccentChoice``) as the one bit of personalization. Type stays SF;
/// neutrals track the system so Dynamic Type and contrast keep working.
enum Theme {
    /// The currently-selected accent color, for the rare explicit accent fill
    /// outside SwiftUI's `.tint` (which drives the app from the root). Resolved
    /// from `UserDefaults` so it tracks the picker — **never** use
    /// `Color.accentColor` for this: on macOS that's the static `AccentColor`
    /// asset (grape), not the picked accent. In a view, prefer reading the accent
    /// reactively with `@AppStorage(AccentChoice.storageKey)`.
    static var accent: Color { AccentChoice.stored.color }

    /// Max width for centered auth forms, so sign-in isn't a full-bleed form
    /// on a wide window. Applied by ``authCardWidth()``.
    static let authCardWidth: CGFloat = 380

    /// The vault window's intended size on macOS: the scene's `defaultSize`
    /// (first launch) and the unlock-transition growth (``MacWindowSizing``)
    /// share it so they can never disagree.
    static let vaultWindowSize = CGSize(width: 1100, height: 720)

    // MARK: Harbor tokens

    /// A raised card surface (item rows, detail sections). White in light,
    /// a hair above the ground in dark.
    static let cardSurface = Color(light: .white, dark: Color(hex: 0x191D24))
    /// The hairline that defines a card edge where shadow alone is too subtle
    /// (notably in dark mode).
    static let cardStroke = Color(light: Color(hex: 0x141C2D, alpha: 0.06),
                                  dark: Color(hex: 0xFFFFFF, alpha: 0.07))
    /// The ground the Harbor cards float on — a touch deeper and cooler than
    /// the system grouped background, so white cards separate by contrast
    /// (the primary cue) with the shadow only as a subtle lift.
    static let harborGround = Color(light: Color(hex: 0xE7EAEF), dark: Color(hex: 0x0B0E13))

    /// A tight "contact" shadow — small, directional, close under the card.
    /// This is what makes a card read as *floating* rather than sitting on a
    /// darker band; it stays small enough that `List` doesn't clip it away.
    static let cardShadowContact = Color(light: Color(hex: 0x0E1A2E, alpha: 0.16),
                                         dark: .black.opacity(0.35))
    /// A faint ambient halo layered under the contact shadow.
    static let cardShadowAmbient = Color(light: Color(hex: 0x0E1A2E, alpha: 0.07),
                                         dark: .black.opacity(0.18))

    static let cardRadius: CGFloat = 18
    static let cardShadowRadius: CGFloat = 12
    static let cardShadowY: CGFloat = 5
    static let sectionGap: CGFloat = 14

    /// The colored, app-icon-style item tile.
    static let tileSize: CGFloat = 40
    static let heroTileSize: CGFloat = 46
    static let tileRadius: CGFloat = 12

    static let rowVerticalPadding: CGFloat = 11
    #if os(macOS)
    /// Vertical padding inside a macOS item list row.
    static let macRowVerticalPadding: CGFloat = 5
    /// Vertical inset (top plus bottom) macOS adds around an inset-list row.
    static let macListRowInset: CGFloat = 8
    /// The laid-out height of a macOS item list row. The list uses it as its
    /// minimum, which is also its estimate for rows it hasn't drawn yet, so
    /// it must equal the real height (see `VaultItemListPane`).
    static let macListRowHeight = tileSize + 2 * macRowVerticalPadding + macListRowInset
    #endif
    static let contentInset: CGFloat = 16
}

extension Color {
    /// A dynamic color that resolves per the current light/dark appearance.
    init(light: Color, dark: Color) {
        #if os(iOS)
        self = Color(UIColor { $0.userInterfaceStyle == .dark ? UIColor(dark) : UIColor(light) })
        #elseif os(macOS)
        self = Color(NSColor(name: nil) { appearance in
            appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? NSColor(dark) : NSColor(light)
        })
        #else
        self = light
        #endif
    }

    /// 0xRRGGBB literal, optional alpha.
    init(hex: UInt32, alpha: Double = 1) {
        self.init(
            .sRGB,
            red: Double((hex >> 16) & 0xFF) / 255,
            green: Double((hex >> 8) & 0xFF) / 255,
            blue: Double(hex & 0xFF) / 255,
            opacity: alpha
        )
    }
}

extension View {
    /// Seats a scrolling screen (Form/List) on the Harbor ground: hides the
    /// system grouped backdrop and paints the deeper Harbor ground so grouped
    /// sections read as cards floating on the same ground as the vault list.
    func harborScreen() -> some View {
        scrollContentBackground(.hidden)
            .background(Theme.harborGround.ignoresSafeArea())
    }

    /// Harbor's inter-section rhythm for grouped Forms. `listSectionSpacing`
    /// is iOS/watchOS-only, so this is a no-op on macOS (which keeps its own
    /// default grouped spacing) rather than breaking the shared build.
    @ViewBuilder
    func harborSectionSpacing() -> some View {
        #if os(iOS)
        listSectionSpacing(Theme.sectionGap)
        #else
        self
        #endif
    }

    /// Wraps content as a Harbor card: rounded surface, hairline, soft shadow.
    func harborCard(radius: CGFloat = Theme.cardRadius) -> some View {
        background(Theme.cardSurface, in: RoundedRectangle(cornerRadius: radius, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: radius, style: .continuous)
                    .strokeBorder(Theme.cardStroke, lineWidth: 0.75)
            )
            .shadow(color: Theme.cardShadowContact, radius: 3, y: 1.5)
            .shadow(color: Theme.cardShadowAmbient, radius: 7, y: 3)
    }
}

/// The user-selectable accent — the app's one bit of personalization. Applied
/// app-wide via `.tint` at the root; persisted raw under ``storageKey``.
/// Each case carries a light and a dark variant so contrast holds on both a
/// white card and a dark one.
enum AccentChoice: String, CaseIterable, Identifiable {
    case ocean, indigo, teal, forest, grape, rose, tangerine, graphite

    static let storageKey = "iwarden.accent"
    static let `default`: AccentChoice = .grape

    var id: String { rawValue }

    var label: String {
        switch self {
        case .ocean: "Ocean"
        case .indigo: "Indigo"
        case .teal: "Teal"
        case .forest: "Forest"
        case .grape: "Grape"
        case .rose: "Rose"
        case .tangerine: "Tangerine"
        case .graphite: "Graphite"
        }
    }

    /// The accent's raw light/dark pair. Single source for the dynamic
    /// ``color``, the app-icon gradients (each icon runs dark → light, bright
    /// corner to deep), and the alternate-icon `.icon` files, which bake the
    /// same two values — regenerate them if a pair changes.
    var hexes: (light: UInt32, dark: UInt32) {
        switch self {
        case .ocean: (0x0F6FFF, 0x4A94FF)
        case .indigo: (0x5B4BD6, 0x8676F2)
        case .teal: (0x0E9F8F, 0x1FD1BE)
        case .forest: (0x1E9E52, 0x3ED37F)
        case .grape: (0x8A3FD1, 0xB478F0)
        case .rose: (0xE0417A, 0xFF6FA0)
        case .tangerine: (0xE8720C, 0xFF9F45)
        case .graphite: (0x4A5568, 0x9AA6B8)
        }
    }

    var color: Color {
        Color(light: Color(hex: hexes.light), dark: Color(hex: hexes.dark))
    }

    /// Resolves the persisted choice from `UserDefaults`, falling back to the
    /// default for an unset/unknown value.
    static var stored: AccentChoice {
        UserDefaults.standard.string(forKey: storageKey).flatMap(AccentChoice.init) ?? .default
    }
}

extension View {
    /// Centers the sign-in/lock form at a card width on regular-width iPad;
    /// compact iPhone keeps the standard edge-to-edge form. On macOS the
    /// *window* is sized to the auth content instead (``authWindowFrame()``),
    /// so the form fills it edge-to-edge with no dead space or backdrop seam.
    func authCardWidth() -> some View {
        modifier(AuthCardWidthModifier())
    }

    /// macOS: fixes the auth screens' width and lets the (otherwise greedy)
    /// Form adopt its content's ideal height via `fixedSize`. Combined with
    /// the scene's `.windowResizability(.contentSize)`, the window then
    /// shrink-wraps each auth screen with no dead space below the form —
    /// growing for the taller two-factor state and the vault, and shrinking
    /// back for the shorter sign-in/unlock states. A previous fixed height
    /// left ~200px of empty space under the shorter screens. No-op on iOS.
    @ViewBuilder
    func authWindowFrame() -> some View {
        #if os(macOS)
        frame(width: 440)
            .fixedSize(horizontal: false, vertical: true)
        #else
        self
        #endif
    }
}

private struct AuthCardWidthModifier: ViewModifier {
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    private var isWide: Bool { horizontalSizeClass == .regular }
    #else
    private let isWide = false
    #endif

    func body(content: Content) -> some View {
        if isWide {
            content
                .frame(maxWidth: Theme.authCardWidth)
                .frame(maxWidth: .infinity)
                // Extend the Harbor ground to the window edges so the
                // narrowed form doesn't sit on a mismatched background.
                .background(Theme.harborGround.ignoresSafeArea())
        } else {
            content
        }
    }
}

extension Theme {
    /// The grouped-form backdrop for each platform.
    static var groupedBackground: Color {
        #if os(iOS)
        Color(.systemGroupedBackground)
        #else
        Color(.windowBackgroundColor)
        #endif
    }
}

/// User-selectable appearance: follow the system, or force light/dark.
/// Persisted raw under ``storageKey``; ContentView applies it at the root
/// via `preferredColorScheme`.
enum AppAppearance: String, CaseIterable, Identifiable {
    case system, light, dark

    static let storageKey = "iwarden.appearance"

    var id: String { rawValue }

    var label: String {
        switch self {
        case .system: "System"
        case .light: "Light"
        case .dark: "Dark"
        }
    }

    var systemImage: String {
        switch self {
        case .system: "circle.lefthalf.filled"
        case .light: "sun.max"
        case .dark: "moon"
        }
    }

    /// nil follows the system appearance.
    var colorScheme: ColorScheme? {
        switch self {
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }

    #if os(macOS)
    /// The AppKit override, applied app-wide via `NSApp.appearance`:
    /// per-window `preferredColorScheme` doesn't reliably reset every
    /// split-view column back to the system appearance when returning to
    /// nil, leaving a mixed light/dark window.
    var nsAppearance: NSAppearance? {
        switch self {
        case .system: nil
        case .light: NSAppearance(named: .aqua)
        case .dark: NSAppearance(named: .darkAqua)
        }
    }
    #endif
}

/// The app's lock-shield mark in a tinted rounded square. The wordmark and
/// this mark anchor the sign-in and lock screens.
struct BrandMark: View {
    var size: CGFloat = 60

    var body: some View {
        Image(systemName: "lock.shield.fill")
            .font(.system(size: size * 0.56, weight: .medium))
            .foregroundStyle(.tint)
            .frame(width: size, height: size)
            .background(
                .tint.opacity(0.14),
                in: RoundedRectangle(cornerRadius: size * 0.26, style: .continuous)
            )
            .accessibilityHidden(true)
    }
}

/// Rounded-semibold heading — the friendly-but-secure register used for the
/// wordmark and key titles. Text-style based so it tracks Dynamic Type.
extension Font {
    static func wardenTitle(_ style: Font.TextStyle) -> Font {
        .system(style, design: .rounded, weight: .semibold)
    }
}
