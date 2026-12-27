import SwiftUI

/// A privacy-preserving default icon for vault entries: the entry's initial
/// on a tinted rounded square, colored deterministically from the name.
///
/// This stands in for the website favicons other clients fetch — favicon
/// lookups leak the vault's domains off-device, which the project's privacy
/// posture rules out. The color derives from a stable hash (not `hashValue`,
/// which is seeded per launch), so an entry keeps its color across launches.
/// Shared by the app's vault list and the AutoFill extension's picker.
public struct MonogramIcon: View {
    public let name: String
    public let fallbackSystemImage: String
    public let size: CGFloat
    /// Whether the tile sits on an accent-colored fill (a selected row on the
    /// Mac). The hashed colors can match the accent, so the tile turns white
    /// like the text beside it.
    public let onAccent: Bool

    public init(name: String, fallbackSystemImage: String = "key.fill", size: CGFloat = 32, onAccent: Bool = false) {
        self.name = name
        self.fallbackSystemImage = fallbackSystemImage
        self.size = size
        self.onAccent = onAccent
    }

    public var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                .fill(color.opacity(onAccent ? 0.24 : 0.16))
            if let initial {
                Text(initial)
                    .font(.system(size: size * 0.48, weight: .semibold, design: .rounded))
                    .foregroundStyle(color)
            } else {
                Image(systemName: fallbackSystemImage)
                    .font(.system(size: size * 0.42))
                    .foregroundStyle(color)
            }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }

    private var initial: String? {
        guard let first = name.trimmingCharacters(in: .whitespacesAndNewlines).first else { return nil }
        return String(first).uppercased()
    }

    private var color: Color {
        onAccent ? .white : Self.palette[Int(Self.stableHash(name) % UInt64(Self.palette.count))]
    }

    private static let palette: [Color] = [
        .blue, .indigo, .purple, .teal, .green, .orange, .pink, .cyan,
    ]

    /// djb2 over UTF-8: stable across launches and OS versions.
    static func stableHash(_ string: String) -> UInt64 {
        var hash: UInt64 = 5381
        for byte in string.utf8 {
            hash = hash &* 33 &+ UInt64(byte)
        }
        return hash
    }
}
