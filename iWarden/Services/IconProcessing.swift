import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

/// Turns a user-picked image into a safe custom icon: **downscaled** to an icon
/// size and **re-encoded to PNG**, which strips all source metadata (EXIF, GPS,
/// maker notes) by construction — the output is a fresh PNG of decoded pixels
/// with no properties copied over. The caller then encrypts the result under the
/// account user key. See `docs/design/CUSTOM_ICONS_SECURITY.md`.
enum IconProcessing {
    /// Longest edge of the stored icon. Small on purpose (icons render tiny).
    static let maxDimension = 256
    /// Hard cap on the encoded PNG, so a pathological input can't bloat the
    /// cache. A 256×256 PNG is far under this.
    static let maxBytes = 256 * 1024

    enum IconError: Error, Equatable {
        case undecodable
        case tooLarge
    }

    /// Downscale `data` to a ≤`maxDimension` PNG with no metadata.
    static func makeIconPNG(from data: Data, maxDimension: Int = maxDimension) throws -> Data {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil) else {
            throw IconError.undecodable
        }
        let thumbnailOptions: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,   // bake in orientation
            kCGImageSourceThumbnailMaxPixelSize: maxDimension,
        ]
        guard let thumbnail = CGImageSourceCreateThumbnailAtIndex(source, 0, thumbnailOptions as CFDictionary) else {
            throw IconError.undecodable
        }
        let output = NSMutableData()
        guard let destination = CGImageDestinationCreateWithData(
            output, UTType.png.identifier as CFString, 1, nil
        ) else {
            throw IconError.undecodable
        }
        // Passing nil properties writes no metadata — the strip is here.
        CGImageDestinationAddImage(destination, thumbnail, nil)
        guard CGImageDestinationFinalize(destination) else {
            throw IconError.undecodable
        }
        let png = output as Data
        guard png.count <= maxBytes else { throw IconError.tooLarge }
        return png
    }
}
