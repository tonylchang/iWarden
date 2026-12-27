import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers
import XCTest
@testable import iWarden

/// Covers `IconProcessing` — the downscale + re-encode that turns a user image
/// into a metadata-free icon. The EXIF/GPS-strip invariant (CUSTOM_ICONS review
/// invariant 1) is the security-critical one and is pinned here.
final class IconProcessingTests: XCTestCase {
    /// A JPEG carrying EXIF + GPS metadata, built via ImageIO so the strip test
    /// has real metadata to remove.
    private func jpegWithMetadata(width: Int = 512, height: Int = 512) throws -> Data {
        let context = CGContext(
            data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0,
            space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        )!
        context.setFillColor(CGColor(red: 0.8, green: 0.2, blue: 0.2, alpha: 1))
        context.fill(CGRect(x: 0, y: 0, width: width, height: height))
        let image = context.makeImage()!

        let output = NSMutableData()
        let destination = CGImageDestinationCreateWithData(
            output, UTType.jpeg.identifier as CFString, 1, nil
        )!
        let properties: [CFString: Any] = [
            kCGImagePropertyExifDictionary: [
                kCGImagePropertyExifDateTimeOriginal: "2026:07:22 10:00:00",
                kCGImagePropertyExifUserComment: "secret location note",
            ],
            kCGImagePropertyGPSDictionary: [
                kCGImagePropertyGPSLatitude: 37.7749,
                kCGImagePropertyGPSLongitude: 122.4194,
            ],
        ]
        CGImageDestinationAddImage(destination, image, properties as CFDictionary)
        XCTAssertTrue(CGImageDestinationFinalize(destination))
        return output as Data
    }

    private func properties(of data: Data) -> [CFString: Any] {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any]
        else { return [:] }
        return props
    }

    func testStripsExifAndGpsMetadata() throws {
        let input = try jpegWithMetadata()
        // Sanity: the input really does carry EXIF + GPS.
        let inputProps = properties(of: input)
        XCTAssertNotNil(inputProps[kCGImagePropertyExifDictionary], "input should have EXIF")
        XCTAssertNotNil(inputProps[kCGImagePropertyGPSDictionary], "input should have GPS")

        let icon = try IconProcessing.makeIconPNG(from: input)
        let outProps = properties(of: icon)

        // Location is the critical leak: GPS must be entirely gone.
        XCTAssertNil(outProps[kCGImagePropertyGPSDictionary], "the icon must carry no GPS")
        // Camera/make/model/software (TIFF) must be gone.
        XCTAssertNil(outProps[kCGImagePropertyTIFFDictionary], "the icon must carry no TIFF/camera metadata")
        // ImageIO may synthesize a bare {Exif} with only PixelX/YDimension; the
        // *sensitive* source fields (capture time, free-text comment) must not
        // survive.
        if let exif = outProps[kCGImagePropertyExifDictionary] as? [CFString: Any] {
            XCTAssertNil(exif[kCGImagePropertyExifDateTimeOriginal], "no capture timestamp")
            XCTAssertNil(exif[kCGImagePropertyExifUserComment], "no user comment")
            // ImageIO synthesizes only benign technical fields (dimensions,
            // color space) — no capture/location/device data.
            let benign: Set<CFString> = [
                kCGImagePropertyExifPixelXDimension,
                kCGImagePropertyExifPixelYDimension,
                kCGImagePropertyExifColorSpace,
            ]
            XCTAssertTrue(
                exif.keys.allSatisfy { benign.contains($0) },
                "any residual EXIF holds only benign technical fields: \(exif.keys)"
            )
        }
    }

    func testDownscalesToMaxDimension() throws {
        let icon = try IconProcessing.makeIconPNG(from: try jpegWithMetadata(width: 1024, height: 768))
        let source = CGImageSourceCreateWithData(icon as CFData, nil)!
        let image = CGImageSourceCreateImageAtIndex(source, 0, nil)!
        XCTAssertLessThanOrEqual(image.width, IconProcessing.maxDimension)
        XCTAssertLessThanOrEqual(image.height, IconProcessing.maxDimension)
        XCTAssertTrue(image.width == IconProcessing.maxDimension || image.height == IconProcessing.maxDimension,
                      "the long edge scales to the max")
    }

    func testOutputIsPNG() throws {
        let icon = try IconProcessing.makeIconPNG(from: try jpegWithMetadata())
        let source = CGImageSourceCreateWithData(icon as CFData, nil)!
        XCTAssertEqual(CGImageSourceGetType(source) as String?, UTType.png.identifier)
    }

    func testRejectsUndecodableData() {
        XCTAssertThrowsError(try IconProcessing.makeIconPNG(from: Data("not an image".utf8))) { error in
            XCTAssertEqual(error as? IconProcessing.IconError, .undecodable)
        }
    }
}
