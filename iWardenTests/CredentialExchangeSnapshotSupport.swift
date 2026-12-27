#if os(macOS)
import AppKit
import SwiftUI
import XCTest

/// Apple-native snapshot assertion for credential transfer UI, the macOS
/// sibling of SnapshotSupport. Kept in the test target so no rendering or
/// comparison machinery ships in the app. Matches the extension harness.
///
/// Renders the view in an offscreen `NSWindow` via `NSHostingController`
/// at a fixed 2x scale in light appearance and compares RGBA pixels against
/// a reference PNG committed under `__Snapshots__/` next to the test file.
///
/// These snapshots run locally only: Xcode Cloud's `swift test` machines
/// aren't pinned to a macOS point release the way the iOS simulator is, so
/// the tests skip when `CI` is set instead of false-failing on glyph
/// drift. Record with IWARDEN_RECORD_SNAPSHOTS=1 (`swift test` fails on
/// purpose while recording).
@MainActor
func assertMacSnapshot(
    of view: some View,
    named name: String,
    size: CGSize,
    tolerance: Double = 0.02,
    file: StaticString = #filePath,
    line: UInt = #line
) throws {
    try XCTSkipIf(
        ProcessInfo.processInfo.environment["CI"] != nil,
        "mac snapshots are recorded and verified locally"
    )

    let host = NSHostingController(
        rootView: view
            .formStyle(.grouped)
            .frame(width: size.width, height: size.height)
            .background(Color(nsColor: .windowBackgroundColor))
            .environment(\.colorScheme, .light)
            .environment(\.displayScale, 2)
            .environment(\.locale, Locale(identifier: "en_US"))
    )
    let window = NSWindow(
        contentRect: CGRect(origin: .zero, size: size),
        styleMask: [.borderless],
        backing: .buffered,
        defer: false
    )
    window.appearance = NSAppearance(named: .aqua)
    window.colorSpace = .sRGB
    window.contentViewController = host
    window.setContentSize(size)
    host.view.frame = CGRect(origin: .zero, size: size)
    defer { window.orderOut(nil) }
    window.layoutIfNeeded()
    // Let List/Form finish their asynchronous layout before capturing.
    RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.3))

    guard let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: Int(size.width) * 2,
        pixelsHigh: Int(size.height) * 2,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .calibratedRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    ) else {
        XCTFail("failed to create bitmap for \(name)", file: file, line: line)
        return
    }
    rep.size = size
    host.view.cacheDisplay(in: host.view.bounds, to: rep)
    guard let actualPNG = rep.representation(using: .png, properties: [:]) else {
        XCTFail("failed to render \(name)", file: file, line: line)
        return
    }

    let directory = URL(fileURLWithPath: "\(file)")
        .deletingLastPathComponent()
        .appendingPathComponent("__Snapshots__")
    let reference = directory.appendingPathComponent("\(name).png")

    if ProcessInfo.processInfo.environment["IWARDEN_RECORD_SNAPSHOTS"] == "1" {
        // Export generated references through XCTest's result bundle. The app
        // keeps its normal file permissions and cannot write the checkout.
        try? FileManager.default.removeItem(at: FileManager.default.temporaryDirectory.appendingPathComponent("iwarden-credential-snapshots"))
        XCTContext.runActivity(named: "record \(name)") { activity in
            let attachment = XCTAttachment(data: actualPNG, uniformTypeIdentifier: "public.png")
            attachment.name = name; attachment.lifetime = .keepAlways
            activity.add(attachment)
        }
        XCTFail("recorded \(name) in XCTest attachments — review and rerun without IWARDEN_RECORD_SNAPSHOTS", file: file, line: line)
        return
    }

    let bundled = Bundle(for: CredentialSnapshotBundle.self).url(forResource: name, withExtension: "png")
    guard let referenceData = try? Data(contentsOf: bundled ?? reference) else {
        XCTFail(
            "missing reference \(name).png at \(reference.path) — record with IWARDEN_RECORD_SNAPSHOTS=1",
            file: file, line: line
        )
        return
    }

    switch comparePNGs(reference: referenceData, actual: actualPNG, tolerance: tolerance) {
    case .match:
        return
    case .failure(let reason):
        XCTContext.runActivity(named: "snapshot mismatch: \(name)") { activity in
            let attachment = XCTAttachment(data: actualPNG, uniformTypeIdentifier: "public.png")
            attachment.name = "\(name)-actual"
            attachment.lifetime = .keepAlways
            activity.add(attachment)
        }
        XCTFail("snapshot \(name) \(reason)", file: file, line: line)
    }
}

private final class CredentialSnapshotBundle: NSObject {}

private enum SnapshotComparison {
    case match
    case failure(String)
}

/// Pixel comparison with local jitter tolerance: an actual pixel counts as
/// differing only when *no* reference pixel within a 2px Chebyshev radius
/// matches it (all RGBA channels within 8/255), absorbing 1–2px layout
/// rounding drift while added/removed/recolored content still fails.
private func comparePNGs(reference: Data, actual: Data, tolerance: Double) -> SnapshotComparison {
    guard let referencePixels = rgbaPixels(from: reference),
          let actualPixels = rgbaPixels(from: actual) else {
        return .failure("could not decode PNGs")
    }
    guard referencePixels.width == actualPixels.width,
          referencePixels.height == actualPixels.height else {
        return .failure(
            "size mismatch: reference \(referencePixels.width)x\(referencePixels.height), "
                + "actual \(actualPixels.width)x\(actualPixels.height)"
        )
    }
    let width = referencePixels.width
    let height = referencePixels.height
    let shiftRadius = 2
    var differing = 0
    referencePixels.bytes.withUnsafeBytes { ref in
        actualPixels.bytes.withUnsafeBytes { act in
            for y in 0..<height {
                for x in 0..<width {
                    let a = (y * width + x) * 4
                    var matched = false
                    search: for dy in -shiftRadius...shiftRadius {
                        let ny = y + dy
                        guard ny >= 0, ny < height else { continue }
                        for dx in -shiftRadius...shiftRadius {
                            let nx = x + dx
                            guard nx >= 0, nx < width else { continue }
                            let r = (ny * width + nx) * 4
                            if abs(Int(ref[r]) - Int(act[a])) <= 8,
                               abs(Int(ref[r + 1]) - Int(act[a + 1])) <= 8,
                               abs(Int(ref[r + 2]) - Int(act[a + 2])) <= 8,
                               abs(Int(ref[r + 3]) - Int(act[a + 3])) <= 8 {
                                matched = true
                                break search
                            }
                        }
                    }
                    if !matched { differing += 1 }
                }
            }
        }
    }
    let total = width * height
    let fraction = Double(differing) / Double(max(total, 1))
    if fraction > tolerance {
        return .failure(String(format: "differs on %.2f%% of pixels (tolerance %.2f%%)", fraction * 100, tolerance * 100))
    }
    return .match
}

private struct PixelBuffer {
    let width: Int
    let height: Int
    let bytes: [UInt8]
}

private func rgbaPixels(from png: Data) -> PixelBuffer? {
    guard let image = NSBitmapImageRep(data: png)?.cgImage else { return nil }
    let width = image.width
    let height = image.height
    var bytes = [UInt8](repeating: 0, count: width * height * 4)
    let context = bytes.withUnsafeMutableBytes { raw -> CGContext? in
        CGContext(
            data: raw.baseAddress,
            width: width,
            height: height,
            bitsPerComponent: 8,
            bytesPerRow: width * 4,
            space: CGColorSpace(name: CGColorSpace.sRGB)!,
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        )
    }
    guard let context else { return nil }
    context.draw(image, in: CGRect(x: 0, y: 0, width: width, height: height))
    return PixelBuffer(width: width, height: height, bytes: bytes)
}
#endif
