#if canImport(UIKit)
import SwiftUI
import UIKit
import XCTest

/// Minimal Apple-native snapshot assertion (STACK.md excludes third-party
/// frameworks, and Apple ships no snapshot comparator).
///
/// Renders the view inside a real `UIWindow` (via `UIHostingController`),
/// captures it with `drawHierarchy(in:afterScreenUpdates:)` at a fixed 2x
/// scale in light mode, and compares RGBA pixels against a reference PNG
/// committed under `__Snapshots__/` next to the test file. The window is
/// load-bearing: `ImageRenderer` silently draws `Form`/`List`-backed views
/// — most of this app — as SwiftUI's "unsupported view" placeholder, so a
/// renderer-based snapshot of those views guards nothing. Comparison is
/// tolerance-based so antialiasing drift between OS point releases doesn't
/// false-fail; real layout/content changes exceed the tolerance
/// immediately.
///
/// Recording: run the `iWarden-RecordSnapshots` test plan to (re)write
/// references —
///
///     xcodebuild test -project iWarden.xcodeproj -scheme iWarden \
///         -testPlan iWarden-RecordSnapshots \
///         -destination 'platform=iOS Simulator,name=iPhone 17 Pro'
///
/// (it sets `IWARDEN_RECORD_SNAPSHOTS=1` for the test process). The
/// assertion fails on purpose while recording so a recording run can never
/// pass CI. Record on the pinned simulator model and OS (see
/// docs/XCODE_CLOUD.md).
///
/// These verify locally and skip on Xcode Cloud: its virtualized machines
/// render materials and bar chrome differently from a real Mac's GPU, which
/// fails every Form-based snapshot while flat views pass byte-identically.
/// CI detection is the absent source checkout — the path `#filePath` bakes
/// in doesn't exist on the cloud test machines.
@MainActor
func assertSnapshot(
    of view: some View,
    named name: String,
    size: CGSize,
    tolerance: Double = 0.02,
    file: StaticString = #filePath,
    line: UInt = #line
) throws {
    let sourceDirectory = URL(fileURLWithPath: "\(file)").deletingLastPathComponent()
    try XCTSkipUnless(
        FileManager.default.fileExists(atPath: sourceDirectory.path),
        "snapshots are recorded and verified locally; this machine has no source checkout"
    )
    // Pin every environment input that affects layout, not just
    // rasterization: Xcode Cloud's machines produced a render with the text
    // block shifted 2px against identical glyphs, i.e. layout rounding
    // divergence from unpinned environment defaults.
    // The opaque backdrop comes after the fixed frame so the canvas is
    // always fully painted. `ignoresSafeArea` keeps the device's status-bar
    // and home-indicator insets out of the capture, so small snapshots
    // aren't pushed around by whichever simulator hosts the test.
    let host = UIHostingController(
        rootView: view
            .frame(width: size.width, height: size.height)
            .background(Color.white)
            .environment(\.colorScheme, .light)
            .environment(\.displayScale, 2)
            .environment(\.locale, Locale(identifier: "en_US"))
            .dynamicTypeSize(.large)
            .ignoresSafeArea()
    )
    host.view.backgroundColor = .white

    guard let scene = UIApplication.shared.connectedScenes
        .compactMap({ $0 as? UIWindowScene })
        .first else {
        XCTFail("no window scene to render \(name) in — snapshot tests need the hosted test runner", file: file, line: line)
        return
    }
    let window = UIWindow(windowScene: scene)
    window.frame = CGRect(origin: .zero, size: size)
    window.rootViewController = host
    window.overrideUserInterfaceStyle = .light
    window.makeKeyAndVisible()
    defer { window.isHidden = true }
    window.layoutIfNeeded()

    // Form/List lay out asynchronously, and a fixed settle delay is
    // timing-sensitive on slow CI machines (captured mid-layout renders).
    // Capture until two consecutive renders are byte-identical instead —
    // fast when the content settles quickly, patient when the VM is slow.
    func capture() -> Data? {
        let format = UIGraphicsImageRendererFormat()
        format.scale = 2
        let image = UIGraphicsImageRenderer(bounds: window.bounds, format: format).image { _ in
            window.drawHierarchy(in: window.bounds, afterScreenUpdates: true)
        }
        return image.pngData()
    }

    var actual: Data?
    for _ in 0..<20 {
        RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.15))
        let next = capture()
        if next != nil, next == actual { break }
        actual = next
    }
    guard let actualPNG = actual else {
        XCTFail("failed to render \(name)", file: file, line: line)
        return
    }

    let directory = sourceDirectory.appendingPathComponent("__Snapshots__")
    let reference = directory.appendingPathComponent("\(name).png")

    if ProcessInfo.processInfo.environment["IWARDEN_RECORD_SNAPSHOTS"] == "1" {
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            try actualPNG.write(to: reference)
            XCTFail("recorded \(name) — rerun without IWARDEN_RECORD_SNAPSHOTS", file: file, line: line)
        } catch {
            XCTFail("failed to record \(name): \(error)", file: file, line: line)
        }
        return
    }

    guard let referenceData = try? Data(contentsOf: reference) else {
        XCTFail(
            "missing reference \(name).png at \(reference.path) — record with the iWarden-RecordSnapshots test plan",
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

private enum SnapshotComparison {
    case match
    case failure(String)
}

/// Pixel comparison with local jitter tolerance: an actual pixel counts as
/// differing only when *no* reference pixel within a 2px Chebyshev radius
/// matches it (all RGBA channels within 8/255). The neighborhood search
/// absorbs the 1–2px layout-rounding drift observed between otherwise
/// identical environments (Xcode Cloud vs. local), while added, removed, or
/// recolored content still has no nearby match and fails. The snapshot
/// fails when more than `tolerance` of pixels differ.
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
    guard let image = UIImage(data: png)?.cgImage else { return nil }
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
