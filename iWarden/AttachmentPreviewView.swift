import PDFKit
import SwiftUI

#if os(macOS)
import AppKit
typealias PlatformImage = NSImage
#else
import UIKit
typealias PlatformImage = UIImage
#endif

/// The attachment types iWarden can preview **in memory**, decided from the
/// decrypted filename's extension (attachments carry no MIME type). Anything
/// else is not previewed — the user keeps the explicit Save flow — so no
/// decrypted content is ever written to disk for a preview. See
/// `docs/design/ATTACHMENT_PREVIEW_SECURITY.md`.
enum AttachmentPreviewKind {
    case image, pdf, text, unsupported

    static func of(fileName: String) -> AttachmentPreviewKind {
        switch (fileName as NSString).pathExtension.lowercased() {
        case "png", "jpg", "jpeg", "gif", "heic", "heif", "bmp", "tiff", "tif", "webp":
            return .image
        case "pdf":
            return .pdf
        case "txt", "log", "csv", "json", "md", "markdown", "xml", "yaml", "yml", "text":
            return .text
        default:
            return .unsupported
        }
    }
}

/// A previewable attachment: the decrypted bytes, held only for the lifetime of
/// the preview sheet and released on dismiss. Never cached, persisted, or copied
/// to the pasteboard.
struct AttachmentPreviewPayload: Identifiable {
    let id = UUID()
    let fileName: String
    let data: Data
}

/// Renders a decrypted attachment **directly from `Data`** — no temp file, no
/// QuickLook-by-URL, nothing on disk. View-only: no copy/share/open-in.
struct AttachmentPreviewView: View {
    let payload: AttachmentPreviewPayload
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            content
                .safeAreaInset(edge: .bottom) {
                    // The byte size confirms the file loaded even when the
                    // content barely registers (a pixel-sized image).
                    Text(byteSize)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                        .background(.bar)
                }
                .sheetTitle(payload.fileName)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Done") { dismiss() }
                    }
                }
        }
    }

    private var byteSize: String {
        Int64(payload.data.count).formatted(.byteCount(style: .file))
    }

    @ViewBuilder
    private var content: some View {
        switch AttachmentPreviewKind.of(fileName: payload.fileName) {
        case .image:
            if let image = PlatformImage(data: payload.data) {
                imagePreview(image)
            } else {
                unrenderable
            }
        case .pdf:
            if let document = PDFDocument(data: payload.data) {
                PDFPreview(document: document)
            } else {
                unrenderable
            }
        case .text:
            if let text = String(data: payload.data, encoding: .utf8) {
                ScrollView {
                    // View-only: no `.textSelection` — Save is the way to get the
                    // content out, keeping preview a pure read (see security note).
                    Text(text)
                        .font(.system(.body, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding()
                }
            } else {
                unrenderable
            }
        case .unsupported:
            unrenderable
        }
    }

    /// How far past its natural size an image may be blown up when it's
    /// smaller than the sheet — enough that small icons stay legible without
    /// stretching a pixel-sized file into an unrecognizable field of blur.
    private static let upscaleCap: CGFloat = 4

    /// Scaled to fit the sheet, centered, and never enlarged beyond
    /// `upscaleCap` times the image's natural size.
    private func imagePreview(_ image: PlatformImage) -> some View {
        Image(platformImage: image)
            .resizable()
            .scaledToFit()
            .frame(
                maxWidth: image.size.width * Self.upscaleCap,
                maxHeight: image.size.height * Self.upscaleCap
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .accessibilityLabel("Image attachment: \(payload.fileName)")
    }

    private var unrenderable: some View {
        ContentUnavailableView(
            "Can't preview this file",
            systemImage: "doc.questionmark",
            description: Text("Use Save to open it in another app.")
        )
    }
}

private extension Image {
    init(platformImage: PlatformImage) {
        #if os(macOS)
        self.init(nsImage: platformImage)
        #else
        self.init(uiImage: platformImage)
        #endif
    }
}

/// A PDFKit view backed by an in-memory `PDFDocument` (no file URL).
#if os(macOS)
private struct PDFPreview: NSViewRepresentable {
    let document: PDFDocument
    func makeNSView(context: Context) -> PDFView {
        let view = PDFView()
        view.autoScales = true
        view.document = document
        return view
    }
    func updateNSView(_ view: PDFView, context: Context) { view.document = document }
}
#else
private struct PDFPreview: UIViewRepresentable {
    let document: PDFDocument
    func makeUIView(context: Context) -> PDFView {
        let view = PDFView()
        view.autoScales = true
        view.document = document
        return view
    }
    func updateUIView(_ view: PDFView, context: Context) { view.document = document }
}
#endif
