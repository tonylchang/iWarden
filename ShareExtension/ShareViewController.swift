import os
import SwiftUI
import UniformTypeIdentifiers
import WardenVault

#if os(iOS)
import UIKit
typealias SharePlatformViewController = UIViewController
#else
import AppKit
typealias SharePlatformViewController = NSViewController
#endif

/// Lifecycle breadcrumbs — the Round 10 failure dismissed with an empty log
/// interval, so trace the key transitions to diagnose a repeat.
private let shareLog = Logger(subsystem: "net.1x0.iWarden.Share", category: "lifecycle")

/// The share-sheet entry point ("Save to iWarden"): reads the shared page's
/// URL and title, then hosts the unlock + save form. The vault is the same
/// shared App Group container the app and AutoFill extension use.
final class ShareViewController: SharePlatformViewController {
    private var model: ShareModel?
    private var didStart = false
    /// Whether the extension context has been completed/cancelled. Ensures we
    /// finish it exactly once and — critically — that we finish it at all, so
    /// the host reaps the extension process instead of leaving it running.
    private var finished = false

    #if os(macOS)
    override func loadView() {
        view = NSView(frame: NSRect(x: 0, y: 0, width: 420, height: 480))
        preferredContentSize = NSSize(width: 420, height: 480)
    }
    #endif

    override func viewDidLoad() {
        super.viewDidLoad()
        shareLog.log("viewDidLoad")
        // Mount the SwiftUI UI *synchronously* so the sheet is never blank and
        // its Escape/Cancel handler (inside ShareView) is live immediately.
        // The shared page's URL/title stream in afterward and prefill the
        // form, which isn't visible until after unlock anyway.
        let model = makeModel()
        self.model = model
        mount(ShareView(model: model))
        Task { await loadSharedPage(into: model) }
        shareLog.log("viewDidLoad: mounted")
    }

    // Start the model — including any automatic biometric prompt — only once
    // the sheet is actually on screen. Launching an LAContext prompt from
    // viewDidLoad (before presentation) raced the host's own presentation and
    // could tear the whole share sheet down before it rendered.
    private func startOnce() {
        guard !didStart, let model else { return }
        didStart = true
        shareLog.log("viewDidAppear: starting model")
        model.start()
    }

    #if os(macOS)
    override func viewDidAppear() {
        super.viewDidAppear()
        startOnce()
    }

    override func viewDidDisappear() {
        super.viewDidDisappear()
        finish(completed: false)
    }
    #else
    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        startOnce()
    }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        finish(completed: false)
    }
    #endif

    /// Completes the extension request exactly once. `viewDidDisappear` calls
    /// this too, so a dismissal by *any* means (Escape, clicking away, the
    /// window closing) finishes the context — otherwise the host keeps the
    /// extension process alive indefinitely (Round 11 A.2).
    private func finish(completed: Bool) {
        guard !finished else { return }
        finished = true
        shareLog.log("finish(completed: \(completed))")
        if completed {
            extensionContext?.completeRequest(returningItems: nil)
        } else {
            extensionContext?.cancelRequest(withError: CocoaError(.userCancelled))
        }
    }

    private func makeModel() -> ShareModel {
        ShareModel(
            configuration: .shared,
            pageTitle: nil,
            pageURL: nil,
            onDone: { [weak self] in self?.finish(completed: true) },
            onCancel: { [weak self] in self?.finish(completed: false) }
        )
    }

    private func mount(_ rootView: ShareView) {
        #if os(iOS)
        let controller = UIHostingController(rootView: rootView)
        addChild(controller)
        controller.view.frame = view.bounds
        controller.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(controller.view)
        controller.didMove(toParent: self)
        #else
        let controller = NSHostingController(rootView: rootView.formStyle(.grouped))
        addChild(controller)
        controller.view.frame = view.bounds
        controller.view.autoresizingMask = [.width, .height]
        view.addSubview(controller.view)
        #endif
    }

    /// Extracts the first shared URL (and any plain-text title) from the
    /// extension items and prefills the live model. A share with no URL still
    /// works — the form just starts empty.
    private func loadSharedPage(into model: ShareModel) async {
        var pageURL: URL?
        var pageTitle: String?

        let items = (extensionContext?.inputItems as? [NSExtensionItem]) ?? []
        for item in items {
            if pageTitle == nil, let title = item.attributedContentText?.string, !title.isEmpty {
                pageTitle = title
            }
            for provider in item.attachments ?? [] {
                if pageURL == nil, provider.hasItemConformingToTypeIdentifier(UTType.url.identifier) {
                    pageURL = try? await provider.loadURL()
                }
            }
        }

        // Titles Safari shares are often the URL itself; prefer the host then.
        if let title = pageTitle, let url = pageURL, title == url.absoluteString {
            pageTitle = url.host
        }
        model.applySharedPage(title: pageTitle, url: pageURL)
    }
}

private extension NSItemProvider {
    /// Async URL load with the completion-handler API bridged. MainActor so
    /// the (non-Sendable) provider never crosses an isolation boundary — the
    /// completion handler only touches the Sendable continuation.
    @MainActor
    func loadURL() async throws -> URL? {
        try await withCheckedThrowingContinuation { continuation in
            loadItem(forTypeIdentifier: UTType.url.identifier) { value, error in
                if let error {
                    continuation.resume(throwing: error)
                } else if let url = value as? URL {
                    continuation.resume(returning: url)
                } else if let data = value as? Data, let url = URL(dataRepresentation: data, relativeTo: nil) {
                    continuation.resume(returning: url)
                } else {
                    continuation.resume(returning: nil)
                }
            }
        }
    }
}
