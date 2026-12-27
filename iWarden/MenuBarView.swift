#if os(macOS)
import SwiftUI
import AppKit

/// The macOS menu-bar quick-access popover (a `MenuBarExtra` with `.window`
/// style). Search the vault, copy a login's username / password / TOTP to the
/// expiring clipboard, or jump into the app — all behind the same unlock gate
/// as every other surface. The view holds no secret material: it lists
/// non-secret `AppModel.MenuBarItem`s and asks the model to copy fields
/// straight to the clipboard (see AppModel+MenuBar).
struct MenuBarView: View {
    let model: AppModel
    @Environment(\.openWindow) private var openWindow
    @AppStorage(AccentChoice.storageKey) private var accent: AccentChoice = .default

    @State private var query = ""
    /// Transient confirmation line ("Copied password"), cleared after a beat.
    @State private var status: String?
    @FocusState private var searchFocused: Bool

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            Group {
                if model.isMenuBarVaultAvailable {
                    unlocked
                } else {
                    locked
                }
            }
            Divider()
            footer
        }
        .tint(accent.color)
        .frame(width: 320)
    }

    // MARK: Header

    private var header: some View {
        HStack(spacing: 8) {
            Image(systemName: "lock.shield.fill")
                .foregroundStyle(accent.color)
            Text("iWarden").font(.headline)
            Spacer()
            if let status {
                Label(status, systemImage: "checkmark.circle.fill")
                    .labelStyle(.titleAndIcon)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .transition(.opacity)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
    }

    // MARK: Locked

    private var locked: some View {
        VStack(spacing: 10) {
            Image(systemName: "lock.fill")
                .font(.largeTitle)
                .foregroundStyle(.secondary)
            Text("Vault Locked").font(.headline)
            Text("Open iWarden to unlock your vault.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Button("Open iWarden") { openApp() }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 28)
        .padding(.horizontal, 16)
    }

    // MARK: Unlocked

    private var unlocked: some View {
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                TextField("Search vault", text: $query)
                    .textFieldStyle(.plain)
                    .focused($searchFocused)
                if !query.isEmpty {
                    Button { query = "" } label: {
                        Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
                    }
                    .buttonStyle(.borderless)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)

            Divider()

            let items = model.menuBarItems(matching: query)
            if items.isEmpty {
                Text(query.isEmpty ? "No items yet." : "No matches.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 28)
            } else {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(items) { item in
                            row(item)
                            Divider().padding(.leading, 40)
                        }
                    }
                }
                .frame(height: min(CGFloat(items.count) * 44 + 1, 320))
            }
        }
        .onAppear { searchFocused = true }
    }

    private func row(_ item: AppModel.MenuBarItem) -> some View {
        HStack(spacing: 10) {
            Image(systemName: item.symbol)
                .foregroundStyle(accent.color)
                .frame(width: 20)
            VStack(alignment: .leading, spacing: 1) {
                Text(item.name).lineLimit(1)
                if !item.subtitle.isEmpty {
                    Text(item.subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
            Spacer(minLength: 6)
            if item.needsReprompt {
                // Re-prompt items require the master password the menu can't
                // present; copies are gated off — clicking the row opens the
                // item in the app, where the re-prompt is enforced.
                Image(systemName: "lock.circle")
                    .foregroundStyle(.secondary)
                    .help("Master-password re-prompt: open in app to copy")
            } else {
                copyButtons(item)
            }
        }
        .padding(.horizontal, 12)
        .frame(height: 44)
        .contentShape(Rectangle())
        .onTapGesture { openItem(item.id) }
        .help("Open “\(item.name)” in iWarden")
    }

    private func copyButtons(_ item: AppModel.MenuBarItem) -> some View {
        HStack(spacing: 2) {
            if item.hasUsername {
                copyButton("person.fill", help: "Copy username") {
                    copy(.username, item, "username")
                }
            }
            if item.hasPassword {
                copyButton("key.fill", help: "Copy password") {
                    copy(.password, item, "password")
                }
            }
            if item.hasTotp {
                copyButton("clock.fill", help: "Copy verification code") {
                    copy(.totp, item, "code")
                }
            }
        }
    }

    private func copyButton(_ symbol: String, help: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: symbol)
                .frame(width: 22, height: 22)
                .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
        .foregroundStyle(accent.color)
        .help(help)
    }

    // MARK: Footer

    private var footer: some View {
        HStack(spacing: 0) {
            footerButton("square.grid.2x2", "Open") { openApp() }
            if model.isUnlocked {
                Divider().frame(height: 22)
                footerButton("dice.fill", "Generate") {
                    model.request(.generator); openApp()
                }
                Divider().frame(height: 22)
                footerButton("lock.fill", "Lock") { model.lock() }
            }
        }
        .padding(.horizontal, 6)
        .padding(.vertical, 4)
    }

    private func footerButton(_ symbol: String, _ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(spacing: 2) {
                Image(systemName: symbol)
                Text(title).font(.caption2)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 4)
            .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
    }

    // MARK: Actions

    private func copy(_ field: AppModel.VaultClipboardField, _ item: AppModel.MenuBarItem, _ label: String) {
        guard model.copyVaultField(field, itemId: item.id, authorization: item.authorization) else { return }
        withAnimation { status = "Copied \(label)" }
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(1.6))
            withAnimation { if status == "Copied \(label)" { status = nil } }
        }
    }

    private func openItem(_ id: String) {
        model.request(.openItem(id))
        openApp()
    }

    /// Bring the vault window forward, reopening it if it was closed (the menu
    /// bar keeps the app alive with no windows).
    private func openApp() {
        NSApp.activate(ignoringOtherApps: true)
        if let window = NSApp.windows.first(where: { $0.canBecomeMain && $0.contentView != nil }) {
            window.makeKeyAndOrderFront(nil)
        } else {
            openWindow(id: MenuBarScene.mainWindowID)
        }
    }
}

/// Shared identifier so the MenuBarExtra can reopen the primary `WindowGroup`.
enum MenuBarScene {
    static let mainWindowID = "main"
}
#endif
