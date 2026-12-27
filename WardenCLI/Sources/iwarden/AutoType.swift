import AppKit
import ApplicationServices
import CoreGraphics
import Foundation
import WardenCLIProtocol

/// macOS auto-type: posts resolved credentials as synthetic keystrokes into the
/// frontmost app — the one thing AutoFill can't do (RDP/VNC clients, VMs,
/// terminals, legacy apps). It lives in the (non-sandboxed) CLI *on purpose*: a
/// sandboxed App Store build cannot post cross-app events, so keeping it here
/// keeps that capability out of the shipped app entirely.
///
/// Every layer is opt-in: the CLI is user-installed, the OS forces an
/// Accessibility grant (checked here), and we refuse to type into a terminal or
/// iWarden itself. Secrets arrive already Touch-ID-gated from the app and are
/// never placed on the clipboard.
enum AutoType {
    /// The intended destination, captured *before* the focus-stealing Touch ID
    /// prompt so we can re-activate it right before typing.
    struct Target {
        let app: NSRunningApplication
        let name: String
    }

    enum Token: Equatable { case literal(String), username, password, tab, enter, delay }

    /// Bundle-id prefixes we refuse to type into: terminals (never dump a
    /// password into a shell) and iWarden itself.
    private static let refusedBundlePrefixes = [
        "com.apple.Terminal", "com.googlecode.iterm2", "co.zeit.hyper",
        "net.kovidgoyal.kitty", "io.alacritty", "dev.warp", "com.github.wez.wezterm",
        "org.alacritty", "net.1x0.iWarden",
    ]

    /// Throws unless this process is Accessibility-trusted — the OS-enforced
    /// opt-in. Also fires the system prompt so the user knows where to grant it.
    static func ensureAccessibility() throws {
        if AXIsProcessTrusted() { return }
        _ = AXIsProcessTrustedWithOptions(["AXTrustedCheckOptionPrompt": true] as CFDictionary)
        throw CLIError(.denied, """
            auto-type needs Accessibility permission. Grant it in System Settings → \
            Privacy & Security → Accessibility (add the terminal or launcher you run \
            iwarden from), then try again.
            """)
    }

    /// The frontmost app, unless it's one we refuse to type into.
    static func currentTarget() throws -> Target {
        guard let app = NSWorkspace.shared.frontmostApplication else {
            throw CLIError(.denied, "couldn't determine which app to type into")
        }
        let name = app.localizedName ?? app.bundleIdentifier ?? "the frontmost app"
        if let bundleId = app.bundleIdentifier,
           refusedBundlePrefixes.contains(where: { bundleId.hasPrefix($0) }) {
            throw CLIError(.denied, """
                refusing to auto-type into \(name). Switch to the app with the login \
                field and trigger auto-type from a hotkey/launcher (not a terminal).
                """)
        }
        return Target(app: app, name: name)
    }

    /// Re-activate the captured target (Touch ID may have taken focus), then post
    /// the sequence's keystrokes.
    static func run(_ sequence: [Token], username: String, password: String, target: Target) {
        target.app.activate()
        usleep(180_000)  // let focus settle on the target's field
        let source = CGEventSource(stateID: .combinedSessionState)
        for token in sequence {
            switch token {
            case .literal(let text): typeString(text, source: source)
            case .username: typeString(username, source: source)
            case .password: typeString(password, source: source)
            case .tab: typeKey(0x30, source: source)     // kVK_Tab
            case .enter: typeKey(0x24, source: source)   // kVK_Return
            case .delay: usleep(250_000)
            }
        }
    }

    /// Parse a sequence like `{user}{tab}{pass}{return}`; unknown `{tokens}`
    /// pass through as literal text.
    static func parse(_ string: String) -> [Token] {
        var tokens: [Token] = []
        var literal = ""
        func flush() { if !literal.isEmpty { tokens.append(.literal(literal)); literal = "" } }
        var index = string.startIndex
        while index < string.endIndex {
            if string[index] == "{", let close = string[index...].firstIndex(of: "}") {
                let name = string[string.index(after: index)..<close].lowercased()
                flush()
                switch name {
                case "user", "username": tokens.append(.username)
                case "pass", "password": tokens.append(.password)
                case "tab": tokens.append(.tab)
                case "return", "enter": tokens.append(.enter)
                case "delay": tokens.append(.delay)
                default: literal += "{\(name)}"
                }
                index = string.index(after: close)
            } else {
                literal.append(string[index])
                index = string.index(after: index)
            }
        }
        flush()
        return tokens
    }

    /// Render a token sequence back to a readable string (for `--dry-run`).
    static func describe(_ tokens: [Token]) -> String {
        tokens.map { token in
            switch token {
            case .literal(let text): return text
            case .username: return "{user}"
            case .password: return "{pass}"
            case .tab: return "{tab}"
            case .enter: return "{return}"
            case .delay: return "{delay}"
            }
        }.joined()
    }

    // MARK: - Keystroke posting (proven by the feasibility spike)

    private static func typeString(_ string: String, source: CGEventSource?) {
        for scalar in string.unicodeScalars {
            let units = Array(String(scalar).utf16)  // arbitrary chars, not just letters
            for keyDown in [true, false] {
                guard let event = CGEvent(keyboardEventSource: source, virtualKey: 0, keyDown: keyDown) else { continue }
                units.withUnsafeBufferPointer {
                    event.keyboardSetUnicodeString(stringLength: $0.count, unicodeString: $0.baseAddress)
                }
                event.post(tap: .cghidEventTap)
            }
            usleep(3000)
        }
    }

    private static func typeKey(_ virtualKey: CGKeyCode, source: CGEventSource?) {
        for keyDown in [true, false] {
            CGEvent(keyboardEventSource: source, virtualKey: virtualKey, keyDown: keyDown)?
                .post(tap: .cghidEventTap)
        }
        usleep(3000)
    }
}
